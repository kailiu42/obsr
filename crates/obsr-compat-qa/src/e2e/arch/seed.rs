use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use reqwest::{Client, Method, redirect};
use roxmltree::Document;
use tokio::process::Command;
use tokio::time::{sleep, timeout};

use super::{BASE, PROJECT, oracle, snapshot};
use crate::e2e::{Run, exec};

const FIXTURE: &str = "e2e/fixtures/arch";
const SNAPSHOT: &str = "https://archive.archlinux.org/repos/2026/12/01/";
// Check expiry as of the snapshot, not the day this archival replay is run.
const SNAPSHOT_END: &str = "1796169600";
pub(super) const BUILD_PATH: &str = "/build/obsr-e2e:archbase/standard/x86_64/_repository";

#[derive(Debug)]
struct LockedBlob<'a> {
    size: u64,
    sha256: &'a str,
}

impl<'a> LockedBlob<'a> {
    fn parse(size: &str, sha256: &'a str) -> Result<Self> {
        let size = size.parse()?;
        ensure!(size > 0, "empty Arch Archive object");
        ensure!(
            sha256.len() == 64
                && sha256
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "invalid Arch Archive SHA-256"
        );
        Ok(Self { size, sha256 })
    }

    async fn verify(&self, file: &Path, private: &Path) -> Result<()> {
        let metadata = fs::symlink_metadata(file)?;
        ensure!(
            metadata.is_file() && metadata.len() == self.size,
            "incorrect file type or length: {} (expected {} bytes)",
            file.display(),
            self.size
        );
        let output =
            exec::capture(Command::new("sha256sum").arg("--zero").arg(file), private).await?;
        ensure!(
            output.status.success(),
            "sha256sum failed: {}",
            file.display()
        );
        ensure!(
            output.stdout.split(|b| *b == b' ').next() == Some(self.sha256.as_bytes()),
            "SHA-256 mismatch: {}",
            file.display()
        );
        Ok(())
    }

    async fn download(
        &self,
        client: &Client,
        url: &str,
        cache: &Path,
    ) -> Result<tempfile::NamedTempFile> {
        let mut response = client.get(url).send().await?;
        ensure!(
            response.status().is_success(),
            "GET {url}: {}",
            response.status()
        );
        let mut file = tempfile::NamedTempFile::new_in(cache)?;
        let mut remaining = self.size;
        while let Some(chunk) = response.chunk().await? {
            remaining = remaining
                .checked_sub(chunk.len() as u64)
                .with_context(|| format!("{url} exceeds its locked size"))?;
            file.write_all(&chunk)?;
        }
        ensure!(remaining == 0, "truncated Arch Archive download: {url}");
        Ok(file)
    }
}

#[derive(Debug)]
pub(super) struct LockedPackage<'a> {
    path: &'a str,
    pub(super) filename: &'a str,
    package: LockedBlob<'a>,
    signature: LockedBlob<'a>,
    signer: &'a str,
}

impl LockedPackage<'_> {
    pub(super) fn sha256(&self) -> &str {
        self.package.sha256
    }
}

fn parse_lock(text: &str) -> Result<Vec<LockedPackage<'_>>> {
    let mut packages = Vec::new();
    let mut names = HashSet::new();
    for (index, line) in text.lines().enumerate() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (name, package) =
            parse_row(line).with_context(|| format!("Arch Archive lock line {}", index + 1))?;
        ensure!(names.insert(name), "duplicate locked Arch package {name}");
        packages.push(package);
    }
    ensure!(!packages.is_empty(), "Arch Archive lock is empty");
    Ok(packages)
}

fn parse_row(line: &str) -> Result<(&str, LockedPackage<'_>)> {
    let mut fields = line.split('\t');
    let (
        Some(path),
        Some(size),
        Some(digest),
        Some(sig_size),
        Some(sig_digest),
        Some(signer),
        None,
    ) = (
        fields.next(),
        fields.next(),
        fields.next(),
        fields.next(),
        fields.next(),
        fields.next(),
        fields.next(),
    )
    else {
        bail!("expected six lock fields");
    };
    let filename = path
        .strip_prefix("core/os/x86_64/")
        .or_else(|| path.strip_prefix("extra/os/x86_64/"))
        .context("Arch Archive package is outside core/extra x86_64")?;
    ensure!(
        filename.len() <= 255
            && filename
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphanumeric)
            && filename
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"@._+-:~".contains(&b)),
        "invalid Arch Archive basename: {filename}"
    );
    let stem = filename
        .strip_suffix("-x86_64.pkg.tar.zst")
        .or_else(|| filename.strip_suffix("-any.pkg.tar.zst"))
        .context("expected an x86_64 or any .pkg.tar.zst")?;
    let (package_version, release) = stem.rsplit_once('-').context("missing pkgrel")?;
    let (name, version) = package_version.rsplit_once('-').context("missing pkgver")?;
    ensure!(
        [release, version, name].iter().all(|part| !part.is_empty()),
        "incomplete Arch package name, version, or release"
    );
    ensure!(
        signer.len() == 40
            && signer
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b)),
        "invalid Arch signing key fingerprint"
    );
    let package = LockedPackage {
        path,
        filename,
        package: LockedBlob::parse(size, digest)?,
        signature: LockedBlob::parse(sig_size, sig_digest)?,
        signer,
    };
    Ok((name, package))
}

fn gpg(home: &Path) -> Command {
    let mut command = Command::new("gpg");
    // Signers are pinned by primary fingerprint rather than local ownertrust.
    command
        .args(["--no-options", "--batch", "--no-autostart", "--homedir"])
        .arg(home)
        .args([
            "--no-auto-key-retrieve",
            "--faked-system-time",
            SNAPSHOT_END,
        ]);
    command
}

fn check_signer(status: &str, expected: &str) -> Result<()> {
    let mut good = 0;
    let mut valid = 0;
    for line in status
        .lines()
        .filter_map(|line| line.strip_prefix("[GNUPG:] "))
    {
        let (tag, fields) = line.split_once(' ').unwrap_or((line, ""));
        match tag {
            "GOODSIG" => good += 1,
            "VALIDSIG" => {
                // The last field identifies the primary key even for a signing subkey.
                let mut fields = fields.split_ascii_whitespace();
                ensure!(
                    fields.nth(9) == Some(expected),
                    "Arch package signature is not from locked signer {expected}"
                );
                valid += 1;
            }
            "BADSIG" | "ERRSIG" | "EXPSIG" | "EXPKEYSIG" | "REVKEYSIG" => {
                bail!("Arch package signature rejected: {tag}");
            }
            _ => {}
        }
    }
    ensure!(
        good == 1 && valid == 1,
        "expected one valid Arch package signature"
    );
    Ok(())
}

async fn verify_pair(
    run: &Run,
    entry: &LockedPackage<'_>,
    package: &Path,
    signature: &Path,
    home: &Path,
) -> Result<()> {
    entry.package.verify(package, &run.private).await?;
    entry.signature.verify(signature, &run.private).await?;
    let output = run
        .exec(
            gpg(home)
                .args(["--status-fd", "1", "--verify"])
                .arg(signature)
                .arg(package),
        )
        .await?;
    check_signer(&output, entry.signer)
}

async fn cache_package(
    run: &Run,
    entry: &LockedPackage<'_>,
    mirrors: &Client,
    cache: &Path,
    home: &Path,
) -> Result<PathBuf> {
    let package = cache.join(entry.filename);
    let signature = cache.join(format!("{}.sig", entry.filename));
    if verify_pair(run, entry, &package, &signature, home)
        .await
        .is_ok()
    {
        return Ok(package);
    }

    let url = format!("{SNAPSHOT}{}", entry.path);
    let package_tmp = entry.package.download(mirrors, &url, cache).await?;
    let sig_tmp = entry
        .signature
        .download(mirrors, &format!("{url}.sig"), cache)
        .await?;
    verify_pair(run, entry, package_tmp.path(), sig_tmp.path(), home).await?;
    // Failed downloads never replace valid entries. Interrupted updates are
    // harmless because a cache hit verifies both files against this lock.
    package_tmp.persist(&package)?;
    sig_tmp.persist(&signature)?;
    Ok(package)
}

struct SeedCache {
    cache: PathBuf,
    home: tempfile::TempDir,
    mirrors: Client,
}

impl SeedCache {
    async fn open(run: &Run, fixture: &Path) -> Result<Self> {
        let cache = run.cache.join("arch-2026-12-01");
        fs::create_dir_all(&cache)?;
        let home = tempfile::tempdir()?;
        run.exec(
            gpg(home.path())
                .arg("--import")
                .arg(fixture.join("seed-keyring.asc")),
        )
        .await?;
        let mirrors = Client::builder()
            .redirect(redirect::Policy::none())
            .timeout(Duration::from_secs(120))
            .build()?;
        Ok(Self {
            cache,
            home,
            mirrors,
        })
    }

    async fn verified(&self, run: &Run, entry: &LockedPackage<'_>) -> Result<PathBuf> {
        cache_package(run, entry, &self.mirrors, &self.cache, self.home.path())
            .await
            .with_context(|| format!("verifying Arch Archive input {}", entry.filename))
    }
}

impl Run {
    /// Seed OBSR directly from the signed Arch snapshot without an upstream build instance.
    pub(in crate::e2e) async fn arch_seed_local(&mut self) -> Result<()> {
        let fixture = self.root.join(FIXTURE);
        let lock = fs::read_to_string(fixture.join("lock.tsv"))?;
        let packages = parse_lock(&lock)?;
        let cache = SeedCache::open(self, &fixture).await?;
        let mut verified = Vec::with_capacity(packages.len());
        for entry in &packages {
            verified.push(cache.verified(self, entry).await?);
        }
        // Replay in lock order so the solver sees the same provider ordering.
        self.login_admin().await?;
        for (index, (entry, file)) in packages.iter().zip(&verified).enumerate() {
            let suffix = if index == 0 { "?wipe=1" } else { "" };
            let path = format!("{BUILD_PATH}/{}{suffix}", entry.filename);
            self.admin_request(Method::PUT, &path)
                .header("Content-Type", "application/octet-stream")
                .body(fs::read(file)?)
                .send()
                .await?
                .error_for_status()
                .with_context(|| format!("uploading Arch seed {}", entry.filename))?;
        }
        let listing = timeout(Duration::from_secs(300), async {
            loop {
                self.refresh().await?;
                let listing = self.get(BUILD_PATH).await?;
                if seed_visible(&listing, &packages)? {
                    return Ok::<_, anyhow::Error>(listing);
                }
                sleep(self.poll).await;
            }
        })
        .await
        .context("waiting for the locked Arch seed repository")??;
        fs::write(
            self.artifacts.join("pod-arch-seed-binarylist.xml"),
            self.scrub(&listing),
        )?;
        fs::write(self.artifacts.join("pod-arch-seed.tsv"), lock)?;
        self.pin_project_key(PROJECT, "pacman").await
    }

    /// Replays the same verified seed into both build roots, observing every snapshot.
    pub(in crate::e2e) async fn arch_seed(&mut self) -> Result<Vec<PathBuf>> {
        let fixture = self.root.join(FIXTURE);
        let lock_path = fixture.join("lock.tsv");
        let lock = fs::read_to_string(&lock_path).context("reading Arch Archive lock")?;
        let packages = parse_lock(&lock)?;
        let cache = SeedCache::open(self, &fixture).await?;
        let pilot = packages.get(..2).context("need two locked Arch packages")?;
        let mut verified = Vec::with_capacity(packages.len());
        for entry in pilot {
            verified.push(cache.verified(self, entry).await?);
        }

        let reports = self.artifacts.join("arch-oracle");
        oracle::prepare(self, &self.private.join("arch-oracle"), &reports).await?;
        oracle::setup_projects(self, &fixture, BASE, PROJECT).await?;
        snapshot::replay(self, pilot, &verified, &reports.join("seed-pilot")).await?;

        // The production-sized replay starts from independently recreated repositories.
        for entry in &packages[pilot.len()..] {
            verified.push(cache.verified(self, entry).await?);
        }
        self.arch_projects()
            .await
            .context("recreating OBSR projects after the seed pilot")?;
        oracle::setup_projects(self, &fixture, BASE, PROJECT)
            .await
            .context("recreating OBS projects after the seed pilot")?;
        snapshot::replay(self, &packages, &verified, &reports.join("seed-full")).await?;
        // The pilot project is gone; pin the key only for the project that builds.
        self.login_admin().await?;
        self.pin_project_key(PROJECT, "pacman").await?;
        Ok(verified)
    }
}

fn seed_visible(listing: &str, packages: &[LockedPackage<'_>]) -> Result<bool> {
    let doc = Document::parse(listing).context("parsing Arch seed binarylist")?;
    let root = doc.root_element();
    ensure!(
        root.has_tag_name("binarylist"),
        "expected Arch seed binarylist"
    );
    let present = root
        .children()
        .filter(|node| node.has_tag_name("binary"))
        .map(|node| {
            let name = node
                .attribute("filename")
                .context("missing Arch seed filename")?;
            let size = node.attribute("size").context("missing Arch seed size")?;
            Ok((name, size.parse::<u64>()?))
        })
        .collect::<Result<HashMap<_, _>>>()?;
    Ok(present.len() == packages.len()
        && packages
            .iter()
            .all(|entry| present.get(entry.filename) == Some(&entry.package.size)))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHA: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    const SIGNER: &str = "0123456789ABCDEF0123456789ABCDEF01234567";
    const PACKAGE: &str = "zlib-1:1.4-1-x86_64.pkg.tar.zst";

    fn row(path: &str, size: u64) -> String {
        format!("core/os/x86_64/{path}\t{size}\t{SHA}\t3\t{SHA}\t{SIGNER}")
    }

    #[test]
    fn lock_rejects_traversal_signature_paths_and_multiple_versions() {
        for path in [
            "../foo-1-1-any.pkg.tar.zst",
            "foo-1-1-any.pkg.tar.zst.sig",
            "foo-1-1-aarch64.pkg.tar.zst",
        ] {
            assert!(parse_lock(&row(path, 3)).is_err(), "accepted {path}");
        }
        let duplicate = format!(
            "{}\n{}",
            row(PACKAGE, 3),
            row("zlib-2-1-any.pkg.tar.zst", 3)
        );
        assert!(parse_lock(&duplicate).is_err());
    }

    #[tokio::test]
    async fn cached_bytes_are_checked_even_when_their_length_matches() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let file = dir.path().join("cached-object");
        let blob = LockedBlob::parse("3", SHA)?;
        fs::write(&file, b"abc")?;
        blob.verify(&file, dir.path()).await?;
        fs::write(&file, b"abd")?;
        let error = blob.verify(&file, dir.path()).await.unwrap_err();
        assert!(error.to_string().contains("SHA-256 mismatch"), "{error}");
        fs::write(&file, b"abcd")?;
        let error = blob.verify(&file, dir.path()).await.unwrap_err();
        assert!(error.to_string().contains("length"), "{error}");
        Ok(())
    }

    #[test]
    fn a_valid_signature_from_the_wrong_primary_is_rejected() -> Result<()> {
        let subkey = "89ABCDEF0123456789ABCDEF0123456789ABCDEF";
        let status = format!(
            "[GNUPG:] GOODSIG 89ABCDEF packager\n\
             [GNUPG:] VALIDSIG {subkey} 2026-12-01 1796100000 0 4 0 22 10 00 {SIGNER}\n"
        );
        check_signer(&status, SIGNER)?;
        assert!(check_signer(&status, subkey).is_err());
        assert!(check_signer(&format!("{status}[GNUPG:] REVKEYSIG ..."), SIGNER).is_err());
        Ok(())
    }
}
