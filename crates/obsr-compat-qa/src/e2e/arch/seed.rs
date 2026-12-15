use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use reqwest::{Client, Method, redirect};
use tokio::process::Command;
use tokio::time::{Instant, sleep, timeout_at};

use crate::e2e::{Run, exec};

const SNAPSHOT: &str = "https://archive.archlinux.org/repos/2026/12/01/";
// Check expiry as of the snapshot, not the day this archival replay is run.
const SNAPSHOT_END: &str = "1796169600";
const BUILD_PATH: &str = "/build/obsr-e2e:archbase/standard/x86_64/_repository";
const MAX_BATCH_BYTES: u64 = 64 * 1024 * 1024;
const CPIO_END_RESERVE: u64 = 1024;
const READY_TIMEOUT: Duration = Duration::from_secs(300);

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
struct LockedPackage<'a> {
    path: &'a str,
    filename: &'a str,
    package: LockedBlob<'a>,
    signature: LockedBlob<'a>,
    signer: &'a str,
}

impl LockedPackage<'_> {
    fn cpio_size(&self) -> u64 {
        // SVR4 newc aligns the 110-byte header plus name and payload separately.
        (110 + self.filename.len() as u64 + 1).next_multiple_of(4)
            + self.package.size.next_multiple_of(4)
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
    // Also bound the integer arithmetic in cpio_size for malformed locks.
    ensure!(
        package.package.size < MAX_BATCH_BYTES
            && package.cpio_size() <= MAX_BATCH_BYTES - CPIO_END_RESERVE,
        "Arch package is too large for an upload batch: {filename}"
    );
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

fn next_batch(packages: &[LockedPackage<'_>]) -> usize {
    let mut remaining = MAX_BATCH_BYTES - CPIO_END_RESERVE;
    packages
        .iter()
        .take_while(|entry| {
            if let Some(left) = remaining.checked_sub(entry.cpio_size()) {
                remaining = left;
                true
            } else {
                false
            }
        })
        .count()
}

fn missing_packages<'a>(xml: &str, packages: &[LockedPackage<'a>]) -> Result<Vec<&'a str>> {
    let document = roxmltree::Document::parse(xml).context("parsing Arch base repository list")?;
    let root = document.root_element();
    ensure!(
        root.has_tag_name("binarylist"),
        "expected Arch base repository binarylist"
    );
    let mut present = HashMap::new();
    for binary in root.children().filter(|node| node.has_tag_name("binary")) {
        let name = binary
            .attribute("filename")
            .context("binary without filename")?;
        let size = binary
            .attribute("size")
            .and_then(|value| value.parse().ok());
        ensure!(
            present.insert(name, size).is_none(),
            "duplicate binary in Arch base: {name}"
        );
    }
    Ok(packages
        .iter()
        .filter(|entry| present.get(entry.filename) != Some(&Some(entry.package.size)))
        .map(|entry| entry.filename)
        .collect())
}

impl Run {
    async fn upload_arch_batch(
        &self,
        cache: &Path,
        entries: &[LockedPackage<'_>],
        index: usize,
    ) -> Result<()> {
        let archive = tempfile::NamedTempFile::new_in(&self.private)?;
        let mut names = tempfile::NamedTempFile::new_in(&self.private)?;
        for entry in entries {
            writeln!(names, "{}", entry.filename)?;
        }
        self.exec(
            Command::new("sh")
                .arg("-c")
                .arg("cpio -o -H newc < \"$1\" > \"$2\"")
                .arg("sh")
                .arg(names.path())
                .arg(archive.path())
                .current_dir(cache),
        )
        .await?;
        let path = format!("{BUILD_PATH}/seed-{index}.cpio");
        let status = self
            .admin_request(Method::PUT, &path)
            .header("Content-Type", "application/x-cpio")
            .body(fs::read(archive.path())?)
            .send()
            .await?
            .status();
        ensure!(status.is_success(), "PUT {path}: {status}");
        Ok(())
    }

    /// Imports the verified build root, returning the exact inputs for upstream replay.
    pub(in crate::e2e) async fn arch_seed(&mut self) -> Result<Vec<PathBuf>> {
        let fixture = self.root.join("e2e/fixtures/arch");
        let lock_path = fixture.join("lock.tsv");
        let keyring = fixture.join("seed-keyring.asc");
        let lock = fs::read_to_string(&lock_path).context("reading Arch Archive lock")?;
        let packages = parse_lock(&lock)?;
        let cache = self.cache.join("arch-2026-12-01");
        fs::create_dir_all(&cache)?;
        let home = tempfile::tempdir()?;
        self.exec(gpg(home.path()).arg("--import").arg(keyring))
            .await?;
        let mirrors = Client::builder()
            .redirect(redirect::Policy::none())
            .timeout(Duration::from_secs(120))
            .build()?;
        let mut verified = Vec::with_capacity(packages.len());
        for entry in &packages {
            let path = cache_package(self, entry, &mirrors, &cache, home.path())
                .await
                .with_context(|| format!("verifying Arch Archive input {}", entry.filename))?;
            verified.push(path);
        }

        // Downloads and cache verification can outlive the project setup token.
        self.login_admin().await?;
        let mut remaining = packages.as_slice();
        for index in 1.. {
            if remaining.is_empty() {
                break;
            }
            let (entries, rest) = remaining.split_at(next_batch(remaining));
            self.upload_arch_batch(&cache, entries, index).await?;
            remaining = rest;
        }

        let deadline = Instant::now() + READY_TIMEOUT;
        let mut missing = packages
            .iter()
            .map(|entry| entry.filename)
            .collect::<Vec<_>>();
        timeout_at(deadline, async {
            loop {
                self.refresh().await?;
                let list = self.get(BUILD_PATH).await?;
                missing = missing_packages(&list, &packages)?;
                if missing.is_empty() {
                    return Ok::<_, anyhow::Error>(());
                }
                sleep(self.poll).await;
            }
        })
        .await
        .with_context(|| {
            format!(
                "Arch base repository missing locked packages: {}",
                missing.join(", ")
            )
        })??;
        Ok(verified)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHA: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    const SIGNER: &str = "0123456789ABCDEF0123456789ABCDEF01234567";
    const PACKAGE: &str = "zlib-1:1.4-1-x86_64.pkg.tar.zst";
    const ANY: &str = "filesystem-2025.10.12-1-any.pkg.tar.zst";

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

    #[test]
    fn batches_leave_room_for_headers_and_trailer() -> Result<()> {
        let size = (MAX_BATCH_BYTES - CPIO_END_RESERVE) / 2;
        let lock = format!("{}\n{}", row(PACKAGE, size), row(ANY, size));
        assert_eq!(next_batch(&parse_lock(&lock)?), 1);
        assert!(parse_lock(&row(PACKAGE, MAX_BATCH_BYTES)).is_err());
        Ok(())
    }

    #[test]
    fn archive_lock_can_batch_every_input_including_gcc() -> Result<()> {
        let lock = include_str!("../../../e2e/fixtures/arch/lock.tsv");
        let packages = parse_lock(lock)?;
        let compiler = packages
            .iter()
            .find(|entry| {
                entry.filename.starts_with("gcc-") && !entry.filename.starts_with("gcc-libs-")
            })
            .context("build root must contain the actual compiler, not just its runtime")?;
        assert!(compiler.package.size > 16 * 1024 * 1024);
        let mut remaining = packages.as_slice();
        while !remaining.is_empty() {
            let size = next_batch(remaining);
            assert_ne!(size, 0, "no batch can contain {}", remaining[0].filename);
            remaining = &remaining[size..];
        }
        Ok(())
    }

    #[test]
    fn readiness_requires_all_packages_at_the_locked_size() -> Result<()> {
        let lock = format!("{}\n{}", row(PACKAGE, 3), row(ANY, 3));
        let packages = parse_lock(&lock)?;
        let present = format!("<binary filename=\"{PACKAGE}\" size=\"3\"/>");
        let xml = format!(
            "<binarylist>{present}<binary filename=\"{ANY}.sig\" size=\"3\"/><binary filename=\"{ANY}\" size=\"2\"/></binarylist>"
        );
        assert_eq!(missing_packages(&xml, &packages)?, [ANY]);
        let xml =
            format!("<binarylist>{present}<binary filename=\"{ANY}\" size=\"3\"/></binarylist>");
        assert!(missing_packages(&xml, &packages)?.is_empty());
        Ok(())
    }
}
