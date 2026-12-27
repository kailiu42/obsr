use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{BufRead, BufReader, Write as _};
use std::path::{self, Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use reqwest::{Client, Method, RequestBuilder, StatusCode, redirect};
use tokio::process::Command;
use tokio::time::{sleep, timeout};

use super::BASE;
use crate::e2e::exec::{self, Commands, read_admin_token};
use crate::e2e::{PrepareDebianBaseArgs, Run, SeedDebianBaseArgs, obs};
use crate::http;

const SNAPSHOT: &str = "https://snapshot.debian.org/archive/debian/20260601T000000Z/";
const SNAPSHOT_TIME: &str = "1780272000";
const CACHE: &str = "debian-bookworm-2026-06-01";
const FIXTURE: &str = "e2e/fixtures/debian";
const DIST: &str = "dists/bookworm";
const INDEX: &str = "main/binary-amd64/Packages.xz";
const RELEASE: Blob<'static> = Blob {
    size: 149_265,
    sha256: "92d184fae059a3e7e91eb49b58cd6d12d2b49bba34917d3b333760fce9e132a1",
};
const SIGNATURE: Blob<'static> = Blob {
    size: 1_760,
    sha256: "0fc17b19ac8bac0142beb93d1e837463039a728152ee848668cf6a4943a640cb",
};
// Archive automatic keys for Bookworm and Trixie, and Bookworm's stable release key.
const SIGNERS: [&str; 3] = [
    "B8B80B5B623EAB6AD8775C45B7C5D7D6350947F8",
    "04B54C3CDCA79751B16BC6B5225629DF75B188BD",
    "4D64FEC119C2029067D6E791F8D2585B8783D481",
];
const MAX_BATCH_BYTES: u64 = 32 * 1024 * 1024;
const CPIO_END_RESERVE: u64 = 1024;
const READY_TIMEOUT: Duration = Duration::from_secs(300);
const DEFAULT_POLL: Duration = Duration::from_secs(5);

#[derive(Debug)]
struct Blob<'a> {
    size: u64,
    sha256: &'a str,
}

impl<'a> Blob<'a> {
    fn parse(size: &str, sha256: &'a str) -> Result<Self> {
        let size = size.parse()?;
        ensure!(size > 0, "empty Debian snapshot object");
        ensure!(
            sha256.len() == 64
                && sha256
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "invalid Debian snapshot SHA-256"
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
            output.stdout.split(|&b| b == b' ').next() == Some(self.sha256.as_bytes()),
            "SHA-256 mismatch: {}",
            file.display()
        );
        Ok(())
    }

    async fn cache(
        &self,
        client: &Client,
        path: &str,
        file: &Path,
        cache: &Path,
        private: &Path,
    ) -> Result<()> {
        if self.verify(file, private).await.is_ok() {
            return Ok(());
        }
        let url = format!("{SNAPSHOT}{path}");
        let mut response = client.get(&url).send().await?;
        ensure!(
            response.status() == StatusCode::OK,
            "GET {url}: {}",
            response.status()
        );
        let mut download = tempfile::NamedTempFile::new_in(cache)?;
        let mut remaining = self.size;
        while let Some(chunk) = response.chunk().await? {
            remaining = remaining
                .checked_sub(chunk.len() as u64)
                .with_context(|| format!("{url} exceeds its locked size"))?;
            download.write_all(&chunk)?;
        }
        ensure!(remaining == 0, "truncated Debian snapshot download: {url}");
        self.verify(download.path(), private).await?;
        download.persist(file)?;
        Ok(())
    }
}

#[derive(Debug)]
struct Package<'a> {
    path: &'a str,
    filename: &'a str,
    name: &'a str,
    version: &'a str,
    arch: &'a str,
    blob: Blob<'a>,
}

impl<'a> Package<'a> {
    fn parse(line: &'a str) -> Result<Self> {
        let mut fields = line.split('\t');
        let [
            Some(path),
            Some(name),
            Some(version),
            Some(arch),
            Some(size),
            Some(digest),
            None,
        ] = std::array::from_fn(|_| fields.next())
        else {
            bail!("expected six tab-separated lock fields");
        };
        let filename = path
            .rsplit_once('/')
            .filter(|(_, filename)| filename.len() <= 255)
            .map(|(_, filename)| filename)
            .context("missing or too long Debian package basename")?;
        ensure!(
            path.strip_prefix("pool/main/").is_some_and(|tail| {
                tail.split('/').all(|part| {
                    !part.is_empty()
                        && part != "."
                        && part != ".."
                        && part
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"+-.~_".contains(&b))
                })
            }),
            "invalid Debian pool path: {path}"
        );
        ensure!(
            name.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"+-.".contains(&b))
                && name
                    .as_bytes()
                    .first()
                    .is_some_and(u8::is_ascii_alphanumeric),
            "invalid Debian package name: {name}"
        );
        let version_without_epoch = match version.split_once(':') {
            Some((epoch, rest)) => {
                ensure!(
                    !epoch.is_empty() && epoch.bytes().all(|b| b.is_ascii_digit()),
                    "invalid epoch in Debian version: {version}"
                );
                rest
            }
            None => version,
        };
        ensure!(
            matches!(arch, "amd64" | "all")
                && version_without_epoch
                    .as_bytes()
                    .first()
                    .is_some_and(u8::is_ascii_digit)
                && filename == format!("{name}_{version_without_epoch}_{arch}.deb"),
            "invalid Debian package version, architecture, or filename: {filename}"
        );
        let package = Self {
            path,
            filename,
            name,
            version,
            arch,
            blob: Blob::parse(size, digest)?,
        };
        ensure!(
            package.blob.size < MAX_BATCH_BYTES
                && package.cpio_size() <= MAX_BATCH_BYTES - CPIO_END_RESERVE,
            "Debian package too large for upload: {filename}"
        );
        Ok(package)
    }

    fn cpio_size(&self) -> u64 {
        (110 + self.filename.len() as u64 + 1).next_multiple_of(4)
            + self.blob.size.next_multiple_of(4)
    }
}

fn parse_lock(lock: &str) -> Result<Vec<Package<'_>>> {
    let mut packages = Vec::new();
    let mut seen = HashSet::new();
    for (index, line) in lock.lines().enumerate() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let package =
            Package::parse(line).with_context(|| format!("Debian lock line {}", index + 1))?;
        ensure!(
            seen.insert(package.name),
            "duplicate Debian package: {}",
            package.name
        );
        packages.push(package);
    }
    ensure!(!packages.is_empty(), "Debian snapshot lock is empty");
    Ok(packages)
}

fn signing_keys(status: &str) -> Result<()> {
    let mut signers = HashSet::new();
    for line in status
        .lines()
        .filter_map(|line| line.strip_prefix("[GNUPG:] "))
    {
        let mut fields = line.split_ascii_whitespace();
        match fields.next() {
            Some("VALIDSIG") => {
                // Pin primary keys, even when the actual signer is a subkey.
                let primary = fields.nth(9).context("missing primary key fingerprint")?;
                ensure!(
                    SIGNERS.contains(&primary) && signers.insert(primary),
                    "unexpected or duplicate Debian Release signer: {primary}"
                );
            }
            Some("BADSIG" | "ERRSIG" | "EXPSIG" | "EXPKEYSIG" | "REVKEYSIG" | "NO_PUBKEY") => {
                bail!("Debian Release signature rejected: {line}");
            }
            _ => {}
        }
    }
    ensure!(
        signers.len() == SIGNERS.len(),
        "Debian Release lacks all pinned signatures"
    );
    Ok(())
}

fn release_index(release: &str) -> Result<Blob<'_>> {
    ensure!(
        release.lines().any(|line| line == "Codename: bookworm"),
        "expected Debian Bookworm Release"
    );
    let sha256 = release
        .lines()
        .skip_while(|&line| line != "SHA256:")
        .skip(1)
        .take_while(|line| line.starts_with(' '));
    let mut index = None;
    for line in sha256 {
        let mut fields = line.split_ascii_whitespace();
        if let (Some(digest), Some(size), Some(INDEX), None) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        {
            ensure!(index.is_none(), "duplicate signed Packages index");
            index = Some(Blob::parse(size, digest)?);
        }
    }
    index.context("missing SHA-256 for signed Debian amd64 Packages index")
}

fn index_contains(mut index: impl BufRead, packages: &[Package<'_>]) -> Result<()> {
    let mut missing: HashMap<_, _> = packages.iter().map(|p| (p.path, p)).collect();
    let mut stanza = String::new();
    loop {
        let start = stanza.len();
        let read = index.read_line(&mut stanza)?;
        if read != 0 && !stanza[start..].trim_end_matches(['\r', '\n']).is_empty() {
            continue;
        }
        let path = stanza
            .lines()
            .find_map(|line| line.strip_prefix("Filename: "));
        if let Some(package) = path.and_then(|path| missing.remove(path)) {
            let field = |prefix| stanza.lines().find_map(|line| line.strip_prefix(prefix));
            let size = field("Size: ").and_then(|size| size.parse().ok());
            ensure!(
                field("Package: ") == Some(package.name)
                    && field("Version: ") == Some(package.version)
                    && field("Architecture: ") == Some(package.arch)
                    && size == Some(package.blob.size)
                    && field("SHA256: ") == Some(package.blob.sha256),
                "signed Debian index disagrees with lock: {}",
                package.path
            );
        }
        if read == 0 || missing.is_empty() {
            break;
        }
        stanza.clear();
    }
    ensure!(
        missing.is_empty(),
        "signed Debian index lacks: {}",
        packages
            .iter()
            .filter(|p| missing.contains_key(p.path))
            .map(|p| p.name)
            .collect::<Vec<_>>()
            .join(", ")
    );
    Ok(())
}

fn missing_packages<'a>(listing: &str, packages: &[Package<'a>]) -> Result<Vec<&'a str>> {
    let document = roxmltree::Document::parse(listing).context("parsing Debian base binarylist")?;
    let root = document.root_element();
    ensure!(
        root.has_tag_name("binarylist"),
        "expected Debian base binarylist"
    );
    let mut present = HashMap::new();
    for node in root.children().filter(|node| node.has_tag_name("binary")) {
        let name = node
            .attribute("filename")
            .context("binary without filename")?;
        let size = node.attribute("size").and_then(|size| size.parse().ok());
        ensure!(
            present.insert(name, size).is_none(),
            "duplicate binary {name}"
        );
    }
    Ok(packages
        .iter()
        .filter(|p| present.get(p.filename) != Some(&Some(p.blob.size)))
        .map(|p| p.filename)
        .collect())
}

/// Returns the exact Debian input paths populated by the seed step for oracle replay.
pub(super) fn seed_paths(run: &Run) -> Result<Vec<PathBuf>> {
    let lock = fs::read_to_string(run.root.join(FIXTURE).join("lock.tsv"))?;
    let cache = run.cache.join(CACHE);
    Ok(parse_lock(&lock)?
        .iter()
        .map(|package| cache.join(package.filename))
        .collect())
}

struct Seed<'a> {
    cache: PathBuf,
    packages: Vec<Package<'a>>,
    repository: String,
}

impl<'a> Seed<'a> {
    async fn prepare(
        commands: &Commands<'_>,
        fixture: &Path,
        cache_root: &Path,
        lock: &'a str,
    ) -> Result<Self> {
        let seed = Self {
            cache: cache_root.join(CACHE),
            packages: parse_lock(lock)?,
            repository: format!("/build/{BASE}/standard/x86_64/_repository"),
        };
        fs::create_dir_all(&seed.cache)?;
        let mirrors = Client::builder()
            .redirect(redirect::Policy::custom(|attempt| {
                // snapshot.debian.org redirects package paths to its content-addressed store.
                if attempt.previous().len() < 3
                    && attempt.url().scheme() == "https"
                    && attempt.url().host_str() == Some("snapshot.debian.org")
                {
                    attempt.follow()
                } else {
                    attempt.stop()
                }
            }))
            .timeout(Duration::from_secs(120))
            .build()?;
        seed.verify_index(commands, &mirrors, fixture).await?;
        for package in &seed.packages {
            package
                .blob
                .cache(
                    &mirrors,
                    package.path,
                    &seed.cache.join(package.filename),
                    &seed.cache,
                    commands.private(),
                )
                .await
                .with_context(|| {
                    format!("verifying Debian snapshot package {}", package.filename)
                })?;
        }
        Ok(seed)
    }

    async fn verify_index(
        &self,
        commands: &Commands<'_>,
        mirrors: &Client,
        fixture: &Path,
    ) -> Result<()> {
        let cache = &self.cache;
        let private = commands.private();
        let release = cache.join("Release");
        let signature = cache.join("Release.gpg");
        for (blob, name, file) in [
            (RELEASE, "Release", &release),
            (SIGNATURE, "Release.gpg", &signature),
        ] {
            blob.cache(mirrors, &format!("{DIST}/{name}"), file, cache, private)
                .await?;
        }

        let home = tempfile::tempdir_in(private)?;
        let gpg = || {
            let mut command = Command::new("gpg");
            command
                .args([
                    "--batch",
                    "--no-options",
                    "--no-auto-key-retrieve",
                    "--homedir",
                ])
                .arg(home.path());
            command
        };
        commands
            .exec(gpg().arg("--import").arg(fixture.join("seed-keyring.asc")))
            .await?;
        // Evaluate expiry at the pinned historical snapshot, not replay time.
        let status = commands
            .exec(
                gpg()
                    .args([
                        "--faked-system-time",
                        SNAPSHOT_TIME,
                        "--status-fd",
                        "1",
                        "--verify",
                    ])
                    .arg(&signature)
                    .arg(&release),
            )
            .await?;
        signing_keys(&status)?;
        let release = fs::read_to_string(release)?;
        let index = cache.join("Packages.xz");
        release_index(&release)?
            .cache(mirrors, &format!("{DIST}/{INDEX}"), &index, cache, private)
            .await?;
        let expanded = tempfile::NamedTempFile::new_in(private)?;
        commands
            .exec(
                Command::new("sh")
                    .args(["-c", "xz -dc -- \"$1\" > \"$2\"", "sh"])
                    .arg(index)
                    .arg(expanded.path()),
            )
            .await?;
        index_contains(BufReader::new(expanded.as_file()), &self.packages)
    }

    async fn upload_batch(
        &self,
        commands: &Commands<'_>,
        put: &impl Fn(&str) -> RequestBuilder,
        packages: &[Package<'_>],
        batch: usize,
    ) -> Result<()> {
        let archive = tempfile::NamedTempFile::new_in(commands.private())?;
        let mut names = tempfile::NamedTempFile::new_in(commands.private())?;
        for package in packages {
            writeln!(names, "{}", package.filename)?;
        }
        commands
            .exec(
                Command::new("sh")
                    .args(["-c", "cpio -o -H newc < \"$1\" > \"$2\"", "sh"])
                    .arg(names.path())
                    .arg(archive.path())
                    .current_dir(&self.cache),
            )
            .await?;
        let path = format!("{}/seed-{batch}.cpio", self.repository);
        let status = put(&path)
            .header("Content-Type", "application/x-cpio")
            .body(fs::read(archive.path())?)
            .send()
            .await?
            .status();
        ensure!(status.is_success(), "PUT {path}: {status}");
        Ok(())
    }

    async fn upload(
        &self,
        commands: &Commands<'_>,
        put: impl Fn(&str) -> RequestBuilder,
    ) -> Result<()> {
        let mut remaining = self.packages.as_slice();
        for batch in 1.. {
            if remaining.is_empty() {
                break;
            }
            let mut budget = MAX_BATCH_BYTES - CPIO_END_RESERVE;
            let count = remaining
                .iter()
                .take_while(|p| {
                    budget.checked_sub(p.cpio_size()).is_some_and(|next| {
                        budget = next;
                        true
                    })
                })
                .count();
            let (entries, rest) = remaining.split_at(count);
            self.upload_batch(commands, &put, entries, batch).await?;
            remaining = rest;
        }
        Ok(())
    }

    async fn wait(
        &self,
        poll: Duration,
        mut get: impl AsyncFnMut(&str) -> Result<String>,
    ) -> Result<()> {
        let mut missing = self.packages.iter().map(|p| p.filename).collect::<Vec<_>>();
        timeout(READY_TIMEOUT, async {
            loop {
                let listing = get(&self.repository).await?;
                missing = missing_packages(&listing, &self.packages)?;
                if missing.is_empty() {
                    return Ok(());
                }
                sleep(poll).await;
            }
        })
        .await
        .with_context(|| {
            format!(
                "Debian base repository missing locked packages: {}",
                missing.join(", ")
            )
        })?
    }
}

pub(in crate::e2e) async fn prepare_debian_base(
    args: PrepareDebianBaseArgs,
    root: &Path,
) -> Result<()> {
    let fixture = root.canonicalize()?.join(FIXTURE);
    let lock = fs::read_to_string(fixture.join("lock.tsv")).context("reading Debian seed lock")?;
    let work = tempfile::tempdir()?;
    let private = work.path().canonicalize()?;
    Seed::prepare(
        &Commands::Standalone(&private),
        &fixture,
        &path::absolute(args.cache)?,
        &lock,
    )
    .await?;
    Ok(())
}

pub(in crate::e2e) async fn seed_debian_base(args: SeedDebianBaseArgs, root: &Path) -> Result<()> {
    let token = read_admin_token()?;
    let api = http::credential_url(&args.api)?;
    let api = api.as_str().trim_end_matches('/');
    let client = obs::client(Some(&args.ca))?;
    let fixture = root.canonicalize()?.join(FIXTURE);
    let lock = fs::read_to_string(fixture.join("lock.tsv")).context("reading Debian seed lock")?;
    let work = tempfile::tempdir()?;
    let private = work.path().canonicalize()?;
    let commands = Commands::Standalone(&private);
    let seed = Seed::prepare(&commands, &fixture, &path::absolute(args.cache)?, &lock).await?;
    let request = |method, path: &str| {
        client
            .request(method, format!("{api}{path}"))
            .bearer_auth(&token)
    };
    for (resource, filename, content_type) in [
        ("_meta", "base.xml", "application/xml"),
        ("_config", "prjconf", "text/plain"),
    ] {
        let path = format!("/source/{BASE}/{resource}");
        let status = request(Method::PUT, &path)
            .header("Content-Type", content_type)
            .body(fs::read(fixture.join(filename))?)
            .send()
            .await?
            .status();
        ensure!(status.is_success(), "PUT {path}: {status}");
    }
    seed.upload(&commands, |path| request(Method::PUT, path))
        .await?;
    seed.wait(DEFAULT_POLL, async |path| {
        obs::get(request(Method::GET, path), path).await
    })
    .await
}

impl Run {
    /// Verifies, imports and waits for the locked Debian build root.
    pub(in crate::e2e) async fn debian_seed(&mut self) -> Result<()> {
        let fixture = self.root.join(FIXTURE);
        let lock =
            fs::read_to_string(fixture.join("lock.tsv")).context("reading Debian seed lock")?;
        let seed = Seed::prepare(&Commands::Nightly(self), &fixture, &self.cache, &lock).await?;
        // Downloads and cache verification can outlive the project setup token.
        self.login_admin().await?;
        seed.upload(&Commands::Nightly(self), |path| {
            self.admin_request(Method::PUT, path)
        })
        .await?;
        seed.wait(self.poll, async |path| {
            self.refresh().await?;
            self.get(path).await
        })
        .await?;
        fs::write(self.artifacts.join("debian-seed.tsv"), lock)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHA: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    const PATH: &str = "pool/main/g/gawk/gawk_5.2.1-2_amd64.deb";

    fn row() -> String {
        format!("{PATH}\tgawk\t1:5.2.1-2\tamd64\t3\t{SHA}")
    }

    #[test]
    fn lock_rejects_forged_paths_and_metadata() {
        let row = row();
        for bad in [
            row.replace("/g/gawk/", "/../gawk/"),
            row.replace("/g/gawk/", "/%2f/gawk/"),
            row.replace("\tamd64\t", "\tarm64\t"),
            row.replace("\t3\t", "\t0\t"),
            row.replace("1:5.2.1-2", "1:5.2.1-3"),
            row.replace(SHA, "too short"),
            format!("{row}\n{}", row.replace("5.2.1-2", "5.2.1-3")),
        ] {
            assert!(parse_lock(&bad).is_err(), "accepted bad lock: {bad}");
        }
    }

    #[tokio::test]
    async fn same_length_corruption_is_not_a_cache_hit() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let file = dir.path().join("artifact.deb");
        let blob = Blob::parse("3", SHA)?;
        fs::write(&file, b"abc")?;
        blob.verify(&file, dir.path()).await?;
        fs::write(&file, b"abd")?;
        let error = blob.verify(&file, dir.path()).await.unwrap_err();
        assert!(error.to_string().contains("SHA-256 mismatch"), "{error}");
        Ok(())
    }

    #[test]
    fn signed_index_must_match_every_locked_field() -> Result<()> {
        let lock = row();
        let packages = parse_lock(&lock)?;
        let index = format!(
            "Package: gawk\nVersion: 1:5.2.1-2\nArchitecture: amd64\n\
             Filename: {PATH}\nSize: 3\nSHA256: {SHA}\n\n"
        );
        index_contains(index.as_bytes(), &packages)?;
        for (needle, changed) in [
            (PATH, "pool/main/g/gawk/wrong.deb"),
            ("gawk\n", "other\n"),
            ("1:5.2.1-2", "5.2.1-2"),
            ("amd64\n", "all\n"),
            ("Size: 3", "Size: 4"),
            (SHA, "bad"),
        ] {
            assert!(index_contains(index.replace(needle, changed).as_bytes(), &packages).is_err());
        }
        Ok(())
    }

    #[test]
    fn release_requires_the_pinned_primary_signers() -> Result<()> {
        let signature = |primary| {
            format!("[GNUPG:] VALIDSIG subkey 2026-05-16 1778928903 0 4 0 1 8 00 {primary}\n")
        };
        let valid = SIGNERS.map(signature).concat();
        signing_keys(&valid)?;
        assert!(signing_keys(&signature(SIGNERS[0])).is_err());
        assert!(signing_keys(&valid.replace(SIGNERS[0], "wrong-key")).is_err());
        assert!(signing_keys(&format!("{valid}[GNUPG:] REVKEYSIG rejected\n")).is_err());
        Ok(())
    }

    #[test]
    fn readiness_does_not_accept_a_wrong_length_or_unrelated_binary() -> Result<()> {
        let row = row();
        let packages = parse_lock(&row)?;
        let listing =
            r#"<binarylist><binary filename="gawk_5.2.1-2_amd64.deb" size="3"/></binarylist>"#;
        assert!(missing_packages(listing, &packages)?.is_empty());
        assert_eq!(
            missing_packages(&listing.replace("size=\"3\"", "size=\"4\""), &packages)?,
            [packages[0].filename]
        );
        assert_eq!(
            missing_packages(&listing.replace("gawk_", "other_"), &packages)?,
            [packages[0].filename]
        );
        Ok(())
    }
}
