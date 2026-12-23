use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use reqwest::{Client, Method, StatusCode, redirect};
use tokio::process::Command;
use tokio::time::{sleep, timeout};

use super::{ARCH, BASE, PROJECT, REPO};
use crate::e2e::{Run, exec};

const FIXTURE: &str = "e2e/fixtures/alpine";
const RELEASE: &str = "https://dl-cdn.alpinelinux.org/alpine/v3.22/";
const CACHE: &str = "alpine-3.22-x86_64";
// gcc alone exceeds 50 MiB. Reserve padding and the trailer for GNU cpio.
const MAX_BATCH_BYTES: u64 = 64 * 1024 * 1024;
const CPIO_END_RESERVE: u64 = 1024;
const READY_TIMEOUT: Duration = Duration::from_secs(300);
const VERIFY: &str = r#"
apk --version >&2
sha256sum /etc/apk/keys/*.pub >&2
apk --no-network --keys-dir /etc/apk/keys verify "$@" >&2
apk --no-network --keys-dir /etc/apk/keys index --no-warnings -o /tmp/seed.tar.gz "$@" >&2
tar -xzOf /tmp/seed.tar.gz APKINDEX
"#;

#[derive(Debug)]
struct Package<'a> {
    path: &'a str,
    filename: &'a str,
    name: &'a str,
    version: &'a str,
    arch: &'a str,
    size: u64,
    sha256: &'a str,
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
            Some(sha256),
            None,
        ] = std::array::from_fn(|_| fields.next())
        else {
            bail!("expected six tab-separated lock fields");
        };
        let filename = path
            .strip_prefix("main/x86_64/")
            .context("expected an Alpine main/x86_64 package path")?;
        let (upstream, release) = version.rsplit_once("-r").context("missing APK release")?;
        ensure!(
            name.as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphanumeric)
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"+-._".contains(&b))
                && upstream.as_bytes().first().is_some_and(u8::is_ascii_digit)
                && upstream
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._".contains(&b))
                && !release.is_empty()
                && release.bytes().all(|b| b.is_ascii_digit())
                && matches!(arch, ARCH | "noarch")
                && filename.len() <= 255
                && filename == format!("{name}-{version}.apk"),
            "invalid APK name, version, architecture, or filename: {filename}"
        );
        ensure!(
            sha256.len() == 64
                && sha256
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "invalid Alpine package SHA-256"
        );
        let size: u64 = size.parse().context("invalid Alpine package size")?;
        ensure!(
            (1..MAX_BATCH_BYTES).contains(&size),
            "invalid Alpine package size: {size}"
        );
        let package = Self {
            path,
            filename,
            name,
            version,
            arch,
            size,
            sha256,
        };
        ensure!(
            package.cpio_size() <= MAX_BATCH_BYTES - CPIO_END_RESERVE,
            "Alpine package too large for CPIO upload: {filename}"
        );
        Ok(package)
    }

    fn cpio_size(&self) -> u64 {
        (110 + self.filename.len() as u64 + 1).next_multiple_of(4) + self.size.next_multiple_of(4)
    }

    async fn verify_bytes(&self, path: &Path, private: &Path) -> Result<()> {
        let metadata = fs::symlink_metadata(path)?;
        ensure!(
            metadata.is_file() && metadata.len() == self.size,
            "{} is not a regular file of {} bytes",
            path.display(),
            self.size
        );
        let output =
            exec::capture(Command::new("sha256sum").arg("--zero").arg(path), private).await?;
        ensure!(
            output.status.success(),
            "sha256sum failed: {}",
            path.display()
        );
        ensure!(
            output.stdout.split(|&b| b == b' ').next() == Some(self.sha256.as_bytes()),
            "SHA-256 mismatch: {}",
            path.display()
        );
        Ok(())
    }

    async fn stage(
        &self,
        run: &Run,
        client: &Client,
        cache: &Path,
        staging: &Path,
    ) -> Result<bool> {
        let cached = cache.join(self.filename);
        let staged = staging.join(self.filename);
        if fs::symlink_metadata(&cached).is_ok_and(|metadata| metadata.is_file()) {
            fs::hard_link(&cached, &staged)?;
            if self.verify_bytes(&staged, &run.private).await.is_ok() {
                return Ok(false);
            }
            fs::remove_file(&staged)?;
        }

        let url = format!("{RELEASE}{}", self.path);
        let mut response = client.get(&url).send().await?;
        ensure!(
            response.status() == StatusCode::OK,
            "GET {url}: {}",
            response.status()
        );
        let mut download = tempfile::NamedTempFile::new_in(staging)?;
        let mut remaining = self.size;
        while let Some(chunk) = response.chunk().await? {
            remaining = remaining
                .checked_sub(chunk.len() as u64)
                .with_context(|| format!("{url} exceeds its locked size"))?;
            download.write_all(&chunk)?;
        }
        ensure!(remaining == 0, "truncated Alpine package: {url}");
        self.verify_bytes(download.path(), &run.private).await?;
        download.persist(staged)?;
        Ok(true)
    }
}

fn parse_lock(lock: &str) -> Result<Vec<Package<'_>>> {
    let mut packages = Vec::new();
    let mut names = HashSet::new();
    for (index, line) in lock.lines().enumerate() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let package =
            Package::parse(line).with_context(|| format!("Alpine lock line {}", index + 1))?;
        ensure!(
            names.insert(package.name),
            "duplicate Alpine package: {}",
            package.name
        );
        packages.push(package);
    }
    ensure!(!packages.is_empty(), "Alpine seed lock is empty");
    Ok(packages)
}

fn check_metadata(index: &str, packages: &[Package<'_>]) -> Result<()> {
    let mut missing: HashMap<_, _> = packages.iter().map(|p| (p.name, p)).collect();
    for stanza in index.split("\n\n").filter(|stanza| !stanza.is_empty()) {
        let (mut name, mut version, mut arch, mut size) = (None, None, None, None);
        for line in stanza.lines() {
            let (key, value) = line
                .split_once(':')
                .context("invalid native APKINDEX field")?;
            let field = match key {
                "P" => &mut name,
                "V" => &mut version,
                "A" => &mut arch,
                "S" => &mut size,
                _ => continue,
            };
            ensure!(
                field.replace(value).is_none(),
                "duplicate native APKINDEX field: {key}"
            );
        }
        let name = name.context("native APKINDEX stanza lacks a package name")?;
        let package = missing
            .remove(name)
            .with_context(|| format!("unexpected or duplicate package from apk index: {name}"))?;
        ensure!(
            version == Some(package.version)
                && arch == Some(package.arch)
                && size.and_then(|value| value.parse().ok()) == Some(package.size),
            "native APKINDEX metadata does not match the lock for {}",
            package.filename
        );
    }
    ensure!(
        missing.is_empty(),
        "native APKINDEX missing packages: {:?}",
        missing.keys()
    );
    Ok(())
}

fn missing_binaries<'a>(listing: &str, packages: &[Package<'a>]) -> Result<Vec<&'a str>> {
    let document = roxmltree::Document::parse(listing).context("parsing Alpine base binarylist")?;
    let root = document.root_element();
    ensure!(
        root.has_tag_name("binarylist"),
        "expected Alpine base binarylist"
    );
    let mut present = HashMap::new();
    for binary in root.children().filter(|node| node.has_tag_name("binary")) {
        let name = binary
            .attribute("filename")
            .context("Alpine binary without filename")?;
        let size = binary
            .attribute("size")
            .context("Alpine binary without size")?
            .parse::<u64>()?;
        ensure!(
            present.insert(name, size).is_none(),
            "duplicate Alpine binary: {name}"
        );
    }
    let missing = packages
        .iter()
        .filter(|p| present.remove(p.filename) != Some(p.size))
        .map(|p| p.filename)
        .collect();
    ensure!(
        present.is_empty(),
        "unexpected Alpine base binaries: {:?}",
        present.keys()
    );
    Ok(missing)
}

impl Run {
    pub(in crate::e2e) async fn alpine_projects(&mut self) -> Result<()> {
        self.exec(
            Command::new("sha256sum")
                .current_dir(self.root.join(FIXTURE))
                .args(["base.xml", "project.xml", "prjconf", "packages.lock"]),
        )
        .await?;
        self.login_admin().await?;
        self.reset_projects(&[PROJECT, BASE]).await?;
        self.project_meta("prj", BASE, "alpine/base.xml").await?;
        self.project_meta("prjconf", BASE, "alpine/prjconf").await?;
        self.project_meta("prj", PROJECT, "alpine/project.xml")
            .await?;
        self.allow_containers(&[PROJECT]).await
    }

    async fn verify_alpine_seed(&self, staging: &Path, packages: &[Package<'_>]) -> Result<()> {
        let image = self.pinned_image("alpine")?;
        fs::write(
            self.artifacts.join("alpine-seed-image.txt"),
            format!("{image}\n"),
        )?;
        let mut command = Command::new(&self.engine);
        let index = self
            .exec(
                command
                    .args([
                        "run",
                        "--rm",
                        "--platform",
                        "linux/amd64",
                        "--network",
                        "none",
                        "--mount",
                    ])
                    .arg(format!(
                        "type=bind,source={},target=/seed,readonly",
                        staging.canonicalize()?.display()
                    ))
                    .arg(image)
                    .args(["/bin/sh", "-ec", VERIFY, "sh"])
                    .args(packages.iter().map(|p| Path::new("/seed").join(p.filename))),
            )
            .await?;
        check_metadata(&index, packages)?;
        fs::write(self.artifacts.join("alpine-seed-APKINDEX"), index)?;
        Ok(())
    }

    async fn upload_alpine_seed(
        &self,
        path: &str,
        staging: &Path,
        packages: &[Package<'_>],
    ) -> Result<()> {
        let mut remaining = packages;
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
            let (packages, rest) = remaining.split_at(count);
            let mut names = tempfile::NamedTempFile::new_in(&self.private)?;
            for package in packages {
                writeln!(names, "{}", package.filename)?;
            }
            let archive = tempfile::NamedTempFile::new_in(&self.private)?;
            self.exec(
                Command::new("sh")
                    .args(["-c", "cpio -o -H newc < \"$1\" > \"$2\"", "sh"])
                    .arg(names.path())
                    .arg(archive.path())
                    .current_dir(staging),
            )
            .await?;
            let wipe = if batch == 1 { "?wipe=1" } else { "" };
            let upload = format!("{path}/seed-{batch}.cpio{wipe}");
            let response = self
                .admin_request(Method::PUT, &upload)
                .header("Content-Type", "application/x-cpio")
                .body(fs::read(archive.path())?)
                .send()
                .await
                .with_context(|| format!("uploading {upload}"))?;
            let status = response.status();
            if !status.is_success() {
                bail!(
                    "PUT {upload}: {status}: {}",
                    self.scrub(&response.text().await?)
                );
            }
            remaining = rest;
        }
        Ok(())
    }

    /// Seeds the build repository with release-signed, locked Alpine packages.
    pub(in crate::e2e) async fn alpine_seed(&mut self) -> Result<Vec<PathBuf>> {
        let lock = fs::read_to_string(self.root.join(FIXTURE).join("packages.lock"))
            .context("reading Alpine seed lock")?;
        let packages = parse_lock(&lock)?;
        let cache = self.cache.join(CACHE);
        fs::create_dir_all(&cache)?;
        let staging = tempfile::tempdir_in(&cache)?;
        let mirrors = Client::builder()
            .redirect(redirect::Policy::none())
            .timeout(Duration::from_secs(120))
            .build()?;
        let mut downloads = Vec::new();
        for package in &packages {
            if package
                .stage(self, &mirrors, &cache, staging.path())
                .await
                .with_context(|| format!("checking Alpine package {}", package.filename))?
            {
                downloads.push(package.filename);
            }
        }
        // The same offline trust check runs whether the bytes came from a cache or a mirror.
        self.verify_alpine_seed(staging.path(), &packages).await?;

        let path = format!("/build/{BASE}/{REPO}/{ARCH}/_repository");
        self.login_admin().await?;
        self.upload_alpine_seed(&path, staging.path(), &packages)
            .await?;
        let mut missing = packages.iter().map(|p| p.filename).collect::<Vec<_>>();
        timeout(READY_TIMEOUT, async {
            loop {
                self.refresh().await?;
                let listing = self.get(&path).await?;
                missing = missing_binaries(&listing, &packages)?;
                if missing.is_empty() {
                    fs::write(
                        self.artifacts.join("alpine-seed-binarylist.xml"),
                        self.scrub(&listing),
                    )?;
                    return Ok::<_, anyhow::Error>(());
                }
                sleep(self.poll).await;
            }
        })
        .await
        .with_context(|| {
            format!(
                "Alpine base repository missing locked packages: {}",
                missing.join(", ")
            )
        })??;

        for filename in downloads {
            fs::rename(staging.path().join(filename), cache.join(filename))?;
        }
        fs::write(self.artifacts.join("alpine-seed.tsv"), &lock)?;
        Ok(packages.iter().map(|p| cache.join(p.filename)).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHA: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    fn row(version: &str) -> String {
        format!("main/x86_64/build-base-{version}.apk\tbuild-base\t{version}\tnoarch\t3\t{SHA}")
    }

    #[test]
    fn lock_rejects_malformed_rows_and_duplicate_names() -> Result<()> {
        let good = row("0.5-r3");
        assert_eq!(parse_lock(&good)?[0].filename, "build-base-0.5-r3.apk");
        for bad in [
            good.replace("/build-base-", "/../build-base-"),
            good.replace("/build-base-", "/%2fbuild-base-"),
            good.replace("main/x86_64/", "community/x86_64/"),
            good.replace("\tnoarch\t", "\taarch64\t"),
            good.replace("\t3\t", "\t0\t"),
            good.replace("\t3\t", "\t67108864\t"),
            good.replace(SHA, &SHA.to_uppercase()),
            good.replace("0.5-r3", "0.5-r"),
            format!("{good}\textra"),
            format!("{good}\n{}", row("0.5-r4")),
        ] {
            assert!(parse_lock(&bad).is_err(), "accepted: {bad}");
        }
        assert!(parse_lock("# no packages\n").is_err());
        Ok(())
    }

    #[test]
    fn native_index_must_match_locked_architecture() -> Result<()> {
        let lock = row("0.5-r3");
        let packages = parse_lock(&lock)?;
        let record = "P:build-base\nV:0.5-r3\nA:noarch\nS:3\n\n";
        check_metadata(record, &packages)?;
        assert!(check_metadata(&record.replace("noarch", "x86_64"), &packages).is_err());
        assert!(check_metadata(&record.repeat(2), &packages).is_err());
        Ok(())
    }
}
