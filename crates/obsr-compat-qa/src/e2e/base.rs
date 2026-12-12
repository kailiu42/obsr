use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use reqwest::{Method, StatusCode};
use tokio::process::Command;

use super::Run;

const REPOSITORY: &str = "https://download.opensuse.org/distribution/leap/16.0/repo/oss/";
const BUILD_PATH: &str = "/build/obsr-e2e:base/standard/x86_64/_repository";

struct Package {
    path: String,
    sha256: String,
    repository_name: String,
}

impl Package {
    fn filename(&self) -> &str {
        self.path
            .rsplit('/')
            .next()
            .expect("validated package path")
    }
}

fn read_lock(root: &Path) -> Result<Vec<Package>> {
    let text = fs::read_to_string(root.join("e2e/fixtures/base/rpms.lock"))?;
    let mut packages = Vec::new();
    let mut names = HashSet::new();
    for (index, line) in text.lines().enumerate() {
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<_> = line.split('\t').collect();
        ensure!(fields.len() == 3, "invalid lock line {}", index + 1);
        let (nevra, path, sha256) = (fields[0], fields[1], fields[2]);
        let Some((arch, file)) = path.split_once('/') else {
            bail!("invalid package path {path}");
        };
        ensure!(
            matches!(arch, "x86_64" | "noarch")
                && file.ends_with(".rpm")
                && !file.contains('/')
                && file == format!("{nevra}.rpm")
                && nevra.ends_with(&format!(".{arch}"))
                && file
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._+-~".contains(&b)),
            "invalid package path or NEVRA: {path}"
        );
        ensure!(
            sha256.len() == 64
                && sha256
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "invalid sha256 for {path}"
        );
        // The _repository listing exposes :full names, not upload filenames.
        let name = nevra
            .strip_suffix(&format!(".{arch}"))
            .and_then(|value| value.rsplit_once('-'))
            .and_then(|(value, release)| (!release.is_empty()).then_some(value))
            .and_then(|value| value.rsplit_once('-'))
            .filter(|(name, version)| !name.is_empty() && !version.is_empty())
            .map(|(name, _)| name)
            .with_context(|| format!("invalid NEVRA: {nevra}"))?;
        ensure!(names.insert(name), "duplicate package {name}");
        packages.push(Package {
            path: path.into(),
            sha256: sha256.into(),
            repository_name: format!("{name}.rpm"),
        });
    }
    ensure!(!packages.is_empty(), "base package lock is empty");
    Ok(packages)
}

impl Run {
    pub(super) async fn base_upload(&mut self) -> Result<()> {
        let packages = read_lock(&self.root)?;
        fs::create_dir_all(&self.cache)?;
        let rpmdb = self.private.join("rpmdb");
        fs::create_dir_all(&rpmdb)?;
        let keys = self.root.join("e2e/fixtures/base/keys");
        let mut key_count = 0;
        for entry in fs::read_dir(keys)? {
            let path = entry?.path();
            if path.extension().is_some_and(|ext| ext == "asc") {
                self.exec(
                    Command::new("rpmkeys")
                        .arg("--dbpath")
                        .arg(&rpmdb)
                        .arg("--import")
                        .arg(path),
                )
                .await?;
                key_count += 1;
            }
        }
        ensure!(key_count != 0, "no base repository signing keys");
        // The public mirror redirector needs redirects, unlike authenticated OBS requests.
        let mirrors = reqwest::Client::builder()
            .timeout(Duration::from_secs(120))
            .build()?;
        let repository =
            std::env::var("OBSR_E2E_BASE_REPOSITORY").unwrap_or_else(|_| REPOSITORY.to_owned());
        for package in &packages {
            let cached = self.cache.join(package.filename());
            if cached.exists() {
                if self.verify_base_rpm(package, &cached, &rpmdb).await.is_ok() {
                    continue;
                }
                fs::remove_file(&cached)?;
            }
            let url = format!("{repository}{}", package.path);
            let response = mirrors
                .get(&url)
                .send()
                .await
                .context("downloading base RPM")?;
            if response.status() == StatusCode::NOT_FOUND {
                bail!(
                    "base environment baseline expired ({url}); run e2e/scripts/refresh-base-lock.sh"
                );
            }
            let bytes = response.error_for_status()?.bytes().await?;
            let tmp = tempfile::NamedTempFile::new_in(&self.cache)?;
            fs::write(tmp.path(), bytes)?;
            self.verify_base_rpm(package, tmp.path(), &rpmdb).await?;
            tmp.persist(&cached)?;
        }
        let names = self.private.join("base-files");
        fs::write(
            &names,
            packages
                .iter()
                .map(Package::filename)
                .collect::<Vec<_>>()
                .join("\n")
                + "\n",
        )?;
        let archive = self.private.join("base.cpio");
        self.exec(
            Command::new("sh")
                .arg("-c")
                .arg("cpio -o -H newc < \"$1\" > \"$2\"")
                .arg("sh")
                .arg(&names)
                .arg(&archive)
                .current_dir(&self.cache),
        )
        .await?;
        self.refresh().await?;
        let response = self
            .request(Method::PUT, &format!("{BUILD_PATH}/base.cpio"))
            .body(fs::read(&archive)?)
            .send()
            .await?;
        if matches!(
            response.status(),
            StatusCode::METHOD_NOT_ALLOWED
                | StatusCode::UNSUPPORTED_MEDIA_TYPE
                | StatusCode::NOT_IMPLEMENTED
        ) {
            for package in &packages {
                self.refresh().await?;
                self.request(Method::PUT, &format!("{BUILD_PATH}/{}", package.filename()))
                    .body(fs::read(self.cache.join(package.filename()))?)
                    .send()
                    .await?
                    .error_for_status()?;
            }
        } else {
            response.error_for_status()?;
        }
        Ok(())
    }

    async fn verify_base_rpm(&self, package: &Package, path: &Path, rpmdb: &Path) -> Result<()> {
        let digest = self.exec(Command::new("sha256sum").arg(path)).await?;
        ensure!(
            digest.split_whitespace().next() == Some(package.sha256.as_str()),
            "sha256 mismatch for {}",
            package.filename()
        );
        let signature = self
            .exec(
                Command::new("rpmkeys")
                    .arg("--dbpath")
                    .arg(rpmdb)
                    .arg("--checksig")
                    .arg(path),
            )
            .await?;
        ensure!(
            signature.to_ascii_lowercase().contains("signature"),
            "RPM is not signed: {}",
            package.filename()
        );
        Ok(())
    }

    pub(super) async fn base_ready(&mut self) -> Result<()> {
        let packages = read_lock(&self.root)?;
        let deadline = Instant::now() + Duration::from_secs(300);
        loop {
            self.refresh().await?;
            let xml = self.get(BUILD_PATH).await?;
            let document = roxmltree::Document::parse(&xml).context("parsing base binary list")?;
            let present: HashSet<_> = document
                .descendants()
                .filter(|n| n.has_tag_name("binary"))
                .filter_map(|n| n.attribute("filename"))
                .collect();
            let missing: Vec<_> = packages
                .iter()
                .map(|package| package.repository_name.as_str())
                .filter(|name| !present.contains(name))
                .collect();
            if missing.is_empty() {
                return Ok(());
            }
            ensure!(
                Instant::now() < deadline,
                "base repository missing packages: {}",
                missing.join(", ")
            );
            tokio::time::sleep(self.poll).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lock_rejects_invalid_entries() -> Result<()> {
        read_lock(Path::new(env!("CARGO_MANIFEST_DIR")))?;
        let root = tempfile::tempdir()?;
        let dir = root.path().join("e2e/fixtures/base");
        fs::create_dir_all(&dir)?;
        let hash = "a".repeat(64);
        let valid = format!("pkg-1-1.x86_64\tx86_64/pkg-1-1.x86_64.rpm\t{hash}\n");
        for invalid in [
            format!("{valid}{valid}"),
            format!("{valid}pkg-2-1.noarch\tnoarch/pkg-2-1.noarch.rpm\t{hash}\n"),
            format!("pkg-1-1.aarch64\taarch64/pkg-1-1.aarch64.rpm\t{hash}\n"),
            "pkg-1-1.x86_64\tx86_64/pkg-1-1.x86_64.rpm\tbad\n".to_owned(),
        ] {
            fs::write(dir.join("rpms.lock"), invalid)?;
            assert!(read_lock(root.path()).is_err());
        }
        fs::write(dir.join("rpms.lock"), valid)?;
        assert_eq!(read_lock(root.path())?[0].filename(), "pkg-1-1.x86_64.rpm");
        Ok(())
    }
}
