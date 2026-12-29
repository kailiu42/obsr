//! Alpine 3.22 publishes signed APK v2 through the public repository.

mod build;
mod oracle;
mod seed;

use std::fs;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use reqwest::{Method, StatusCode};
use roxmltree::Document;
use tokio::process::Command;
use tokio::time::{sleep, timeout};

use super::{Run, publish, trust};

pub(super) const PROJECT: &str = "obsr-e2e:alpine";
const BASE: &str = "obsr-e2e:alpinebase";
const MISSING_FORMAT: &str = "obsr-e2e:alpine-no-repotype";
const ARCH: &str = "x86_64";
const REPO: &str = "standard";
const INDEX: &str = "APKINDEX.tar.gz";
const APP: &str = "obsr-app-";

pub(super) const STEPS: &[(&str, &[&str])] = &[
    ("auth.token", &[]),
    ("osc.whois", &["auth.token"]),
    ("pod.preflight", &["osc.whois"]),
    ("alpine.projects", &["pod.preflight"]),
    ("alpine.seed", &["alpine.projects"]),
    ("alpine.key", &["alpine.projects"]),
    ("alpine.explicit-repotype", &["alpine.projects"]),
    ("alpine.build-v1", &["alpine.seed", "alpine.key"]),
    ("alpine.install-v1", &["alpine.build-v1"]),
    ("alpine.oracle", &["alpine.install-v1"]),
    ("alpine.build-v2", &["alpine.install-v1"]),
    ("alpine.install-v2", &["alpine.build-v2"]),
    ("alpine.withdraw", &["alpine.install-v2"]),
];

fn apk_key_filename(listing: &str) -> Result<String> {
    let mut primary = listing
        .lines()
        .find(|line| line.starts_with("pub:"))
        .context("missing primary key")?
        .split(':');
    ensure!(primary.nth(3) == Some("1"), "expected an RSA primary key");
    let seconds = primary
        .nth(1)
        .context("missing key creation time")?
        .parse::<u32>()?;
    let mut user_ids = listing.lines().filter(|line| line.starts_with("uid:"));
    let user_id = user_ids
        .next()
        .and_then(|line| line.split(':').nth(9))
        .context("missing key user ID")?
        .replace("\\x3a", ":");
    ensure!(user_ids.next().is_none(), "ambiguous key user ID");
    let email = match user_id.rsplit_once('<') {
        Some((_, mailbox)) => mailbox.strip_suffix('>').context("malformed key mailbox")?,
        None => &user_id,
    };
    let (local, domain) = email.split_once('@').context("missing key mailbox")?;
    ensure!(
        !local.is_empty()
            && !domain.is_empty()
            && local
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".:+_-".contains(&b))
            && domain
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b)),
        "unsafe APK key basename"
    );
    let name = format!("{email}-{seconds:08x}.rsa.pub");
    ensure!(
        name.len() + ".SIGN.RSA256.".len() <= 100,
        "APK key filename does not fit v2 signature header"
    );
    Ok(name)
}

#[derive(Clone, Copy)]
struct Package<'a> {
    name: &'a str,
    digest: &'a str,
}

fn manifest(text: &str) -> Result<Vec<Package<'_>>> {
    let mut expected = Vec::new();
    for line in text.lines() {
        let (digest, name) = line
            .split_once('\t')
            .context("invalid APK build manifest")?;
        ensure!(
            digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit()),
            "invalid digest for {name}"
        );
        ensure!(
            name.ends_with(".apk")
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
                && !expected.iter().any(|item: &Package<'_>| item.name == name),
            "invalid or duplicate APK filename {name}"
        );
        expected.push(Package { name, digest });
    }
    ensure!(
        expected.len() == 3
            && [APP, "obsr-lib-", "obsr-data-"]
                .iter()
                .all(|prefix| expected
                    .iter()
                    .filter(|p| p.name.starts_with(prefix))
                    .count()
                    == 1),
        "expected one main, one split, and one application APK"
    );
    Ok(expected)
}

impl Run {
    pub(super) async fn alpine_key(&self) -> Result<()> {
        let work = self.private.join("apk");
        fs::create_dir(&work)?;
        fs::copy(self.ca.as_ref().context("missing CA")?, work.join("ca.crt"))?;
        self.request(Method::POST, &format!("/source/{PROJECT}?cmd=createkey"))
            .send()
            .await?
            .error_for_status()?;
        let key_info = self.get(&format!("/source/{PROJECT}/_keyinfo")).await?;
        let key_path = work.join("project.asc");
        fs::write(
            &key_path,
            self.get(&format!("/source/{PROJECT}/_pubkey")).await?,
        )?;

        let home = tempfile::tempdir_in(&self.private)?;
        let gpg = || {
            let mut cmd = Command::new("gpg");
            cmd.args(["--batch", "--no-options", "--homedir"])
                .arg(home.path());
            cmd
        };
        let listing = self
            .exec(gpg().args(["--with-colons", "--show-keys"]).arg(&key_path))
            .await?;
        let fingerprint = trust::project_fingerprint(PROJECT, &key_info, &listing)?;
        let name = apk_key_filename(&listing)?;
        self.exec(gpg().arg("--import").arg(&key_path)).await?;
        let ssh = self
            .exec(gpg().args(["--export-ssh-key", &format!("{fingerprint}!")]))
            .await?;
        ensure!(ssh.starts_with("ssh-rsa "), "expected SSH RSA public key");
        let ssh_path = work.join("project.ssh");
        fs::write(&ssh_path, ssh)?;
        let pem = self
            .exec(
                Command::new("ssh-keygen")
                    .args(["-e", "-m", "PKCS8", "-f"])
                    .arg(&ssh_path),
            )
            .await?;
        ensure!(
            pem.starts_with("-----BEGIN PUBLIC KEY-----\n"),
            "expected SPKI public key"
        );
        fs::write(work.join("project-key.pem"), pem)?;
        fs::write(work.join("key-name"), &name)?;
        fs::write(
            self.artifacts.join("alpine-project-key.txt"),
            format!("OpenPGP fingerprint: {fingerprint}\nAPK key filename: {name}\n"),
        )?;
        Ok(())
    }

    pub(super) async fn alpine_explicit_repotype(&self) -> Result<()> {
        let source = format!("/source/{MISSING_FORMAT}");
        let meta = format!(
            r#"<project name="{MISSING_FORMAT}">
  <title>Alpine without Repotype</title><description>Disposable negative configuration.</description>
  <person userid="obsr-e2e" role="maintainer"/>
  <repository name="{REPO}"><arch>{ARCH}</arch></repository>
</project>"#
        );
        let result = async {
            self.admin_request(Method::PUT, &format!("{source}/_meta"))
                .header("Content-Type", "application/xml")
                .body(meta)
                .send()
                .await?
                .error_for_status()?;
            self.request(Method::PUT, &format!("{source}/_config"))
                .body("Type: apk\nBinarytype: apk\nPreinstall: apk-tools\n")
                .send()
                .await?
                .error_for_status()?;
            let path = format!("/build/{MISSING_FORMAT}/{REPO}/{ARCH}/_repository/_buildinfo");
            let response = self
                .request(Method::POST, &path)
                .body("pkgname=repotype-probe\npkgver=1.0\npkgrel=1\narch=\"all\"\n")
                .send()
                .await?;
            let status = response.status();
            let xml = response.text().await?;
            fs::write(
                self.artifacts.join("alpine-no-repotype-buildinfo.xml"),
                self.scrub(&xml),
            )?;
            let doc = Document::parse(&xml)?;
            let root = doc.root_element();
            ensure!(
                ((status == StatusCode::OK && root.has_tag_name("buildinfo"))
                    || (status == StatusCode::BAD_REQUEST && root.has_tag_name("status")))
                    && root.children().any(|node| {
                        matches!(node.tag_name().name(), "error" | "summary" | "details")
                            && node.text().is_some_and(|message| {
                                message.contains("requires explicit Repotype: apk")
                            })
                    }),
                "missing Repotype: apk was not diagnosed ({status})"
            );
            let url = format!(
                "{}/obsr-e2e:/alpine-no-repotype/{REPO}",
                self.download_url.as_str().trim_end_matches('/')
            );
            for file in [
                format!("{ARCH}/{INDEX}"),
                format!("{ARCH}/APKINDEX.adb"),
                "repodata/repomd.xml".into(),
            ] {
                ensure!(
                    self.download_apk(&url, &file).await?.is_none(),
                    "unexpected publication of {file}"
                );
            }
            Ok(())
        }
        .await;
        let cleanup = self
            .admin_request(Method::DELETE, &format!("{source}?force=1"))
            .send()
            .await?;
        ensure!(
            cleanup.status().is_success() || cleanup.status() == StatusCode::NOT_FOUND,
            "deleting Alpine configuration probe: {}",
            cleanup.status()
        );
        result
    }

    async fn download_apk(&self, url: &str, name: &str) -> Result<Option<reqwest::Response>> {
        let response = self.client.get(format!("{url}/{name}")).send().await?;
        match response.status() {
            StatusCode::OK => Ok(Some(response)),
            StatusCode::NOT_FOUND => Ok(None),
            status => anyhow::bail!("GET {url}/{name}: {status}"),
        }
    }

    pub(super) async fn alpine_install(&mut self, phase: &str) -> Result<()> {
        let repo_url = publish::repository_url(&self.get("/configuration").await?, PROJECT)?;
        ensure!(
            repo_url
                == format!(
                    "{}/obsr-e2e:/alpine/{REPO}",
                    self.download_url.as_str().trim_end_matches('/')
                ),
            "unexpected Alpine publication URL"
        );
        let arch_url = format!("{repo_url}/{ARCH}");
        let work = self.private.join("apk");
        let phase_dir = work.join(phase);
        let key = fs::read_to_string(work.join("key-name"))?;
        let withdrawn = phase == "withdrawn";
        let text = fs::read_to_string(
            work.join(if withdrawn { "v2" } else { phase })
                .join("expected.tsv"),
        )?;
        let mut packages = manifest(&text)?;
        let removed = if withdrawn {
            let name = packages
                .iter()
                .position(|p| p.name.starts_with(APP))
                .context("missing app")?;
            let removed = packages.remove(name).name;
            self.request(
                Method::POST,
                &format!(
                    "/build/{PROJECT}?cmd=unpublish&repository={REPO}&arch={ARCH}&package=obsr-app"
                ),
            )
            .send()
            .await?
            .error_for_status()?;
            fs::create_dir(&phase_dir)?;
            fs::write(
                phase_dir.join("expected.tsv"),
                packages
                    .iter()
                    .map(|p| format!("{}\t{}\n", p.digest, p.name))
                    .collect::<String>(),
            )?;
            Some(removed)
        } else {
            None
        };
        let pem = fs::read(work.join("project-key.pem"))?;
        timeout(Duration::from_secs(540), async {
            loop {
                self.refresh().await?;
                let result = self.get(&format!("/build/{PROJECT}/_result")).await?;
                if publish::is_published(&result, PROJECT)?
                    && self
                        .alpine_snapshot(&arch_url, &key, &pem, &phase_dir, &packages, removed)
                        .await?
                {
                    fs::write(
                        self.artifacts.join(format!("alpine-{phase}-result.xml")),
                        self.scrub(&result),
                    )?;
                    break;
                }
                sleep(self.poll).await;
            }
            Ok::<_, anyhow::Error>(())
        })
        .await
        .with_context(|| {
            format!("waiting for signed Alpine {phase} publication matching the build manifest")
        })??;
        ensure!(
            self.download_apk(&arch_url, "APKINDEX.adb")
                .await?
                .is_none(),
            "unexpected v3 index"
        );
        ensure!(
            self.download_apk(&repo_url, "repodata/repomd.xml")
                .await?
                .is_none(),
            "unexpected rpm-md fallback"
        );
        fs::copy(
            phase_dir.join("expected.tsv"),
            self.artifacts.join(format!("alpine-{phase}-published.tsv")),
        )?;
        self.exec(
            Command::new("python3")
                .args(["-B"])
                .arg(self.root.join("e2e/container/verify-apk.py"))
                .arg(&work)
                .args([phase, &key]),
        )
        .await?;

        let image = self.pinned_image("alpine")?;
        let script = self.root.join("e2e/container/verify-apk.sh");
        let mut cmd = Command::new(&self.engine);
        cmd.args([
            "run",
            "--rm",
            "--platform",
            "linux/amd64",
            "--network",
            "host",
        ]);
        if let Some(host) = publish::loopback_host(&self.download_url) {
            cmd.arg("--add-host").arg(host);
        }
        // apk appends its architecture to the repository URL.
        cmd.arg("--mount")
            .arg(format!(
                "type=bind,source={},target=/verify.sh,readonly",
                script.display()
            ))
            .arg("--mount")
            .arg(format!("type=bind,source={},target=/work", work.display()))
            .args([&image, "sh", "/verify.sh", phase, &repo_url, &key]);
        fs::write(
            self.artifacts.join(format!("alpine-{phase}-client.txt")),
            format!("{image} (linux/amd64) sh /verify.sh {phase} {repo_url} {key}\n"),
        )?;
        self.exec(&mut cmd).await?;
        Ok(())
    }

    async fn alpine_snapshot(
        &self,
        url: &str,
        key: &str,
        pem: &[u8],
        dir: &Path,
        packages: &[Package<'_>],
        removed: Option<&str>,
    ) -> Result<bool> {
        let Some(index) = self.download_apk(url, INDEX).await? else {
            return Ok(false);
        };
        if let Some(name) = removed
            && self.download_apk(url, name).await?.is_some()
        {
            return Ok(false);
        }
        let Some(available_key) = self.download_apk(url, key).await? else {
            return Ok(false);
        };
        ensure!(
            available_key.bytes().await?.as_ref() == pem,
            "published APK key does not match authenticated project key"
        );
        let index = index.bytes().await?;
        let mut hash = Command::new("sha256sum");
        hash.current_dir(dir);
        for package in packages {
            let Some(bytes) = self.download_apk(url, package.name).await? else {
                return Ok(false);
            };
            fs::write(dir.join(package.name), bytes.bytes().await?)?;
            hash.arg(package.name);
        }
        let listing = self.exec(&mut hash).await?;
        for (line, package) in listing.lines().zip(packages) {
            if line.split_whitespace().next() != Some(package.digest) {
                return Ok(false);
            }
        }
        ensure!(
            listing.lines().count() == packages.len(),
            "incomplete SHA-256 listing"
        );
        let Some(current) = self.download_apk(url, INDEX).await? else {
            return Ok(false);
        };
        if current.bytes().await? != index {
            return Ok(false);
        }
        fs::write(dir.join(INDEX), index)?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derives_filename_from_authenticated_rsa_identity() -> Result<()> {
        let ids = "pub:-:2048:1:DEAD:10:::\n\
                   uid:-::::10::hash::Project <obsr-e2e\\x3aalpine@example.test>:\n";
        assert_eq!(
            apk_key_filename(ids)?,
            "obsr-e2e:alpine@example.test-0000000a.rsa.pub"
        );
        assert!(apk_key_filename(&ids.replace("alpine@", "/alpine@")).is_err());
        assert!(apk_key_filename(&ids.replace(":2048:1:", ":256:19:")).is_err());
        Ok(())
    }

    #[test]
    fn rejects_paths_and_duplicate_artifacts_in_build_manifest() -> Result<()> {
        let digest = "0".repeat(64);
        let files = format!(
            "{digest}\tobsr-app-1.0-r1.apk\n{digest}\tobsr-lib-1.0-r1.apk\n{digest}\tobsr-data-1.0-r1.apk\n"
        );
        assert_eq!(manifest(&files)?.len(), 3);
        assert!(manifest(&files.replace("obsr-lib-", "../obsr-lib-")).is_err());
        assert!(manifest(&files.replace("obsr-lib-", "obsr-data-")).is_err());
        Ok(())
    }
}
