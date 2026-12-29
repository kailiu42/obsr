use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use reqwest::Url;
use roxmltree::Document;
use serde::Deserialize;
use tokio::process::Command;

use super::Run;

const PROJECT: &str = "obsr-e2e:hello";
const PACKAGE: &str = "obsr-e2e-hello";
const RESULT: &str =
    "/build/obsr-e2e:hello/_result?repository=standard&arch=x86_64&package=obsr-e2e-hello";
const BUILD: &str = "/build/obsr-e2e:hello/standard/x86_64/obsr-e2e-hello";
const SOURCE: &str = "/source/obsr-e2e:hello/obsr-e2e-hello";

#[derive(Deserialize)]
struct Images {
    leap: String,
    fedora: String,
}

struct PackageStatus {
    code: String,
    details: Option<String>,
}

fn package_status(xml: &str) -> Result<Option<PackageStatus>> {
    let doc = Document::parse(xml)?;
    let result = doc.descendants().find(|n| {
        n.has_tag_name("result")
            && n.attribute("project") == Some(PROJECT)
            && n.attribute("repository") == Some("standard")
            && n.attribute("arch") == Some("x86_64")
    });
    Ok(result.and_then(|result| {
        let status = result
            .children()
            .find(|n| n.has_tag_name("status") && n.attribute("package") == Some(PACKAGE))?;
        Some(PackageStatus {
            code: status.attribute("code")?.to_owned(),
            details: status
                .children()
                .find(|n| n.has_tag_name("details"))
                .and_then(|n| n.text())
                .map(str::to_owned),
        })
    }))
}

#[derive(Default)]
struct BuildProgress {
    last: Option<PackageStatus>,
    stuck_since: Option<Instant>,
}

impl BuildProgress {
    fn observe(
        &mut self,
        status: Option<PackageStatus>,
        now: Instant,
        grace: Duration,
    ) -> Result<Option<&str>> {
        let Some(status) = status else {
            self.stuck_since = None;
            return Ok(None);
        };
        if self
            .last
            .as_ref()
            .is_none_or(|last| last.code != status.code)
        {
            self.stuck_since = None;
        }
        if matches!(status.code.as_str(), "unresolvable" | "broken")
            && now.duration_since(*self.stuck_since.get_or_insert(now)) >= grace
        {
            bail!(
                "build stuck in {}: {}",
                status.code,
                status.details.as_deref().unwrap_or("none")
            );
        }
        Ok(Some(self.last.insert(status).code.as_str()))
    }

    fn timeout_message(&self, limit: Duration) -> String {
        let last = match &self.last {
            Some(status) => format!(
                "code={} details={}",
                status.code,
                status.details.as_deref().unwrap_or("none")
            ),
            None => "none".to_owned(),
        };
        format!(
            "timed out after {}s waiting for latest build; last _result: {last}",
            limit.as_secs()
        )
    }
}

pub(super) fn loopback_host(url: &Url) -> Option<String> {
    url.domain().map(|domain| format!("{domain}:127.0.0.1"))
}

pub(super) fn is_published(xml: &str, project: &str) -> Result<bool> {
    let doc = Document::parse(xml)?;
    Ok(doc.descendants().any(|n| {
        n.has_tag_name("result")
            && n.attribute("project") == Some(project)
            && n.attribute("repository") == Some("standard")
            && n.attribute("arch") == Some("x86_64")
            && n.attribute("code") == Some("published")
            && matches!(n.attribute("dirty"), None | Some("false" | "0"))
    }))
}

fn source_md5(xml: &str) -> Result<String> {
    let doc = Document::parse(xml)?;
    let root = doc.root_element();
    ensure!(root.has_tag_name("directory"), "invalid source directory");
    root.attribute("srcmd5")
        .map(str::to_owned)
        .context("source directory has no srcmd5")
}

fn latest_job_matches(xml: &str, md5: &str, status: &str) -> Result<bool> {
    let doc = Document::parse(xml)?;
    ensure!(
        doc.root_element().has_tag_name("jobhistlist"),
        "invalid job history"
    );
    Ok(doc
        .root_element()
        .children()
        .rfind(|n| n.has_tag_name("jobhist") && n.attribute("package") == Some(PACKAGE))
        .is_some_and(|n| n.attribute("srcmd5") == Some(md5) && n.attribute("code") == Some(status)))
}

fn rpm_name(xml: &str) -> Result<String> {
    let doc = Document::parse(xml)?;
    ensure!(
        doc.root_element().has_tag_name("binarylist"),
        "invalid binary list"
    );
    doc.root_element()
        .children()
        .filter(|n| n.has_tag_name("binary"))
        .filter_map(|n| n.attribute("filename"))
        .find(|name| {
            name.starts_with("obsr-e2e-hello-2.0-")
                && name.ends_with(".noarch.rpm")
                && !name.contains('/')
        })
        .map(str::to_owned)
        .context("2.0 noarch RPM missing from binary list")
}

pub(super) fn repository_url(xml: &str, project: &str) -> Result<String> {
    let doc = Document::parse(xml)?;
    let base = doc
        .descendants()
        .find(|n| n.has_tag_name("download_url"))
        .and_then(|n| n.text())
        .context("configuration has no download_url")?
        .trim();
    let parsed = reqwest::Url::parse(base).context("invalid download_url")?;
    ensure!(
        matches!(parsed.scheme(), "http" | "https")
            && parsed.host_str().is_some()
            && parsed.query().is_none()
            && parsed.fragment().is_none(),
        "invalid download_url"
    );
    Ok(format!(
        "{}/{}/standard",
        base.trim_end_matches('/'),
        project_path(project)
    ))
}

fn project_path(project: &str) -> String {
    project.replace(':', ":/")
}

impl Run {
    pub(super) async fn signkey(&self) -> Result<()> {
        self.request(
            reqwest::Method::POST,
            "/source/obsr-e2e:hello?cmd=createkey",
        )
        .send()
        .await?
        .error_for_status()?;
        let key = self.get("/source/obsr-e2e:hello/_pubkey").await?;
        ensure!(
            key.contains("-----BEGIN PGP PUBLIC KEY BLOCK-----"),
            "invalid public key"
        );
        std::fs::write(self.private.join("pubkey.asc"), key)?;
        Ok(())
    }

    pub(super) async fn build_wait(&mut self) -> Result<()> {
        let limit = self.build_timeout;
        let grace = Duration::from_secs(300).min(limit / 2);
        let mut progress = BuildProgress::default();
        tokio::time::timeout(limit, async {
            self.refresh().await?;
            let md5 = source_md5(&self.get(SOURCE).await?)?;
            loop {
                self.refresh().await?;
                let xml = self.get(RESULT).await?;
                let code = progress.observe(package_status(&xml)?, Instant::now(), grace)?;
                if let Some(status @ ("failed" | "succeeded")) = code {
                    // Package history omits failed builds. Job history binds
                    // both outcomes to the source revision that actually ran.
                    let history = self
                        .get(&format!(
                            "/build/{PROJECT}/standard/x86_64/_jobhistory?package={PACKAGE}"
                        ))
                        .await?;
                    if latest_job_matches(&history, &md5, status)? {
                        if status == "succeeded" {
                            return Ok(());
                        }
                        bail!("build failed: {status}");
                    }
                }
                tokio::time::sleep(self.poll).await;
            }
        })
        .await
        .with_context(|| progress.timeout_message(limit))?
    }

    pub(super) async fn succeeded_build_result(&self) -> Result<()> {
        ensure!(
            package_status(&self.get(RESULT).await?)?
                .is_some_and(|status| status.code == "succeeded"),
            "HTTP results did not report a succeeded build for the expected target"
        );
        Ok(())
    }

    pub(super) async fn build_binaries(&self) -> Result<()> {
        let name = rpm_name(&self.get(BUILD).await?)?;
        let bytes = self
            .request(reqwest::Method::GET, &format!("{BUILD}/{name}"))
            .send()
            .await?
            .error_for_status()?
            .bytes()
            .await?;
        ensure!(!bytes.is_empty(), "downloaded RPM is empty");
        std::fs::write(self.private.join("hello.rpm"), bytes)?;
        Ok(())
    }

    pub(super) async fn rpm_k(&self) -> Result<()> {
        self.container("leap", "verify-signature.sh", &["rpm"])
            .await
    }

    pub(super) async fn publish_wait(&mut self) -> Result<()> {
        tokio::time::timeout(Duration::from_secs(10 * 60), async {
            loop {
                self.refresh().await?;
                if is_published(&self.get(RESULT).await?, PROJECT)? {
                    return Ok(());
                }
                tokio::time::sleep(self.poll).await;
            }
        })
        .await
        .context("timed out waiting for publication")?
    }

    pub(super) async fn repomd_sig(&self) -> Result<()> {
        let url = repository_url(&self.get("/configuration").await?, PROJECT)?;
        for name in ["repomd.xml", "repomd.xml.asc", "repomd.xml.key"] {
            let bytes = self
                .client
                .get(format!("{url}/repodata/{name}"))
                .send()
                .await?
                .error_for_status()?
                .bytes()
                .await?;
            ensure!(!bytes.is_empty(), "published {name} is empty");
            std::fs::write(self.private.join(name), bytes)?;
        }
        std::fs::write(self.private.join("repository.url"), &url)?;
        self.container("leap", "verify-signature.sh", &["repomd"])
            .await
    }

    pub(super) async fn zypper(&self) -> Result<()> {
        self.container("leap", "verify-zypper.sh", &[]).await
    }

    pub(super) async fn dnf(&self) -> Result<()> {
        self.container("fedora", "verify-dnf.sh", &[]).await
    }

    async fn container(&self, image: &str, script: &str, args: &[&str]) -> Result<()> {
        let images: Images =
            toml::from_str(&std::fs::read_to_string(self.root.join("e2e/images.toml"))?)?;
        let image = match image {
            "leap" => &images.leap,
            "fedora" => &images.fedora,
            _ => bail!("unknown image"),
        };
        let mut command = Command::new(&self.engine);
        command.args(["run", "--rm", "--network", "host"]);
        if let Some(host) = loopback_host(&self.download_url) {
            command.arg("--add-host").arg(host);
        }
        let script_path = self.root.join("e2e/container").join(script);
        mount(&mut command, &script_path, "/verify.sh")?;
        for name in [
            "pubkey.asc",
            "hello.rpm",
            "repomd.xml",
            "repomd.xml.asc",
            "repomd.xml.key",
            "repository.url",
        ] {
            let path = self.private.join(name);
            if path.exists() {
                mount(&mut command, &path, &format!("/input/{name}"))?;
            }
        }
        if let Some(ca) = &self.ca {
            mount(&mut command, ca, "/input/ca.crt")?;
        }
        command
            .arg(image)
            .args(["/bin/sh", "/verify.sh"])
            .args(args);
        self.exec(&mut command).await?;
        Ok(())
    }
}

fn mount(command: &mut Command, source: &Path, destination: &str) -> Result<()> {
    let source = source.canonicalize()?;
    command.arg("--mount").arg(format!(
        "type=bind,source={},target={destination},readonly",
        source.display()
    ));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn result_selects_the_correct_package_and_repository() {
        let xml = r#"<resultlist><result project="other" repository="standard" arch="x86_64" code="published"><status package="obsr-e2e-hello" code="failed"/></result><result project="obsr-e2e:hello" repository="standard" arch="x86_64" code="building"><status package="other" code="succeeded"/><status package="obsr-e2e-hello" code="building"/></result></resultlist>"#;
        let status = package_status(xml).expect("valid result").expect("status");
        assert_eq!(status.code, "building");
        assert!(status.details.is_none());
        assert!(!is_published(xml, PROJECT).expect("valid result"));
        assert!(package_status("<broken").is_err());
    }

    #[test]
    fn build_diagnostics_track_only_continuous_failures() -> Result<()> {
        let mut progress = BuildProgress::default();
        let start = Instant::now();
        let grace = Duration::from_secs(1);
        assert_eq!(
            progress.timeout_message(grace),
            "timed out after 1s waiting for latest build; last _result: none"
        );
        let xml = r#"<result project="obsr-e2e:hello" repository="standard" arch="x86_64"><status package="obsr-e2e-hello" code="broken"><details>missing spec</details></status></result>"#;
        progress.observe(
            package_status(&xml.replace("broken", "unresolvable"))?,
            start,
            grace,
        )?;
        progress.observe(package_status(xml)?, start + grace, grace)?;
        progress.observe(None, start + grace * 2, grace)?;
        assert_eq!(
            progress.timeout_message(grace * 2),
            "timed out after 2s waiting for latest build; last _result: code=broken details=missing spec"
        );
        progress.observe(package_status(xml)?, start + grace * 3, grace)?;
        let error = progress
            .observe(package_status(xml)?, start + grace * 4, grace)
            .expect_err("continuous broken status");
        assert_eq!(error.to_string(), "build stuck in broken: missing spec");
        Ok(())
    }

    #[test]
    fn only_download_domains_need_loopback_mapping() -> Result<()> {
        assert_eq!(
            loopback_host(&Url::parse("https://download.example.test:8443/repos")?).as_deref(),
            Some("download.example.test:127.0.0.1")
        );
        for url in ["http://127.0.0.1", "http://[::1]"] {
            assert!(loopback_host(&Url::parse(url)?).is_none());
        }
        Ok(())
    }

    #[test]
    fn latest_history_must_match_current_source() {
        let history = r#"<jobhistlist><jobhist package="obsr-e2e-hello" srcmd5="old" code="succeeded"/><jobhist package="obsr-e2e-hello" srcmd5="new" code="failed"/></jobhistlist>"#;
        assert!(latest_job_matches(history, "new", "failed").expect("valid history"));
        assert!(!latest_job_matches(history, "old", "succeeded").expect("valid history"));
        assert!(!latest_job_matches(history, "new", "succeeded").expect("valid history"));
        assert_eq!(
            source_md5(r#"<directory srcmd5="new"/>"#).expect("valid source"),
            "new"
        );
    }

    #[test]
    fn selects_only_version_two_binary() {
        let xml = r#"<binarylist><binary filename="obsr-e2e-hello-1.0-1.noarch.rpm"/><binary filename="obsr-e2e-hello-2.0-1.src.rpm"/><binary filename="obsr-e2e-hello-2.0-1.noarch.rpm"/></binarylist>"#;
        assert_eq!(
            rpm_name(xml).expect("matching rpm"),
            "obsr-e2e-hello-2.0-1.noarch.rpm"
        );
    }

    #[test]
    fn download_url_uses_obs_project_path() {
        assert_eq!(project_path("a:b:c"), "a:/b:/c");
        assert_eq!(repository_url("<configuration><download_url>https://example.test/repos/</download_url></configuration>", PROJECT).expect("valid repository"), "https://example.test/repos/obsr-e2e:/hello/standard");
        assert!(repository_url("<configuration><download_url>https://example.test/?q=x</download_url></configuration>", PROJECT).is_err());
    }
}
