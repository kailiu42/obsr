//! Debian 12: compare two build generations through the public flat repository.

mod build;
mod oracle;
mod seed;

use std::fs;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use reqwest::{Method, StatusCode};
use roxmltree::Document;
use tokio::process::Command;
use tokio::time::{sleep, timeout};

use super::{Run, publish};

pub(super) use seed::{prepare_debian_base, seed_debian_base};

pub(super) const PROJECT: &str = "obsr-e2e:debian";
const BASE: &str = "obsr-e2e:debianbase";
const ALIAS: &str = "Type: deb\n";

pub(super) const STEPS: &[(&str, &[&str])] = &[
    ("auth.token", &[]),
    ("osc.whois", &["auth.token"]),
    ("pod.preflight", &["osc.whois"]),
    ("debian.projects", &["pod.preflight"]),
    ("debian.seed", &["debian.projects"]),
    ("debian.dsc", &["debian.seed"]),
    ("debian.build-v1", &["debian.dsc"]),
    ("debian.install-v1", &["debian.build-v1"]),
    ("debian.oracle", &["debian.install-v1"]),
    // Preserve upgrade evidence even when comparison with OBS fails.
    ("debian.support", &["debian.install-v1"]),
    ("debian.build-v2", &["debian.support"]),
    ("debian.install-v2", &["debian.build-v2"]),
    ("debian.restrict", &["debian.install-v2"]),
];

fn check_format(config: &str) -> Result<()> {
    let directives = config.split("\nMacros:").next().unwrap_or_default();
    for (field, expected) in [
        ("Type", "dsc"),
        ("Binarytype", "deb"),
        ("Repotype", "debian"),
    ] {
        let actual = directives
            .lines()
            .rev()
            .filter_map(|line| line.split_once(':'))
            .find(|(name, _)| name.trim().eq_ignore_ascii_case(field))
            .map(|(_, value)| value.trim());
        ensure!(
            actual == Some(expected),
            "expected effective {field}: {expected}, got {actual:?}"
        );
    }
    Ok(())
}

enum SourceAccess {
    Open,
    Restricted,
}

fn check_project_meta(xml: &str, access: SourceAccess) -> Result<()> {
    let doc = Document::parse(xml).context("invalid Debian project metadata XML")?;
    let project = doc.root_element();
    ensure!(
        project.has_tag_name("project") && project.attribute("name") == Some(PROJECT),
        "expected metadata for project {PROJECT}"
    );
    let people = || {
        project
            .children()
            .filter(|node| node.has_tag_name("person"))
    };
    ensure!(
        !people().any(|node| node.attribute("userid") == Some("bob")),
        "project {PROJECT} unexpectedly grants bob a role"
    );
    for role in ["maintainer", "reader"] {
        ensure!(
            people().any(|node| node.attribute("userid") == Some("obsr-e2e")
                && node.attribute("role") == Some(role)),
            "project {PROJECT} does not grant obsr-e2e the {role} role"
        );
    }

    let mut flags = project
        .children()
        .filter(|node| node.has_tag_name("sourceaccess"));
    match access {
        SourceAccess::Open => ensure!(
            flags.next().is_none(),
            "expected open source access for project {PROJECT}"
        ),
        SourceAccess::Restricted => ensure!(
            flags.next().is_some_and(|flag| {
                let mut rules = flag.children().filter(|node| node.is_element());
                rules.next().is_some_and(|rule| {
                    rule.has_tag_name("disable")
                        && rule.attribute("repository").is_none()
                        && rule.attribute("arch").is_none()
                }) && rules.next().is_none()
            }) && flags.next().is_none(),
            "expected project-wide source access disable for {PROJECT}"
        ),
    }
    Ok(())
}

// This is only the generation fence. The native clients independently verify
// the signed indexes, file paths and every digest before accepting a snapshot.
fn current_packages(packages: &str, manifest: &str) -> bool {
    let mut count = 0;
    for line in manifest.lines() {
        let Some((hash, name)) = line.split_once('\t') else {
            return false;
        };
        if !name.ends_with(".deb") {
            continue;
        }
        count += 1;
        if !packages.split("\n\n").any(|entry| {
            entry.lines().any(|line| {
                line.strip_prefix("Filename: ")
                    .and_then(|path| path.rsplit('/').next())
                    == Some(name)
            }) && entry
                .lines()
                .any(|line| line.strip_prefix("SHA256: ") == Some(hash))
        }) {
            return false;
        }
    }
    count > 0
}

impl Run {
    pub(super) async fn debian_projects(&mut self) -> Result<()> {
        let fixtures = self.root.join("e2e/fixtures/debian");
        self.exec(
            Command::new("bash")
                .arg(fixtures.join("recipes/prepare.sh"))
                .arg(&self.private),
        )
        .await?;
        let mut inputs = vec![
            fixtures.join("prjconf"),
            fixtures.join("base.xml"),
            fixtures.join("project.xml"),
            fixtures.join("lock.tsv"),
            fixtures.join("seed-keyring.asc"),
        ];
        for generation in ["sources", "v2", "legacy"] {
            for package in fs::read_dir(self.private.join(generation))? {
                for file in fs::read_dir(package?.path())? {
                    inputs.push(file?.path());
                }
            }
        }
        inputs.sort();
        self.exec(Command::new("sha256sum").args(inputs)).await?;
        self.login_admin().await?;
        self.reset_projects(&[PROJECT, BASE]).await?;
        self.project_meta("prj", BASE, "debian/base.xml").await?;
        self.project_meta("prjconf", BASE, "debian/prjconf").await?;
        self.project_meta("prj", PROJECT, "debian/project.xml")
            .await?;
        self.require_pod_policy(&[PROJECT]).await?;
        let meta = self
            .admin_request(Method::GET, &format!("/source/{PROJECT}/_meta"))
            .send()
            .await?
            .error_for_status()?
            .text()
            .await?;
        check_project_meta(&meta, SourceAccess::Open).context("Debian project after creation")?;
        self.pin_project_key(PROJECT, "apt").await
    }

    pub(super) async fn debian_dsc(&mut self) -> Result<()> {
        let base = fs::read_to_string(self.root.join("e2e/fixtures/debian/prjconf"))?;
        ensure!(
            self.get(&format!("/source/{BASE}/_config")).await? == base,
            "base prjconf changed"
        );
        let path = format!("/build/{PROJECT}/standard/_buildconfig");
        let config = self.get(&path).await?;
        check_format(&config)?;
        fs::write(self.artifacts.join("dsc-buildconfig"), self.scrub(&config))?;
        self.debian_bootstrap_support().await?;
        self.refresh().await?;
        let raw = format!("/source/{PROJECT}/_config");
        self.request(Method::PUT, &raw)
            .header("Content-Type", "text/plain")
            .body(ALIAS)
            .send()
            .await?
            .error_for_status()?;
        ensure!(
            self.get(&raw).await? == ALIAS,
            "Type: deb was rewritten in _config"
        );
        let effective = self.get(&path).await?;
        check_format(&effective)?;
        fs::write(
            self.artifacts.join("deb-buildconfig"),
            self.scrub(&effective),
        )?;
        Ok(())
    }

    async fn debian_url(&self) -> Result<String> {
        let url = publish::repository_url(&self.get("/configuration").await?, PROJECT)?;
        ensure!(
            url == format!(
                "{}/obsr-e2e:/debian/standard",
                self.download_url.as_str().trim_end_matches('/')
            ),
            "unexpected Debian publication URL"
        );
        Ok(url)
    }

    async fn wait_debian_publication(
        &mut self,
        url: &str,
        phase: &str,
        manifest: &str,
    ) -> Result<()> {
        loop {
            self.refresh().await?;
            let result = self.get(&format!("/build/{PROJECT}/_result")).await?;
            if publish::is_published(&result, PROJECT)? {
                let packages = self.client.get(format!("{url}/Packages")).send().await?;
                if packages.status() != StatusCode::NOT_FOUND
                    && current_packages(&packages.error_for_status()?.text().await?, manifest)
                {
                    let sources = self
                        .client
                        .get(format!("{url}/Sources"))
                        .send()
                        .await?
                        .error_for_status()?
                        .bytes()
                        .await?;
                    if sources.is_empty() == (phase == "restricted") {
                        fs::write(
                            self.artifacts.join(format!("{phase}-published.xml")),
                            self.scrub(&result),
                        )?;
                        let dir = self.private.join("apt").join(phase);
                        fs::create_dir(&dir)?;
                        fs::write(dir.join("Sources"), sources)?;
                        if phase == "v1" {
                            for name in [
                                "Release",
                                "InRelease",
                                "Release.gpg",
                                "Packages",
                                "Packages.gz",
                                "Sources.gz",
                            ] {
                                let bytes = self
                                    .client
                                    .get(format!("{url}/{name}"))
                                    .send()
                                    .await?
                                    .error_for_status()?
                                    .bytes()
                                    .await?;
                                fs::write(dir.join(name), bytes)?;
                            }
                        }
                        return Ok(());
                    }
                }
            }
            sleep(self.poll).await;
        }
    }

    pub(super) async fn debian_install(&mut self, phase: &str) -> Result<()> {
        let url = self.debian_url().await?;
        let work = self.private.join("apt");
        let manifest = fs::read_to_string(work.join("expected.tsv"))?;
        fs::write(
            self.artifacts.join(format!("{phase}-expected.tsv")),
            &manifest,
        )?;
        timeout(
            Duration::from_secs(600),
            self.wait_debian_publication(&url, phase, &manifest),
        )
        .await
        .context("waiting for the current Debian publication")??;
        let image = self.pinned_image("debian")?;
        for mode in ["direct", "detached"] {
            let mut cmd = Command::new(&self.engine);
            cmd.args(["run", "--rm", "--network", "host"]);
            if let Some(host) = publish::loopback_host(&self.download_url) {
                cmd.arg("--add-host").arg(host);
            }
            for (path, target) in [
                (&work, "/input"),
                (&self.root.join("e2e/container"), "/scripts"),
            ] {
                cmd.arg("--mount").arg(format!(
                    "type=bind,source={},target={target},readonly",
                    path.display()
                ));
            }
            cmd.args([&image, "bash", "/scripts/verify-apt.sh", &url, phase, mode]);
            fs::write(
                self.artifacts.join(format!("{phase}-{mode}-client.txt")),
                format!("{image} bash /scripts/verify-apt.sh {url} {phase} {mode}\n"),
            )?;
            self.exec(&mut cmd).await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROJECT_META: &str = include_str!("../../../e2e/fixtures/debian/project.xml");

    #[test]
    fn project_roles_survive_reordering_and_source_restriction() -> Result<()> {
        check_project_meta(PROJECT_META, SourceAccess::Open)?;
        let reordered = PROJECT_META
            .replace(r#"role="maintainer""#, r#"role="swap""#)
            .replace(r#"role="reader""#, r#"role="maintainer""#)
            .replace(r#"role="swap""#, r#"role="reader""#);
        check_project_meta(&reordered, SourceAccess::Open)?;
        let restricted = reordered.replace(
            "</project>",
            "<sourceaccess><disable/></sourceaccess></project>",
        );
        check_project_meta(&restricted, SourceAccess::Restricted)?;
        assert!(check_project_meta(&restricted, SourceAccess::Open).is_err());
        Ok(())
    }

    #[test]
    fn project_meta_rejects_role_drift_and_ineffective_restriction() {
        for role in ["reader", "maintainer"] {
            let person = format!(r#"<person userid="obsr-e2e" role="{role}"/>"#);
            for replacement in [
                String::new(),
                person.replace("obsr-e2e", "another-user"),
                format!("<nested>{person}</nested>"),
            ] {
                let invalid = PROJECT_META.replace(&person, &replacement);
                assert!(check_project_meta(&invalid, SourceAccess::Open).is_err());
            }
        }
        for invalid in [
            PROJECT_META.replace(
                "</project>",
                r#"<person userid="bob" role="reader"/></project>"#,
            ),
            PROJECT_META.replace(PROJECT, BASE),
        ] {
            assert!(check_project_meta(&invalid, SourceAccess::Open).is_err());
        }
        for flag in [
            "",
            "<sourceaccess><enable/></sourceaccess>",
            r#"<sourceaccess><disable repository="other"/></sourceaccess>"#,
        ] {
            let invalid = PROJECT_META.replace("</project>", &format!("{flag}</project>"));
            assert!(check_project_meta(&invalid, SourceAccess::Restricted).is_err());
        }
    }

    #[test]
    fn inherited_dsc_must_not_mask_an_unnormalized_override() {
        let config = "Type: dsc\nBinarytype: deb\nRepotype: debian\n";
        assert!(check_format(&format!("{config}Type: deb\n")).is_err());
        assert!(check_format(&format!("{config}Macros:\nType: deb\n")).is_ok());
    }

    #[test]
    fn stale_package_cannot_borrow_digest_from_another_stanza() {
        let old = "Filename: amd64/app.deb\nSHA256: old\n\nFilename: all/data.deb\nSHA256: new\n";
        assert!(!current_packages(old, "new\tapp.deb"));
        assert!(current_packages(old, "old\tapp.deb\nnew\tdata.deb"));
    }
}
