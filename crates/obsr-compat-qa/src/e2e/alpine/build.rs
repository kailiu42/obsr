use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use reqwest::{Method, header};
use roxmltree::{Document, Node};
use tokio::process::Command;
use tokio::time::{sleep, timeout};

use super::{ARCH, PROJECT, REPO};
use crate::{cpio, e2e::Run};

const LIB: &str = "obsr-lib";
const DATA: &str = "obsr-data";
const APP: &str = "obsr-app";
const PACKAGES: [&str; 2] = [LIB, APP];
const LIB_FILES: &[&str] = &["APKBUILD", "obsr.c", "obsr.h"];
const APP_FILES: &[&str] = &["APKBUILD", "main.c"];

impl Run {
    /// Attest the authenticated build independently of the published repository.
    pub(in crate::e2e) async fn alpine_build(&mut self, upgrade: bool) -> Result<()> {
        let (phase, version) = if upgrade {
            ("v2", "2.0")
        } else {
            ("v1", "1.0")
        };
        let target = format!("/build/{PROJECT}/{REPO}/{ARCH}");
        let first = self.private.join("alpine-build-v1");
        let work = self.private.join(format!("alpine-build-{phase}"));
        fs::create_dir(&work)?;
        self.refresh().await?;
        let config = self
            .get(&format!("/build/{PROJECT}/{REPO}/_buildconfig"))
            .await?;
        self.alpine_build_evidence(phase, "buildconfig.txt", &config)?;
        for key in ["Type", "Binarytype", "Repotype"] {
            let value = config
                .lines()
                .filter_map(|line| line.split_once(':'))
                .rfind(|(field, _)| field.trim().eq_ignore_ascii_case(key));
            ensure!(
                value.is_some_and(|(_, value)| value.trim() == "apk"),
                "expected effective {key}: apk"
            );
        }
        fs::write(work.join("buildconfig"), &config)?;
        let app_baseline = if upgrade {
            ensure!(
                config == fs::read_to_string(first.join("buildconfig"))?,
                "effective build configuration changed during the library update"
            );
            let baseline = fs::read_to_string(first.join(format!("{APP}-jobs.xml")))?;
            let current = self.alpine_job_history(&target, APP).await?;
            let doc = Document::parse(&baseline)?;
            let app = latest_job(&doc, APP)?.context("missing v1 app job")?;
            ensure!(
                latest_job(&Document::parse(&current)?, APP)? == Some(app),
                "app job changed before the library update"
            );
            self.alpine_upgrade_library().await?;
            app.counter
        } else {
            self.alpine_submit(LIB, LIB_FILES).await?;
            self.alpine_submit(APP, APP_FILES).await?;
            0
        };

        let mut sources = Vec::with_capacity(PACKAGES.len());
        for package in PACKAGES {
            let xml = self.get(&format!("/source/{PROJECT}/{package}")).await?;
            self.alpine_build_evidence(phase, &format!("{package}-source.xml"), &xml)?;
            let doc = Document::parse(&xml)?;
            let rev = source(&doc)?;
            if upgrade {
                let previous = fs::read_to_string(first.join(format!("{package}-source.xml")))?;
                let previous_doc = Document::parse(&previous)?;
                let previous = source(&previous_doc)?;
                ensure!(
                    if package == LIB {
                        rev.number > previous.number && rev.digest != previous.digest
                    } else {
                        rev == previous
                    },
                    "expected only {LIB} source to advance; {package}: {previous:?} -> {rev:?}"
                );
            }
            fs::write(work.join(format!("{package}-source.xml")), &xml)?;
            sources.push(xml);
        }
        let lib_doc = Document::parse(&sources[0])?;
        let app_doc = Document::parse(&sources[1])?;
        let expected = [
            WantedJob {
                package: LIB,
                source: source(&lib_doc)?,
                source_version: version,
                after: 0,
            },
            WantedJob {
                package: APP,
                source: source(&app_doc)?,
                // This is the unchanged scheduling version, not the native APK version.
                source_version: "1.0",
                after: app_baseline,
            },
        ];
        timeout(
            self.build_timeout,
            self.alpine_wait_builds(phase, &target, &work, &expected),
        )
        .await
        .with_context(|| format!("waiting for Alpine {phase} jobs"))??;

        let mut manifest = String::new();
        for wanted in expected {
            self.refresh().await?;
            let package = wanted.package;
            let path = format!("{target}/{package}");
            let info = self.get(&format!("{path}/_buildinfo")).await?;
            self.alpine_build_evidence(phase, &format!("{package}-buildinfo.xml"), &info)?;
            let info = Document::parse(&info)?;
            let root = info.root_element();
            check_buildinfo(root, &wanted)?;
            let names = if package == LIB {
                vec![apk_name(LIB, version), apk_name(DATA, version)]
            } else {
                check_dependency(root, LIB, version, ARCH)?;
                check_dependency(root, DATA, version, "noarch")?;
                vec![apk_name(APP, version)]
            };
            self.alpine_collect_apks(phase, &path, &work, package, &names, &mut manifest)
                .await?;
        }
        if upgrade {
            let old = fs::read_to_string(first.join("expected.tsv"))?;
            ensure!(
                manifest.lines().all(|line| {
                    let digest = line.split('\t').next();
                    old.lines()
                        .all(|previous| previous.split('\t').next() != digest)
                }),
                "v2 reused a signed v1 package digest"
            );
        }
        fs::write(work.join("expected.tsv"), &manifest)?;
        self.alpine_build_evidence(phase, "build.tsv", &manifest)?;
        let published = self.private.join("apk").join(phase);
        fs::create_dir_all(&published)?;
        fs::write(published.join("expected.tsv"), manifest)?;
        Ok(())
    }

    async fn alpine_submit(&self, package: &str, files: &[&str]) -> Result<()> {
        let meta = format!(
            r#"<package project="{PROJECT}" name="{package}"><title>{package}</title><description>Alpine lifecycle fixture</description></package>"#
        );
        self.request(Method::PUT, &format!("/source/{PROJECT}/{package}/_meta"))
            .header("Content-Type", "application/xml")
            .body(meta)
            .send()
            .await?
            .error_for_status()?;
        self.osc_args(&["co", PROJECT, package], None).await?;
        let wc = self.private.join(PROJECT).join(package);
        let fixture = self.root.join("e2e/fixtures/alpine").join(package);
        for file in files {
            fs::copy(fixture.join(file), wc.join(file))
                .with_context(|| format!("copying Alpine fixture {package}/{file}"))?;
        }
        let mut add = vec!["add"];
        add.extend_from_slice(files);
        self.osc_args(&add, Some(&wc)).await?;
        self.osc_args(&["ci", "-m", "Add Alpine lifecycle fixture"], Some(&wc))
            .await?;
        Ok(())
    }

    async fn alpine_upgrade_library(&self) -> Result<()> {
        let wc = self.private.join(PROJECT).join(LIB);
        let recipe = wc.join("APKBUILD");
        let original = fs::read_to_string(&recipe)?;
        ensure!(
            original
                .lines()
                .filter(|line| *line == "pkgver=1.0")
                .count()
                == 1,
            "expected exactly one v1 library version in APKBUILD"
        );
        fs::write(recipe, original.replacen("pkgver=1.0\n", "pkgver=2.0\n", 1))?;
        self.osc_args(
            &["ci", "-m", "Upgrade Alpine library to 2.0", "APKBUILD"],
            Some(&wc),
        )
        .await?;
        Ok(())
    }

    async fn alpine_job_history(&self, target: &str, package: &str) -> Result<String> {
        self.get(&format!("{target}/_jobhistory?package={package}&limit=1"))
            .await
    }

    async fn alpine_wait_builds(
        &mut self,
        phase: &str,
        target: &str,
        work: &Path,
        expected: &[WantedJob<'_>; 2],
    ) -> Result<()> {
        let query = format!("/build/{PROJECT}/_result?repository={REPO}&arch={ARCH}");
        loop {
            self.refresh().await?;
            let result = self.get(&query).await?;
            let doc = Document::parse(&result)?;
            let mut histories = [None, None];
            for (wanted, found) in expected.iter().zip(&mut histories) {
                let package = wanted.package;
                let Some(code @ ("succeeded" | "failed")) = package_status(&doc, package) else {
                    continue;
                };
                let xml = self.alpine_job_history(target, package).await?;
                let history = Document::parse(&xml)?;
                if latest_job(&history, package)?.is_some_and(|job| wanted.matches(job, code)) {
                    if code == "failed" {
                        self.alpine_build_evidence(phase, "result.xml", &result)?;
                        self.alpine_build_evidence(phase, &format!("{package}-jobs.xml"), &xml)?;
                        let log = self.get(&format!("{target}/{package}/_log?last=1")).await?;
                        self.alpine_build_evidence(phase, &format!("{package}-build.log"), &log)?;
                        bail!("{package} {phase} build failed; see Alpine build evidence");
                    }
                    *found = Some(xml);
                }
            }
            if let [Some(lib), Some(app)] = histories {
                self.alpine_build_evidence(phase, "result.xml", &result)?;
                for (package, xml) in PACKAGES.into_iter().zip([lib, app]) {
                    let name = format!("{package}-jobs.xml");
                    self.alpine_build_evidence(phase, &name, &xml)?;
                    fs::write(work.join(name), xml)?;
                }
                return Ok(());
            }
            sleep(self.poll).await;
        }
    }

    async fn alpine_collect_apks(
        &self,
        phase: &str,
        path: &str,
        work: &Path,
        package: &str,
        names: &[String],
        manifest: &mut String,
    ) -> Result<()> {
        let log = self.get(&format!("{path}/_log?last=1")).await?;
        self.alpine_build_evidence(phase, &format!("{package}-build.log"), &log)?;
        let list = self.get(path).await?;
        self.alpine_build_evidence(phase, &format!("{package}-binaries.xml"), &list)?;
        let list_doc = Document::parse(&list)?;
        let listing = apk_listing(list_doc.root_element(), names)?;
        let mut query = format!("{path}?view=cpio");
        let mut direct = BTreeMap::new();
        for name in names {
            let created = format!("Create {name}");
            ensure!(
                log.lines().any(|line| line.trim_end().ends_with(&created)),
                "{package} build log does not show creation of {name}"
            );
            write!(query, "&binary={name}")?;
            let response = self
                .request(Method::GET, &format!("{path}/{name}"))
                .send()
                .await?
                .error_for_status()?;
            let etag = response
                .headers()
                .get(header::ETAG)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.strip_prefix('"')?.strip_suffix('"'))
                .filter(|value| is_hex(value, 64))
                .with_context(|| format!("missing signed SHA-256 ETag for {name}"))?
                .to_owned();
            let bytes = response.bytes().await?;
            ensure!(
                !bytes.is_empty() && bytes.len() as u64 == listing[name.as_str()],
                "{name} download size differs from listing"
            );
            fs::write(work.join(name), &bytes)?;
            direct.insert(name.as_str(), (etag, bytes));
        }
        let archive = self
            .request(Method::GET, &query)
            .send()
            .await?
            .error_for_status()?
            .bytes()
            .await?;
        let mut seen = BTreeSet::new();
        cpio::for_each_member(&archive, |name, content| {
            let (_, expected) = direct
                .get(name)
                .with_context(|| format!("unexpected CPIO member {name}"))?;
            ensure!(seen.insert(name), "duplicate CPIO member {name}");
            ensure!(
                expected.as_ref() == content,
                "CPIO and direct bytes differ for {name}"
            );
            Ok(())
        })?;
        ensure!(seen.len() == direct.len(), "missing {package} CPIO member");
        let sums = self
            .exec(
                Command::new("sha256sum")
                    .current_dir(work)
                    .arg("--")
                    .args(names),
            )
            .await?;
        for line in sums.lines() {
            let (digest, name) = line.split_once("  ").context("invalid sha256sum line")?;
            let (etag, _) = direct
                .remove(name)
                .context("unexpected sha256sum filename")?;
            ensure!(digest == etag, "signed bytes and ETag differ for {name}");
            writeln!(manifest, "{digest}\t{name}")?;
        }
        ensure!(direct.is_empty(), "missing hashes for {package} APKs");
        Ok(())
    }

    fn alpine_build_evidence(&self, phase: &str, name: &str, text: &str) -> Result<()> {
        fs::write(
            self.artifacts.join(format!("alpine-{phase}-{name}")),
            self.scrub(text),
        )?;
        Ok(())
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Source<'a> {
    number: u64,
    digest: &'a str,
}

fn source<'a>(doc: &'a Document<'_>) -> Result<Source<'a>> {
    let root = doc.root_element();
    ensure!(root.has_tag_name("directory"), "expected source directory");
    Ok(Source {
        number: root
            .attribute("rev")
            .context("missing source revision")?
            .parse()?,
        digest: root
            .attribute("srcmd5")
            .filter(|value| is_hex(value, 32))
            .context("missing source digest")?,
    })
}

struct WantedJob<'a> {
    package: &'static str,
    source: Source<'a>,
    source_version: &'a str,
    after: u64,
}

impl WantedJob<'_> {
    fn matches(&self, job: Job<'_>, code: &str) -> bool {
        job.source == self.source.digest
            && job
                .versrel
                .rsplit_once('-')
                .is_some_and(|(version, _)| version == self.source_version)
            && job.counter > self.after
            && job.code == code
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Job<'a> {
    source: &'a str,
    versrel: &'a str,
    counter: u64,
    code: &'a str,
    end_time: &'a str,
}

fn latest_job<'a>(doc: &'a Document<'_>, package: &str) -> Result<Option<Job<'a>>> {
    let root = doc.root_element();
    ensure!(root.has_tag_name("jobhistlist"), "expected job history");
    let Some(job) = root
        .children()
        .rfind(|node| node.has_tag_name("jobhist") && node.attribute("package") == Some(package))
    else {
        return Ok(None);
    };
    let field = |key| {
        job.attribute(key)
            .with_context(|| format!("{package} job missing {key}"))
    };
    Ok(Some(Job {
        source: field("srcmd5")?,
        versrel: field("versrel")?,
        counter: field("bcnt")?.parse()?,
        code: field("code")?,
        end_time: field("endtime")?,
    }))
}

fn package_status<'a>(doc: &'a Document<'_>, package: &str) -> Option<&'a str> {
    doc.root_element()
        .children()
        .find(|node| {
            node.has_tag_name("result")
                && node.attribute("project") == Some(PROJECT)
                && node.attribute("repository") == Some(REPO)
                && node.attribute("arch") == Some(ARCH)
        })?
        .children()
        .find(|node| node.has_tag_name("status") && node.attribute("package") == Some(package))?
        .attribute("code")
}

fn check_buildinfo(root: Node<'_, '_>, wanted: &WantedJob<'_>) -> Result<()> {
    let field = |tag| root.children().find(|node| node.has_tag_name(tag));
    ensure!(
        root.has_tag_name("buildinfo")
            && root.attribute("project") == Some(PROJECT)
            && root.attribute("repository") == Some(REPO)
            && root.attribute("package") == Some(wanted.package)
            && field("arch").and_then(|node| node.text()) == Some(ARCH)
            && field("srcmd5").and_then(|node| node.text()) == Some(wanted.source.digest)
            && field("rev")
                .and_then(|node| node.text())
                .and_then(|rev| rev.parse().ok())
                == Some(wanted.source.number)
            && field("file").and_then(|node| node.text()) == Some("APKBUILD")
            && field("error").is_none(),
        "wrong _buildinfo for {}",
        wanted.package
    );
    Ok(())
}

fn check_dependency(root: Node<'_, '_>, name: &str, version: &str, arch: &str) -> Result<()> {
    let mut matches = root
        .children()
        .filter(|node| node.has_tag_name("bdep") && node.attribute("name") == Some(name));
    let dep = matches
        .next()
        .with_context(|| format!("_buildinfo missing {name}"))?;
    ensure!(
        matches.next().is_none()
            && dep.attribute("project") == Some(PROJECT)
            && dep.attribute("repository") == Some(REPO)
            && dep.attribute("version") == Some(version)
            && dep.attribute("release") == Some("r1")
            && dep.attribute("arch") == Some(arch)
            && matches!(dep.attribute("notmeta"), None | Some("0"))
            && dep
                .attribute("hdrmd5")
                .is_some_and(|value| is_hex(value, 32)),
        "_buildinfo did not track {name} {version}-r1 ({arch}) from {PROJECT}/{REPO}"
    );
    Ok(())
}

fn apk_name(package: &str, version: &str) -> String {
    format!("{package}-{version}-r1.apk")
}

fn apk_listing<'a>(root: Node<'a, '_>, names: &[String]) -> Result<BTreeMap<&'a str, u64>> {
    ensure!(
        root.has_tag_name("binarylist"),
        "expected build binary list"
    );
    let mut entries = BTreeMap::new();
    for file in root.children().filter(Node::is_element) {
        ensure!(file.has_tag_name("binary"), "unexpected build list element");
        let name = file
            .attribute("filename")
            .context("binary missing filename")?;
        if matches!(name, "_buildenv" | "_statistics") {
            continue;
        }
        ensure!(
            names.iter().any(|expected| name == expected.as_str()),
            "unexpected build artifact {name}"
        );
        let size = file
            .attribute("size")
            .context("binary missing size")?
            .parse()?;
        ensure!(
            entries.insert(name, size).is_none(),
            "duplicate listing for {name}"
        );
    }
    ensure!(entries.len() == names.len(), "missing APK in build listing");
    Ok(entries)
}

fn is_hex(value: &str, len: usize) -> bool {
    value.len() == len && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unchanged_app_source_does_not_make_the_old_job_current() {
        let digest = "5539a5068576cf6a3c13e4023146b583";
        let wanted = WantedJob {
            package: APP,
            source: Source { number: 1, digest },
            source_version: "1.0",
            after: 4,
        };
        let old_job = Job {
            source: digest,
            versrel: "1.0-1",
            counter: 4,
            code: "succeeded",
            end_time: "100",
        };
        assert!(!wanted.matches(old_job, "succeeded"));
        let new_job = Job {
            counter: 5,
            end_time: "200",
            ..old_job
        };
        assert!(wanted.matches(new_job, "succeeded"));
        assert!(!wanted.matches(
            Job {
                code: "failed",
                ..new_job
            },
            "succeeded"
        ));
        assert!(!wanted.matches(
            Job {
                source: "aaf069851fd6c8d9edcd5602cdb90a2a",
                ..new_job
            },
            "succeeded"
        ));
    }
}
