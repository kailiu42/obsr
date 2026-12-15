use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use reqwest::Method;
use roxmltree::{Document, Node};
use tokio::process::Command;
use tokio::time::{sleep, timeout};

use super::PROJECT;
use crate::e2e::Run;

const LIB: &str = "obsr-lib";
const DATA: &str = "obsr-data";
const APP: &str = "obsr-app";
const SOURCES: [&str; 2] = [LIB, APP];
const ARCH: &str = "x86_64";
const REPO: &str = "standard";
const ARCHIVE: &str = ".pkg.tar.zst";

impl Run {
    /// Submit and build one generation, independently of anonymous publication.
    pub(in crate::e2e) async fn arch_build(&mut self, version: &str) -> Result<()> {
        let upgrade = match version {
            "1.0" => false,
            "2.0" => true,
            _ => bail!("unknown Arch build generation {version}"),
        };
        self.refresh().await?;
        let target = format!("/build/{PROJECT}/{REPO}/{ARCH}");
        let dir = self.private.join(format!("arch-build-{version}"));
        fs::create_dir(&dir)?;
        let app_bcnt = if upgrade {
            // Snapshot successes immediately before the only source update.
            let latest = self
                .get(&format!(
                    "{target}/_jobhistory?package={APP}&code=succeeded&limit=1"
                ))
                .await?;
            let baseline = latest_job(&Document::parse(&latest)?, APP)?
                .context("no first-generation app job before the library update")?
                .bcnt;
            self.arch_upgrade_library().await?;
            baseline
        } else {
            self.arch_submit_package(LIB, &["PKGBUILD", "obsr.c", "obsr.h"])
                .await?;
            self.arch_submit_package(APP, &["PKGBUILD", "main.c"])
                .await?;
            0
        };

        let [lib_md5, app_md5] = [
            self.arch_record_source(LIB, &dir, upgrade).await?,
            self.arch_record_source(APP, &dir, upgrade).await?,
        ];
        let expected = [
            ExpectedJob {
                package: LIB,
                md5: &lib_md5,
                version,
                after_bcnt: 0,
            },
            ExpectedJob {
                package: APP,
                md5: &app_md5,
                version: "1.0",
                after_bcnt: app_bcnt,
            },
        ];
        timeout(
            self.build_timeout,
            self.arch_wait_jobs(&target, &expected, &dir, version),
        )
        .await
        .with_context(|| format!("waiting for generation {version} Arch jobs"))??;

        self.refresh().await?;
        let lib_info = self.get(&format!("{target}/{LIB}/_buildinfo")).await?;
        let app_info = self.get(&format!("{target}/{APP}/_buildinfo")).await?;
        check_buildinfo(Document::parse(&lib_info)?.root_element(), &expected[0])?;
        let app_doc = Document::parse(&app_info)?;
        let app = app_doc.root_element();
        check_buildinfo(app, &expected[1])?;
        ensure!(
            !app.children().any(|node| node.has_tag_name("bdep")
                && node.attribute("name") == Some("obsr-wrong-arch")),
            "non-target dependency selected in {APP} _buildinfo"
        );
        let lib_release = dependency_release(app, LIB, version, ARCH)?;
        let data_release = dependency_release(app, DATA, version, "any")?;
        for (package, info) in [(LIB, &lib_info), (APP, &app_info)] {
            fs::write(
                self.artifacts
                    .join(format!("arch-{version}-{package}-buildinfo.xml")),
                self.scrub(info),
            )?;
        }

        let lib_path = format!("{target}/{LIB}");
        let app_path = format!("{target}/{APP}");
        let lib_xml = self.get(&lib_path).await?;
        let app_xml = self.get(&app_path).await?;
        let lib_list = Document::parse(&lib_xml)?;
        let app_list = Document::parse(&app_xml)?;
        let lib_names = binary_names(
            &lib_list,
            &[
                BinarySpec::new(LIB, version, ARCH, Some(lib_release)),
                BinarySpec::new(DATA, version, "any", Some(data_release)),
            ],
        )?;
        let [app_name] = binary_names(&app_list, &[BinarySpec::new(APP, "1.0", ARCH, None)])?;
        let mut manifest = String::new();
        for (path, name) in lib_names
            .into_iter()
            .map(|name| (&lib_path, name))
            .chain([(&app_path, app_name)])
        {
            let signature = format!("{name}.sig");
            for file in [name, &signature] {
                let digest = self.arch_download(path, file, &dir).await?;
                writeln!(manifest, "{digest}\t{file}")?;
            }
        }
        if upgrade {
            let previous =
                fs::read_to_string(self.private.join("arch-build-1.0").join("expected.tsv"))?;
            check_app_rebuilt(&previous, &manifest)?;
        }
        fs::write(dir.join("expected.tsv"), &manifest)?;
        fs::write(
            self.artifacts.join(format!("arch-{version}-build.tsv")),
            &manifest,
        )?;
        fs::write(self.private.join("expected.tsv"), manifest)?;
        Ok(())
    }

    async fn arch_submit_package(&self, package: &str, files: &[&str]) -> Result<()> {
        let meta = format!(
            r#"<package project="{PROJECT}" name="{package}">
  <title>{package}</title><description>OBSR Arch lifecycle fixture</description>
</package>"#
        );
        self.request(Method::PUT, &format!("/source/{PROJECT}/{package}/_meta"))
            .header("Content-Type", "application/xml")
            .body(meta)
            .send()
            .await?
            .error_for_status()?;
        self.osc_args(&["co", PROJECT, package], None).await?;
        let wc = self.arch_working_copy(package);
        let fixture = self.root.join("e2e/fixtures/arch").join(package);
        for file in files {
            fs::copy(fixture.join(file), wc.join(file))?;
        }
        let mut add = vec!["add"];
        add.extend_from_slice(files);
        self.osc_args(&add, Some(&wc)).await?;
        self.osc_args(&["ci", "-m", "Add Arch lifecycle fixture"], Some(&wc))
            .await?;
        Ok(())
    }

    fn arch_working_copy(&self, package: &str) -> PathBuf {
        self.private.join(PROJECT).join(package)
    }

    async fn arch_record_source(&self, package: &str, dir: &Path, upgrade: bool) -> Result<String> {
        let xml = self.get(&format!("/source/{PROJECT}/{package}")).await?;
        let doc = Document::parse(&xml)?;
        let digest = source_digest(&doc)?;
        if upgrade {
            let previous = fs::read_to_string(self.private.join("arch-build-1.0").join(package))?;
            ensure!(
                (previous != digest) == (package == LIB),
                "expected only the library source to change; {package}: {previous} -> {digest}"
            );
        }
        fs::write(dir.join(package), digest)?;
        Ok(digest.to_owned())
    }

    async fn arch_upgrade_library(&self) -> Result<()> {
        let wc = self.arch_working_copy(LIB);
        let recipe = wc.join("PKGBUILD");
        let text = fs::read_to_string(&recipe)?;
        ensure!(
            text.lines().any(|line| line == "pkgver=1.0"),
            "wrong fixture version"
        );
        fs::write(&recipe, text.replacen("pkgver=1.0\n", "pkgver=2.0\n", 1))?;
        self.osc_args(
            &["ci", "-m", "Upgrade Arch library to 2.0", "PKGBUILD"],
            Some(&wc),
        )
        .await?;
        Ok(())
    }

    async fn arch_wait_jobs(
        &mut self,
        target: &str,
        expected: &[ExpectedJob<'_>; 2],
        dir: &Path,
        version: &str,
    ) -> Result<()> {
        let result_path = format!("/build/{PROJECT}/_result?repository={REPO}&arch={ARCH}");
        loop {
            self.refresh().await?;
            let xml = self.get(&result_path).await?;
            let doc = Document::parse(&xml)?;
            let mut histories = [None, None];
            for (wanted, matched) in expected.iter().zip(&mut histories) {
                let package = wanted.package;
                let Some(status @ ("succeeded" | "failed")) = package_status(&doc, package) else {
                    continue;
                };
                let history = self
                    .get(&format!("{target}/_jobhistory?package={package}&limit=1"))
                    .await?;
                let history_doc = Document::parse(&history)?;
                let job = latest_job(&history_doc, package)?;
                if job.is_some_and(|job| wanted.matches(&job, status)) {
                    ensure!(status == "succeeded", "{package} generation build failed");
                    *matched = Some(history);
                }
            }
            if let [Some(lib_history), Some(app_history)] = histories {
                for (package, history) in SOURCES.into_iter().zip([lib_history, app_history]) {
                    fs::write(dir.join(format!("{package}-jobs.xml")), &history)?;
                    fs::write(
                        self.artifacts
                            .join(format!("arch-{version}-{package}-jobs.xml")),
                        self.scrub(&history),
                    )?;
                }
                return Ok(());
            }
            sleep(self.poll).await;
        }
    }

    async fn arch_download(&self, target: &str, name: &str, dir: &Path) -> Result<String> {
        let path = format!("{target}/{name}");
        let bytes = self
            .request(Method::GET, &path)
            .send()
            .await?
            .error_for_status()?
            .bytes()
            .await?;
        ensure!(!bytes.is_empty(), "empty build artifact: {name}");
        fs::write(dir.join(name), bytes)?;
        let mut digest = self
            .exec(
                Command::new("sha256sum")
                    .args(["--", name])
                    .current_dir(dir),
            )
            .await?;
        let end = digest.find(' ').context("no digest from sha256sum")?;
        digest.truncate(end);
        Ok(digest)
    }
}

fn source_digest<'a>(doc: &'a Document<'_>) -> Result<&'a str> {
    let root = doc.root_element();
    ensure!(root.has_tag_name("directory"), "expected source directory");
    root.attribute("srcmd5")
        .filter(|value| value.len() == 32 && value.bytes().all(|b| b.is_ascii_hexdigit()))
        .context("source directory is missing its srcmd5")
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

struct ExpectedJob<'a> {
    package: &'a str,
    md5: &'a str,
    version: &'a str,
    after_bcnt: u64,
}

impl ExpectedJob<'_> {
    fn matches(&self, job: &Job<'_>, status: &str) -> bool {
        job.md5 == self.md5
            && job
                .versrel
                .split_once('-')
                .is_some_and(|(version, _)| version == self.version)
            && job.bcnt > self.after_bcnt
            && job.code == status
    }
}

struct Job<'a> {
    md5: &'a str,
    versrel: &'a str,
    bcnt: u64,
    code: &'a str,
}

fn latest_job<'a>(doc: &'a Document<'_>, package: &str) -> Result<Option<Job<'a>>> {
    let root = doc.root_element();
    ensure!(root.has_tag_name("jobhistlist"), "expected job history");
    let Some(node) = root
        .children()
        .rfind(|node| node.has_tag_name("jobhist") && node.attribute("package") == Some(package))
    else {
        return Ok(None);
    };
    Ok(Some(Job {
        md5: node.attribute("srcmd5").context("job missing srcmd5")?,
        versrel: node.attribute("versrel").context("job missing versrel")?,
        bcnt: node
            .attribute("bcnt")
            .context("job missing bcnt")?
            .parse()?,
        code: node.attribute("code").context("job missing status code")?,
    }))
}

fn check_buildinfo(root: Node<'_, '_>, expected: &ExpectedJob<'_>) -> Result<()> {
    let field = |tag| root.children().find(|node| node.has_tag_name(tag));
    ensure!(
        root.has_tag_name("buildinfo")
            && root.attribute("project") == Some(PROJECT)
            && root.attribute("repository") == Some(REPO)
            && root.attribute("package") == Some(expected.package)
            && field("arch").and_then(|node| node.text()) == Some(ARCH)
            && field("srcmd5").and_then(|node| node.text()) == Some(expected.md5)
            && field("file").and_then(|node| node.text()) == Some("PKGBUILD")
            && field("error").is_none(),
        "invalid _buildinfo for {}",
        expected.package
    );
    Ok(())
}

fn dependency_release<'a>(
    root: Node<'a, '_>,
    name: &str,
    version: &str,
    arch: &str,
) -> Result<&'a str> {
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
            && dep.attribute("arch") == Some(arch),
        "_buildinfo did not select {name} {version} ({arch}) from {PROJECT}/{REPO}"
    );
    dep.attribute("release")
        .filter(|release| valid_release(release))
        .with_context(|| format!("_buildinfo missing release for {name}"))
}

struct BinarySpec<'a> {
    prefix: String,
    suffix: String,
    release: Option<&'a str>,
}

impl<'a> BinarySpec<'a> {
    fn new(package: &str, version: &str, arch: &str, release: Option<&'a str>) -> Self {
        Self {
            prefix: format!("{package}-{version}-"),
            suffix: format!("-{arch}{ARCHIVE}"),
            release,
        }
    }

    fn matches(&self, name: &str) -> bool {
        name.strip_prefix(&self.prefix)
            .and_then(|name| name.strip_suffix(&self.suffix))
            .is_some_and(|release| {
                valid_release(release) && self.release.is_none_or(|expected| expected == release)
            })
    }
}

fn valid_release(release: &str) -> bool {
    release
        .split('.')
        .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
}

fn binary_names<'a, const N: usize>(
    doc: &'a Document<'_>,
    expected: &[BinarySpec<'_>; N],
) -> Result<[&'a str; N]> {
    let root = doc.root_element();
    ensure!(
        root.has_tag_name("binarylist"),
        "expected build binary list"
    );
    let mut names = [""; N];
    let mut signatures = Vec::with_capacity(N);
    for file in root.children().filter(|node| node.has_tag_name("binary")) {
        let name = file
            .attribute("filename")
            .context("build binary missing filename")?;
        if let Some(archive) = name.strip_suffix(".sig").filter(|n| n.ends_with(ARCHIVE)) {
            signatures.push(archive);
        } else if name.ends_with(ARCHIVE) {
            let index = expected
                .iter()
                .position(|spec| spec.matches(name))
                .with_context(|| format!("unexpected Arch build artifact {name}"))?;
            ensure!(
                names[index].is_empty(),
                "ambiguous Arch build artifact {name}"
            );
            names[index] = name;
        }
    }
    for (name, spec) in names.iter().zip(expected) {
        ensure!(
            !name.is_empty(),
            "no Arch build artifact matching {}",
            spec.prefix
        );
        ensure!(
            signatures.iter().filter(|archive| *archive == name).count() == 1,
            "expected exactly one detached build signature for {name}"
        );
    }
    ensure!(
        signatures.len() == N,
        "unexpected detached Arch build signature"
    );
    Ok(names)
}

fn app_digest(manifest: &str) -> Result<&str> {
    manifest
        .lines()
        .filter_map(|line| line.split_once('\t'))
        .find(|(_, name)| name.starts_with("obsr-app-1.0-") && name.ends_with(ARCHIVE))
        .map(|(digest, _)| digest)
        .context("missing app archive in build manifest")
}

fn check_app_rebuilt(previous: &str, current: &str) -> Result<()> {
    ensure!(
        app_digest(previous)? != app_digest(current)?,
        "app archive did not change after library update"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_buildinfo_must_resolve_both_current_split_binaries() -> Result<()> {
        let xml = format!(
            r#"<buildinfo project="{PROJECT}" repository="standard" package="obsr-app">
            <arch>x86_64</arch><file>PKGBUILD</file><srcmd5>app-md5</srcmd5>
            <bdep name="obsr-lib" version="2.0" release="2.1" arch="x86_64" project="{PROJECT}" repository="standard"/>
            <bdep name="obsr-data" version="2.0" release="2.1" arch="any" project="{PROJECT}" repository="standard"/>
            </buildinfo>"#
        );
        let doc = Document::parse(&xml)?;
        let root = doc.root_element();
        check_buildinfo(
            root,
            &ExpectedJob {
                package: APP,
                md5: "app-md5",
                version: "1.0",
                after_bcnt: 1,
            },
        )?;
        assert_eq!(dependency_release(root, LIB, "2.0", ARCH)?, "2.1");
        assert_eq!(dependency_release(root, DATA, "2.0", "any")?, "2.1");
        let old_data = xml.replace(
            r#"name="obsr-data" version="2.0""#,
            r#"name="obsr-data" version="1.0""#,
        );
        let doc = Document::parse(&old_data)?;
        assert!(dependency_release(doc.root_element(), DATA, "2.0", "any").is_err());
        Ok(())
    }

    #[test]
    fn unchanged_app_source_requires_a_new_successful_build_counter() -> Result<()> {
        let expected = ExpectedJob {
            package: APP,
            md5: "same-md5",
            version: "1.0",
            after_bcnt: 4,
        };
        let replay = r#"<jobhistlist>
            <jobhist package="obsr-app" srcmd5="same-md5" versrel="1.0-1" bcnt="4" code="succeeded"/>
            <jobhist package="obsr-lib" srcmd5="lib-md5" versrel="2.0-1" bcnt="5" code="succeeded"/>
        </jobhistlist>"#;
        let old = Document::parse(replay)?;
        assert!(!expected.matches(&latest_job(&old, APP)?.context("app job")?, "succeeded"));
        let failed = replay.replace(
            "bcnt=\"4\" code=\"succeeded\"",
            "bcnt=\"5\" code=\"failed\"",
        );
        let failed = Document::parse(&failed)?;
        assert!(!expected.matches(&latest_job(&failed, APP)?.context("app job")?, "succeeded"));
        let new = replay.replace("bcnt=\"4\"", "bcnt=\"5\"");
        let new = Document::parse(&new)?;
        assert!(expected.matches(&latest_job(&new, APP)?.context("app job")?, "succeeded"));
        Ok(())
    }

    #[test]
    fn split_artifacts_must_match_dependency_release_and_include_signatures() -> Result<()> {
        let listing = r#"<binarylist>
            <binary filename="obsr-lib-2.0-2.1-x86_64.pkg.tar.zst"/>
            <binary filename="obsr-lib-2.0-2.1-x86_64.pkg.tar.zst.sig"/>
            <binary filename="obsr-data-2.0-2.1-any.pkg.tar.zst"/>
            <binary filename="obsr-data-2.0-2.1-any.pkg.tar.zst.sig"/>
        </binarylist>"#;
        let expected = [
            BinarySpec::new(LIB, "2.0", ARCH, Some("2.1")),
            BinarySpec::new(DATA, "2.0", "any", Some("2.1")),
        ];
        assert!(binary_names(&Document::parse(listing)?, &expected).is_ok());
        for wrong in [
            listing.replace("obsr-data-2.0", "obsr-data-1.0"),
            listing.replace("obsr-data-2.0-2.1", "obsr-data-2.0-2.2"),
            listing.replace("-any.pkg.tar.zst.sig", "-any.pkg.tar.zst.bad"),
        ] {
            assert!(
                binary_names(&Document::parse(&wrong)?, &expected).is_err(),
                "{wrong}"
            );
        }
        Ok(())
    }

    #[test]
    fn rebuilt_app_requires_different_bytes_even_if_release_changes() -> Result<()> {
        let old = "first\tobsr-app-1.0-1.1-x86_64.pkg.tar.zst\n";
        let renamed = "first\tobsr-app-1.0-1.2-x86_64.pkg.tar.zst\n";
        let replaced = "second\tobsr-app-1.0-1.1-x86_64.pkg.tar.zst\n";
        let rebuilt = "second\tobsr-app-1.0-1.2-x86_64.pkg.tar.zst\n";
        assert!(check_app_rebuilt(old, renamed).is_err());
        check_app_rebuilt(old, replaced)?;
        check_app_rebuilt(old, rebuilt)
    }
}
