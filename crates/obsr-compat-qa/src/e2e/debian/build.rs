use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use reqwest::{Method, RequestBuilder, Response, StatusCode};
use roxmltree::{Document, Node};
use tokio::process::Command;
use tokio::time::{sleep, timeout};

use super::{BASE, PROJECT, SourceAccess, check_project_meta};
use crate::{cpio, e2e::Run};

const LIB: &str = "obsr-lib";
const APP: &str = "obsr-app";
const SUPPORT: &str = "obsr-support";
const PACKAGES: [&str; 3] = [LIB, APP, SUPPORT];
const BUILD_METADATA: [&str; 2] = ["_buildenv", "_statistics"];
const REPO: &str = "standard";
const ARCH: &str = "x86_64";

fn build_target() -> String {
    format!("/build/{PROJECT}/{REPO}/{ARCH}")
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    First,
    Support,
    Library,
}

impl Phase {
    fn version(self, package: &str) -> &'static str {
        match (self, package) {
            (Self::Support | Self::Library, SUPPORT) | (Self::Library, LIB) => "2.0",
            _ => "1.0",
        }
    }
}

impl Run {
    /// Build the first Support fixture while the project uses the canonical dsc spelling.
    pub(in crate::e2e) async fn debian_bootstrap_support(&mut self) -> Result<()> {
        self.refresh().await?;
        self.debian_submit(SUPPORT, Phase::First).await?;
        let source = self.debian_source_digest(SUPPORT).await?;
        let expected = WantedJob {
            package: SUPPORT,
            source: &source,
            version: "1.0",
            after: 0,
        };
        let (result, jobs) = timeout(
            self.build_timeout,
            self.debian_wait_jobs(&[expected], Phase::First),
        )
        .await
        .context("waiting for the canonical Type: dsc Support build")??;
        let info = self
            .get(&format!("{}/{SUPPORT}/_buildinfo", build_target()))
            .await?;
        check_buildinfo(Document::parse(&info)?.root_element(), &expected)?;
        for (suffix, xml) in [
            ("result", result.as_str()),
            ("jobs", &jobs[SUPPORT]),
            ("buildinfo", &info),
        ] {
            fs::write(
                self.artifacts.join(format!("debian-dsc-{suffix}.xml")),
                self.scrub(xml),
            )?;
        }
        Ok(())
    }

    /// Submit one source generation and attest the resulting build artifacts.
    pub(in crate::e2e) async fn debian_build(&mut self, phase: &str) -> Result<()> {
        let generation = match phase {
            "v1" => Phase::First,
            "support" => Phase::Support,
            "v2" => Phase::Library,
            _ => bail!("unknown Debian build phase {phase}"),
        };
        self.refresh().await?;
        let first = self.private.join("debian-build-v1");
        let support = self.private.join("debian-build-support");
        let dir = self.private.join(format!("debian-build-{phase}"));
        fs::create_dir(&dir)?;
        self.debian_frozen_config(generation, &first).await?;
        let app_baseline = if generation == Phase::First {
            self.debian_submit(LIB, generation).await?;
            self.debian_submit(APP, generation).await?;
            None
        } else {
            let expected = fs::read_to_string(first.join("obsr-app-jobs.xml"))?;
            let current = self.debian_job_history(APP).await?;
            same_app_job(&expected, &current)?;
            self.debian_submit(
                if generation == Phase::Support {
                    SUPPORT
                } else {
                    LIB
                },
                generation,
            )
            .await?;
            Some(expected)
        };
        let baseline_count = match &app_baseline {
            Some(xml) if generation == Phase::Library => {
                latest_job(&Document::parse(xml)?, APP)?
                    .context("no recorded first-generation app build")?
                    .counter
            }
            _ => 0,
        };
        let mut sources = BTreeMap::new();
        for package in PACKAGES {
            let digest = self.debian_source_digest(package).await?;
            if generation != Phase::First {
                let previous = if generation == Phase::Support {
                    &first
                } else {
                    &support
                };
                let old = fs::read_to_string(previous.join(package))?;
                let changed = (generation == Phase::Support && package == SUPPORT)
                    || (generation == Phase::Library && package == LIB);
                ensure!(
                    (old != digest) == changed,
                    "{phase}: unexpected source identity for {package}: {old} -> {digest}"
                );
            }
            fs::write(dir.join(package), &digest)?;
            sources.insert(package, digest);
        }
        let expected = PACKAGES.map(|package| WantedJob {
            package,
            source: &sources[package],
            version: generation.version(package),
            after: if package == APP { baseline_count } else { 0 },
        });
        let (result, jobs) = timeout(
            self.build_timeout,
            self.debian_wait_jobs(&expected, generation),
        )
        .await
        .with_context(|| format!("waiting for clean Debian {phase} build and publication"))??;
        if generation == Phase::Support {
            same_app_job(
                app_baseline.as_deref().context("missing app baseline")?,
                &jobs[APP],
            )?;
        }
        self.debian_frozen_config(generation, &first).await?;
        fs::write(
            self.artifacts.join(format!("debian-{phase}-result.xml")),
            self.scrub(&result),
        )?;

        let mut buildinfo = BTreeMap::new();
        let mut manifest = BuildManifest::default();
        let mut provider_versions = BTreeMap::new();
        for wanted in expected {
            let package = wanted.package;
            let history = &jobs[package];
            fs::write(dir.join(format!("{package}-jobs.xml")), history)?;
            fs::write(
                self.artifacts
                    .join(format!("debian-{phase}-{package}-jobs.xml")),
                self.scrub(history),
            )?;
            let path = format!("{}/{package}", build_target());
            let info = self.get(&format!("{path}/_buildinfo")).await?;
            check_buildinfo(Document::parse(&info)?.root_element(), &wanted)?;
            fs::write(
                self.artifacts
                    .join(format!("debian-{phase}-{package}-buildinfo.xml")),
                self.scrub(&info),
            )?;
            buildinfo.insert(package, info);
            let list = self.get(&path).await?;
            let listing = Document::parse(&list)?;
            let files = inventory(&listing)?;
            let artifacts = check_artifact_names(&files, wanted)?;
            let out = dir.join("artifacts").join(package);
            fs::create_dir_all(&out)?;
            for (&name, &size) in &files {
                let bytes = checked_response(self.request(Method::GET, &format!("{path}/{name}")))
                    .await?
                    .bytes()
                    .await?;
                ensure!(
                    !bytes.is_empty() && bytes.len() as u64 == size,
                    "invalid byte count for {name}, listed {size}, downloaded {}",
                    bytes.len()
                );
                fs::write(out.join(name), bytes)?;
            }
            let sums = self
                .exec(
                    Command::new("sha256sum")
                        .current_dir(&out)
                        .arg("--")
                        .args(files.keys()),
                )
                .await?;
            let hashes = build_hashes(&sums)?;
            manifest.add_package(package, &files, &hashes)?;
            let dsc = fs::read_to_string(out.join(artifacts.dsc))?;
            check_source_group(&dsc, &artifacts, &files, &hashes, package)?;
            provider_versions.insert(package, artifacts.version.to_owned());
        }
        let app = Document::parse(&buildinfo[APP])?;
        check_dependency(
            app.root_element(),
            LIB,
            &provider_versions[LIB],
            "amd64",
            Tracked::Yes,
        )?;
        check_dependency(
            app.root_element(),
            SUPPORT,
            &provider_versions[SUPPORT],
            "all",
            Tracked::No,
        )?;
        self.debian_check_providers().await?;

        if generation != Phase::First {
            let v1 = fs::read_to_string(first.join("expected.tsv"))?;
            let rebuilt = app_digest(&v1)? != app_digest(&manifest.expected)?;
            ensure!(
                rebuilt == (generation == Phase::Library),
                "unexpected app byte identity after the {phase} update"
            );
        }
        fs::write(dir.join("expected.tsv"), &manifest.expected)?;
        manifest.write_evidence(&self.artifacts.join(format!("debian-{phase}-build.tsv")))?;
        fs::write(self.private.join("apt/expected.tsv"), manifest.expected)?;
        Ok(())
    }

    async fn debian_frozen_config(&self, phase: Phase, first: &Path) -> Result<()> {
        for (filename, path) in [
            ("base-config", format!("/source/{BASE}/_config")),
            ("child-config", format!("/source/{PROJECT}/_config")),
            (
                "effective-config",
                format!("/build/{PROJECT}/{REPO}/_buildconfig"),
            ),
        ] {
            let current = self.get(&path).await?;
            let baseline = first.join(filename);
            if phase == Phase::First && !baseline.exists() {
                fs::write(baseline, current)?;
            } else {
                ensure!(
                    current == fs::read_to_string(baseline)?,
                    "{filename} changed during Debian lifecycle"
                );
            }
        }
        Ok(())
    }

    async fn debian_submit(&self, package: &str, phase: Phase) -> Result<()> {
        let version = phase.version(package);
        let input = if phase == Phase::First {
            "sources"
        } else {
            "v2"
        };
        let source = self.private.join(input).join(package);
        if phase == Phase::First {
            checked_response(
                self.request(Method::PUT, &format!("/source/{PROJECT}/{package}/_meta"))
                    .header("Content-Type", "application/xml")
                    .body(format!(
                        r#"<package project="{PROJECT}" name="{package}"><title>{package}</title><description>Debian lifecycle fixture</description></package>"#
                    )),
            )
            .await?;
            self.osc_args(&["co", PROJECT, package], None).await?;
        }
        let wc = self.private.join(PROJECT).join(package);
        let metadata = format!("{package}_{version}.dsc");
        let tarball = format!("{package}_{version}.tar.xz");
        let files = if package == APP {
            ["debian.control", "source.obscpio"]
        } else {
            [metadata.as_str(), tarball.as_str()]
        };
        if phase != Phase::First {
            self.osc_args(
                &[
                    "rm",
                    &format!("{package}_1.0.dsc"),
                    &format!("{package}_1.0.tar.xz"),
                ],
                Some(&wc),
            )
            .await?;
        }
        for file in files {
            fs::copy(source.join(file), wc.join(file))
                .with_context(|| format!("copying {package} input {file}"))?;
        }
        self.osc_args(&["add", files[0], files[1]], Some(&wc))
            .await?;
        self.osc_args(&["ci", "-m", "Submit Debian lifecycle fixture"], Some(&wc))
            .await?;
        Ok(())
    }

    async fn debian_source_digest(&self, package: &str) -> Result<String> {
        let xml = self.get(&format!("/source/{PROJECT}/{package}")).await?;
        let doc = Document::parse(&xml)?;
        let root = doc.root_element();
        ensure!(root.has_tag_name("directory"), "expected source directory");
        root.attribute("srcmd5")
            .filter(|value| is_hex(value, 32))
            .map(str::to_owned)
            .with_context(|| format!("missing source digest for {package}"))
    }

    async fn debian_job_history(&self, package: &str) -> Result<String> {
        self.get(&format!(
            "{}/_jobhistory?package={package}&limit=1",
            build_target()
        ))
        .await
    }

    async fn debian_wait_jobs(
        &mut self,
        expected: &[WantedJob<'_>],
        phase: Phase,
    ) -> Result<(String, BTreeMap<&'static str, String>)> {
        let path = format!("/build/{PROJECT}/_result?repository={REPO}&arch={ARCH}");
        loop {
            self.refresh().await?;
            let xml = self.get(&path).await?;
            let doc = Document::parse(&xml)?;
            let result = doc.root_element().children().find(|node| {
                node.has_tag_name("result")
                    && node.attribute("project") == Some(PROJECT)
                    && node.attribute("repository") == Some(REPO)
                    && node.attribute("arch") == Some(ARCH)
            });
            if let Some(result) = result {
                let mut histories = BTreeMap::new();
                for wanted in expected {
                    let status = result
                        .children()
                        .find(|node| {
                            node.has_tag_name("status")
                                && node.attribute("package") == Some(wanted.package)
                        })
                        .and_then(|node| node.attribute("code"));
                    if !matches!(status, Some("succeeded" | "failed" | "unchanged")) {
                        continue;
                    }
                    let history = self.debian_job_history(wanted.package).await?;
                    let history_doc = Document::parse(&history)?;
                    if let Some(job) = latest_job(&history_doc, wanted.package)?
                        && wanted.matches(job)
                    {
                        ensure!(
                            job.code == "succeeded",
                            "{} Debian build ended with {}",
                            wanted.package,
                            job.code
                        );
                        if status == Some("succeeded") {
                            histories.insert(wanted.package, history);
                        }
                    }
                }
                if histories.len() == expected.len()
                    && result.attribute("code") == Some("published")
                    && matches!(result.attribute("dirty"), None | Some("false" | "0"))
                {
                    if phase == Phase::Support {
                        // A clean result alone could still predate the catalog change.
                        // Observe the selected version before making the negative job assertion.
                        let info = self
                            .get(&format!("{}/{APP}/_buildinfo", build_target()))
                            .await?;
                        let info = Document::parse(&info)?;
                        if dependency(info.root_element(), SUPPORT)?
                            .attribute("version")
                            .is_some_and(|version| is_version(version, "2.0"))
                        {
                            let history = self.debian_job_history(APP).await?;
                            histories.insert(APP, history);
                            return Ok((xml, histories));
                        }
                    } else {
                        return Ok((xml, histories));
                    }
                }
            }
            sleep(self.poll).await;
        }
    }

    async fn debian_check_providers(&self) -> Result<()> {
        let xml = self.get(&format!("{}/_repository", build_target())).await?;
        let doc = Document::parse(&xml)?;
        let files = inventory(&doc)?;
        ensure!(
            files
                .keys()
                .copied()
                .eq(["obsr-app.deb", "obsr-lib.deb", "obsr-support.deb"]),
            "unexpected Debian build providers: {:?}",
            files.keys()
        );
        Ok(())
    }

    /// Restrict sources across the project while proving unrelated readers can still obtain binaries.
    pub(in crate::e2e) async fn debian_restrict(&mut self) -> Result<()> {
        self.refresh().await?;
        let token = self.reader_token().await?;
        let token = token.as_str();
        let root = self.private.join("debian-build-v2/artifacts");
        self.debian_reader_before(token, &root).await?;
        // Adding source protection to an existing open project requires an admin.
        self.login_admin().await?;
        let path = format!("/source/{PROJECT}/_meta");
        let mut meta = checked_response(self.admin_request(Method::GET, &path))
            .await?
            .text()
            .await?;
        check_project_meta(&meta, SourceAccess::Open).context("before tightening source access")?;
        let end = meta
            .rfind("</project>")
            .context("missing project closing tag")?;
        meta.insert_str(end, "<sourceaccess><disable/></sourceaccess>\n");
        checked_response(
            self.admin_request(Method::PUT, &path)
                .header("Content-Type", "application/xml")
                .body(meta),
        )
        .await?;
        let meta = checked_response(self.admin_request(Method::GET, &path))
            .await?
            .text()
            .await?;
        check_project_meta(&meta, SourceAccess::Restricted)
            .context("after tightening source access")?;

        let mut evidence = String::new();
        let mut providers = BTreeMap::new();
        for package in PACKAGES {
            let path = format!("{}/{package}", build_target());
            let all = artifact_names(&root.join(package))?;
            let mut allowed = BTreeMap::new();
            for name in &all {
                let url = format!("{path}/{name}");
                let response = self.reader(token, &url).send().await?;
                let status = response.status();
                if name.ends_with(".deb") {
                    let expected = fs::read(root.join(package).join(name))?;
                    ensure!(
                        status == StatusCode::OK
                            && response.bytes().await?.as_ref() == expected.as_slice(),
                        "reader could not download the unchanged binary {name}"
                    );
                    providers.insert(format!("{package}.deb"), name.clone());
                    allowed.insert(name.as_str(), expected);
                } else {
                    ensure!(
                        status == StatusCode::NOT_FOUND,
                        "reader saw protected {name}: HTTP {status}"
                    );
                    let expected = fs::read(root.join(package).join(name))
                        .with_context(|| format!("reading saved v2 artifact {package}/{name}"))?;
                    let response = self
                        .request(Method::GET, &url)
                        .send()
                        .await
                        .map_err(reqwest::Error::without_url)
                        .with_context(|| format!("maintainer GET for {package}/{name}"))?;
                    check_maintainer_download(
                        package,
                        name,
                        response.status(),
                        response.bytes(),
                        &expected,
                    )
                    .await?;
                }
                writeln!(evidence, "{url} {status}")?;
            }
            let list = checked_response(self.reader(token, &path))
                .await?
                .text()
                .await?;
            check_visible_inventory(&list, &allowed)?;
            let mut explicit = reqwest::Url::parse(&format!("{}{path}", self.api))?;
            explicit.query_pairs_mut().append_pair("view", "cpio");
            for name in &all {
                explicit.query_pairs_mut().append_pair("binary", name);
            }
            let explicit = explicit.query().context("missing cpio query")?;
            for query in [format!("{path}?view=cpio"), format!("{path}?{explicit}")] {
                let bytes = checked_response(self.reader(token, &query))
                    .await?
                    .bytes()
                    .await?;
                check_visible_archive(&bytes, &allowed)?;
                writeln!(evidence, "{query}: only ordinary binary")?;
            }
            writeln!(evidence, "{path} {list}")?;
        }
        let mut allowed = BTreeMap::new();
        let path = format!("{}/_repository", build_target());
        for (name, original) in &providers {
            let package = name.strip_suffix(".deb").context("invalid provider name")?;
            let expected = fs::read(root.join(package).join(original))?;
            let bytes = checked_response(self.reader(token, &format!("{path}/{name}")))
                .await?
                .bytes()
                .await?;
            ensure!(
                bytes.as_ref() == expected.as_slice(),
                "wrong reader provider bytes for {name}"
            );
            allowed.insert(name.as_str(), expected);
        }
        let list = checked_response(self.reader(token, &path))
            .await?
            .text()
            .await?;
        check_visible_inventory(&list, &allowed)?;
        let archive = checked_response(self.reader(token, &format!("{path}?view=cpio")))
            .await?
            .bytes()
            .await?;
        check_visible_archive(&archive, &allowed)?;
        writeln!(
            evidence,
            "{path} {list}\n{path}?view=cpio: only ordinary binaries"
        )?;
        fs::write(
            self.artifacts.join("debian-sourceaccess.txt"),
            self.scrub(&evidence),
        )?;
        Ok(())
    }

    fn reader(&self, token: &str, path: &str) -> RequestBuilder {
        self.client
            .get(format!("{}{path}", self.api))
            .bearer_auth(token)
    }

    async fn debian_reader_before(&self, token: &str, root: &Path) -> Result<()> {
        for package in PACKAGES {
            let path = format!("{}/{package}", build_target());
            let list = checked_response(self.reader(token, &path))
                .await?
                .text()
                .await?;
            let doc = Document::parse(&list)?;
            let names = artifact_names(&root.join(package))?;
            ensure!(
                inventory(&doc)?
                    .keys()
                    .copied()
                    .eq(names.iter().map(String::as_str)),
                "{package} was already filtered before sourceaccess was disabled"
            );
        }
        Ok(())
    }
}

async fn checked_response(request: RequestBuilder) -> Result<Response> {
    Ok(request.send().await?.error_for_status()?)
}

#[derive(Clone, Copy)]
struct WantedJob<'a> {
    package: &'static str,
    source: &'a str,
    version: &'a str,
    after: u64,
}

impl WantedJob<'_> {
    fn matches(self, job: Job<'_>) -> bool {
        job.source == self.source
            && job
                .version_revision
                .rsplit_once('-')
                .is_some_and(|(version, _)| {
                    is_version(version, self.version)
                        || (self.package == APP && version == "unknown")
                })
            && job.counter > self.after
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Job<'a> {
    source: &'a str,
    version_revision: &'a str,
    counter: u64,
    code: &'a str,
    end_time: &'a str,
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
    let field = |key| {
        node.attribute(key)
            .with_context(|| format!("{package} job missing {key}"))
    };
    Ok(Some(Job {
        source: field("srcmd5")?,
        version_revision: field("versrel")?,
        counter: field("bcnt")?.parse()?,
        code: field("code")?,
        end_time: field("endtime")?,
    }))
}

fn same_app_job(previous: &str, latest: &str) -> Result<()> {
    let previous = Document::parse(previous)?;
    let latest = Document::parse(latest)?;
    let before = latest_job(&previous, APP)?.context("no previous app job")?;
    let now = latest_job(&latest, APP)?.context("no current app job")?;
    ensure!(
        before == now,
        "app was rebuilt without a tracked dependency update"
    );
    Ok(())
}

fn check_buildinfo(root: Node<'_, '_>, expected: &WantedJob<'_>) -> Result<()> {
    let field = |tag| root.children().find(|node| node.has_tag_name(tag));
    let recipe = field("file").and_then(|node| node.text());
    let recipe_matches = recipe.is_some_and(|name| match expected.package {
        APP => name == "debian.control",
        package => name == format!("{package}_{}.dsc", expected.version),
    });
    ensure!(
        root.has_tag_name("buildinfo")
            && root.attribute("project") == Some(PROJECT)
            && root.attribute("repository") == Some(REPO)
            && root.attribute("package") == Some(expected.package)
            && field("arch").and_then(|node| node.text()) == Some(ARCH)
            && field("srcmd5").and_then(|node| node.text()) == Some(expected.source)
            && recipe_matches
            && field("error").is_none(),
        "wrong _buildinfo for {}: recipe {recipe:?}, error {:?}",
        expected.package,
        field("error").and_then(|node| node.text())
    );
    Ok(())
}

fn dependency<'a, 'input>(info: Node<'a, 'input>, name: &str) -> Result<Node<'a, 'input>> {
    let mut matches = info
        .children()
        .filter(|node| node.has_tag_name("bdep") && node.attribute("name") == Some(name));
    let dep = matches
        .next()
        .with_context(|| format!("_buildinfo did not resolve {name}"))?;
    ensure!(matches.next().is_none(), "ambiguous dependency {name}");
    Ok(dep)
}

enum Tracked {
    Yes,
    No,
}

fn check_dependency(
    info: Node<'_, '_>,
    name: &str,
    version: &str,
    arch: &str,
    tracked: Tracked,
) -> Result<()> {
    let dep = dependency(info, name)?;
    let (upstream, release) = version
        .rsplit_once('-')
        .map_or((version, None), |(upstream, release)| {
            (upstream, Some(release))
        });
    ensure!(
        dep.attribute("project") == Some(PROJECT)
            && dep.attribute("repository") == Some(REPO)
            && dep.attribute("version") == Some(upstream)
            && dep.attribute("release").filter(|value| !value.is_empty()) == release
            && dep.attribute("arch") == Some(arch)
            && dep
                .attribute("hdrmd5")
                .is_some_and(|digest| is_hex(digest, 32))
            && match tracked {
                Tracked::Yes => matches!(dep.attribute("notmeta"), None | Some("0")),
                Tracked::No => dep.attribute("notmeta") == Some("1"),
            },
        "_buildinfo did not select {name} {version} ({arch}) with its expected tracking policy"
    );
    Ok(())
}

fn is_hex(value: &str, len: usize) -> bool {
    value.len() == len && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn is_version(found: &str, upstream: &str) -> bool {
    found == upstream
        || found.strip_prefix(upstream).is_some_and(|suffix| {
            suffix.starts_with(['-', '+', '~'])
                && suffix.len() > 1
                && suffix
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b".+~-".contains(&byte))
        })
}

fn safe_name(name: &str) -> bool {
    name.as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphanumeric)
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._+-~".contains(&byte))
}

fn inventory<'a>(doc: &'a Document<'_>) -> Result<BTreeMap<&'a str, u64>> {
    let root = doc.root_element();
    ensure!(root.has_tag_name("binarylist"), "expected build inventory");
    let mut files = BTreeMap::new();
    for node in root.children().filter(Node::is_element) {
        ensure!(node.has_tag_name("binary"), "unexpected inventory element");
        let name = node
            .attribute("filename")
            .context("missing artifact name")?;
        ensure!(
            safe_name(name) || BUILD_METADATA.contains(&name),
            "invalid build artifact name {name:?}"
        );
        let size = node
            .attribute("size")
            .context("missing artifact size")?
            .parse()?;
        ensure!(
            files.insert(name, size).is_none(),
            "duplicate build artifact {name}"
        );
    }
    Ok(files)
}

struct BuildArtifacts<'a> {
    version: &'a str,
    dsc: &'a str,
    tarball: &'a str,
}

fn check_artifact_names<'a>(
    listing: &BTreeMap<&'a str, u64>,
    wanted: WantedJob<'_>,
) -> Result<BuildArtifacts<'a>> {
    let package = wanted.package;
    let arch = if package == SUPPORT { "all" } else { "amd64" };
    let prefix = format!("{package}_");
    let binary_suffix = format!("_{arch}.deb");
    let mut binaries = listing
        .keys()
        .filter_map(|name| name.strip_prefix(&prefix)?.strip_suffix(&binary_suffix));
    let version = binaries.next().context("primary Debian binary not built")?;
    ensure!(
        binaries.next().is_none() && is_version(version, wanted.version),
        "expected exactly one {package} {} ({arch}) binary, got version {version}",
        wanted.version
    );
    let stem = format!("{prefix}{version}");
    let name = |suffix: &str| -> Result<&'a str> {
        let filename = format!("{stem}{suffix}");
        listing
            .get_key_value(filename.as_str())
            .map(|(&name, _)| name)
            .with_context(|| format!("missing Debian build artifact {filename}"))
    };
    let dsc = name(".dsc")?;
    let tarball = name(".tar.xz")?;
    let binary = name(&binary_suffix)?;
    let debug = format!("{package}-dbgsym_{version}_amd64.ddeb");
    if package == APP {
        ensure!(
            listing.contains_key(debug.as_str()),
            "missing real debug artifact {debug}"
        );
    }
    for metadata in BUILD_METADATA {
        ensure!(
            listing.contains_key(metadata),
            "missing {package} build metadata {metadata}"
        );
    }
    let mut changes = false;
    for &file in listing.keys() {
        let auxiliary = file.strip_prefix(&stem).is_some_and(|suffix| {
            matches!(
                suffix,
                "_amd64.changes"
                    | "_all.changes"
                    | "_source.changes"
                    | "_amd64.buildinfo"
                    | "_all.buildinfo"
                    | "_source.buildinfo"
            )
        });
        changes |= auxiliary && file.ends_with(".changes");
        ensure!(
            [dsc, tarball, binary].contains(&file)
                || file == debug
                || auxiliary
                || BUILD_METADATA.contains(&file),
            "unexpected {package} build artifact {file}"
        );
    }
    ensure!(changes, "missing build record (.changes) for {package}");
    Ok(BuildArtifacts {
        version,
        dsc,
        tarball,
    })
}

fn build_hashes(output: &str) -> Result<BTreeMap<&str, &str>> {
    let mut hashes = BTreeMap::new();
    for line in output.lines() {
        let (digest, name) = line.split_once("  ").context("invalid sha256sum record")?;
        ensure!(is_hex(digest, 64), "invalid SHA-256 for {name}");
        ensure!(
            hashes.insert(name, digest).is_none(),
            "duplicate hash for {name}"
        );
    }
    Ok(hashes)
}

#[derive(Default)]
struct BuildManifest {
    names: BTreeSet<String>,
    expected: String,
    metadata: String,
}

impl BuildManifest {
    fn add_package(
        &mut self,
        package: &str,
        files: &BTreeMap<&str, u64>,
        hashes: &BTreeMap<&str, &str>,
    ) -> Result<()> {
        ensure!(
            hashes.keys().eq(files.keys()),
            "sha256sum did not cover the {package} build inventory"
        );
        for (&name, &digest) in hashes {
            if BUILD_METADATA.contains(&name) {
                // These names repeat across packages and are never published to APT.
                writeln!(self.metadata, "{digest}\t{package}/{name}")?;
            } else {
                ensure!(
                    self.names.insert(name.to_owned()),
                    "duplicate artifact {name}"
                );
                writeln!(self.expected, "{digest}\t{name}")?;
            }
        }
        Ok(())
    }

    fn write_evidence(&self, path: &Path) -> Result<()> {
        let mut file = fs::File::create(path)?;
        file.write_all(self.expected.as_bytes())?;
        file.write_all(self.metadata.as_bytes())?;
        Ok(())
    }
}

fn check_source_group(
    dsc: &str,
    artifacts: &BuildArtifacts<'_>,
    sizes: &BTreeMap<&str, u64>,
    hashes: &BTreeMap<&str, &str>,
    package: &str,
) -> Result<()> {
    let field = |name| {
        let mut fields = dsc.lines().filter_map(|line| {
            let (key, value) = line.split_once(':')?;
            (key == name).then_some(value.trim())
        });
        let value = fields
            .next()
            .with_context(|| format!("{} missing {name}", artifacts.dsc))?;
        ensure!(fields.next().is_none(), "{} repeats {name}", artifacts.dsc);
        Ok::<_, anyhow::Error>(value)
    };
    ensure!(
        field("Format")? == "3.0 (native)"
            && field("Source")? == package
            && field("Version")? == artifacts.version,
        "wrong source identity in {}",
        artifacts.dsc
    );
    let mut lines = dsc.lines();
    ensure!(
        lines.any(|line| line == "Checksums-Sha256:"),
        "{} missing Checksums-Sha256",
        artifacts.dsc
    );
    let member = lines.next().context("empty Checksums-Sha256")?;
    let mut fields = member.split_ascii_whitespace();
    let digest = fields.next().context("missing source SHA-256")?;
    let size: u64 = fields
        .next()
        .context("missing source member size")?
        .parse()?;
    let name = fields.next().context("missing source member name")?;
    ensure!(
        member.starts_with([' ', '\t'])
            && name == artifacts.tarball
            && hashes.get(name) == Some(&digest)
            && sizes.get(name) == Some(&size)
            && fields.next().is_none()
            && !lines
                .next()
                .is_some_and(|line| line.starts_with([' ', '\t'])),
        "inconsistent source group in {}",
        artifacts.dsc
    );
    Ok(())
}

fn app_digest(manifest: &str) -> Result<&str> {
    manifest
        .lines()
        .filter_map(|line| line.split_once('\t'))
        .find(|(_, name)| name.starts_with("obsr-app_") && name.ends_with("_amd64.deb"))
        .map(|(digest, _)| digest)
        .context("missing app binary in Debian build manifest")
}

fn artifact_names(dir: &Path) -> Result<BTreeSet<String>> {
    fs::read_dir(dir)?
        .map(|entry| {
            entry?
                .file_name()
                .into_string()
                .map_err(|_| anyhow::anyhow!("non-UTF-8 artifact name"))
        })
        .collect()
}

async fn check_maintainer_download<B: AsRef<[u8]>>(
    package: &str,
    name: &str,
    status: StatusCode,
    body: impl std::future::Future<Output = Result<B, reqwest::Error>>,
    expected: &[u8],
) -> Result<()> {
    ensure!(
        status == StatusCode::OK,
        "maintainer download of protected artifact {package}/{name}: expected HTTP 200, got HTTP {status}"
    );
    let actual = body.await.map_err(|_| {
        anyhow::anyhow!("could not read maintainer download of {package}/{name}: HTTP {status}")
    })?;
    ensure!(
        actual.as_ref() == expected,
        "maintainer download of protected artifact {package}/{name} differs from saved v2 bytes: HTTP {status}"
    );
    Ok(())
}

fn check_visible_inventory(xml: &str, expected: &BTreeMap<&str, Vec<u8>>) -> Result<()> {
    let doc = Document::parse(xml)?;
    let actual = inventory(&doc)?;
    ensure!(
        actual.into_iter().eq(expected
            .iter()
            .map(|(&name, bytes)| (name, bytes.len() as u64))),
        "reader inventory differs from the permitted artifacts"
    );
    Ok(())
}

fn check_visible_archive(archive: &[u8], expected: &BTreeMap<&str, Vec<u8>>) -> Result<()> {
    let mut seen = BTreeSet::new();
    cpio::for_each_member(archive, |name, data| {
        ensure!(
            seen.insert(name)
                && expected
                    .get(name)
                    .is_some_and(|bytes| bytes.as_slice() == data),
            "extra, duplicated or corrupted reader cpio member {name}"
        );
        Ok(())
    })?;
    ensure!(
        seen.len() == expected.len(),
        "reader cpio missing permitted artifacts"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const APP_FILES: [&str; 7] = [
        "obsr-app_1.0-1_amd64.deb",
        "obsr-app_1.0-1.dsc",
        "obsr-app_1.0-1.tar.xz",
        "obsr-app_1.0-1_amd64.changes",
        "obsr-app-dbgsym_1.0-1_amd64.ddeb",
        "_buildenv",
        "_statistics",
    ];
    const LIB_FILES: [&str; 6] = [
        "obsr-lib_1.0-1_amd64.deb",
        "obsr-lib_1.0-1.dsc",
        "obsr-lib_1.0-1.tar.xz",
        "obsr-lib_1.0-1_amd64.changes",
        "_buildenv",
        "_statistics",
    ];

    fn binarylist(names: impl IntoIterator<Item = &'static str>) -> Result<String> {
        let mut xml = String::from("<binarylist>");
        for name in names {
            write!(xml, r#"<binary filename="{name}" size="8" mtime="1"/>"#)?;
        }
        xml.push_str("</binarylist>");
        Ok(xml)
    }

    fn first_job(package: &'static str) -> WantedJob<'static> {
        WantedJob {
            package,
            source: "same",
            version: "1.0",
            after: 0,
        }
    }

    #[test]
    fn package_metadata_stays_in_build_evidence_but_not_in_apt_manifest() -> Result<()> {
        let mut manifest = BuildManifest::default();
        let app_hash = "a".repeat(64);
        let lib_hash = "b".repeat(64);
        for (package, names, digest) in [
            (APP, APP_FILES.as_slice(), &app_hash),
            (LIB, LIB_FILES.as_slice(), &lib_hash),
        ] {
            let xml = binarylist(names.iter().copied())?;
            let doc = Document::parse(&xml)?;
            let files = inventory(&doc)?;
            check_artifact_names(&files, first_job(package))?;
            let mut sums = String::new();
            for name in names {
                writeln!(sums, "{digest}  {name}")?;
            }
            let mut hashes = build_hashes(&sums)?;
            let statistics = hashes
                .remove("_statistics")
                .context("missing fixture hash")?;
            let error = manifest
                .add_package(package, &files, &hashes)
                .expect_err("metadata must be covered by the downloaded hashes");
            assert!(error.to_string().contains("did not cover"), "{error}");
            hashes.insert("_statistics", statistics);
            manifest.add_package(package, &files, &hashes)?;
        }

        let apt: BTreeMap<_, _> = manifest
            .expected
            .lines()
            .map(|line| line.split_once('\t').context("missing manifest separator"))
            .map(|row| row.map(|(digest, name)| (name, digest)))
            .collect::<Result<_>>()?;
        assert_eq!(
            apt.keys().copied().collect::<BTreeSet<_>>(),
            APP_FILES[..5]
                .iter()
                .chain(&LIB_FILES[..4])
                .copied()
                .collect()
        );
        assert_eq!(app_digest(&manifest.expected)?, app_hash);

        let dir = tempfile::tempdir()?;
        let path = dir.path().join("debian-v1-build.tsv");
        manifest.write_evidence(&path)?;
        let evidence = fs::read_to_string(path)?;
        assert_eq!(
            evidence.strip_prefix(&manifest.expected),
            Some(
                format!(
                    "{app_hash}\t{APP}/_buildenv\n{app_hash}\t{APP}/_statistics\n{lib_hash}\t{LIB}/_buildenv\n{lib_hash}\t{LIB}/_statistics\n"
                )
                .as_str()
            )
        );
        let repeated = "obsr-app_1.0-1_amd64.deb";
        let error = manifest
            .add_package(
                LIB,
                &BTreeMap::from([(repeated, 8)]),
                &BTreeMap::from([(repeated, lib_hash.as_str())]),
            )
            .expect_err("ordinary artifacts must still be unique across packages");
        assert_eq!(error.to_string(), format!("duplicate artifact {repeated}"));
        Ok(())
    }

    #[test]
    fn binarylist_rejects_metadata_duplicates_and_unrecognized_names() -> Result<()> {
        for (name, expected) in [
            ("_buildenv", "duplicate build artifact"),
            ("_statistics", "duplicate build artifact"),
            ("_other", "invalid build artifact name"),
            ("_buildenv.bak", "invalid build artifact name"),
            ("../_statistics", "invalid build artifact name"),
        ] {
            let xml = binarylist(APP_FILES.into_iter().chain([name]))?;
            let doc = Document::parse(&xml)?;
            let error = inventory(&doc).expect_err("invalid binarylist must be rejected");
            assert!(error.to_string().contains(expected), "{name}: {error}");
        }
        Ok(())
    }

    #[test]
    fn old_app_job_cannot_satisfy_library_upgrade_with_unchanged_sources() -> Result<()> {
        let expected = WantedJob {
            package: APP,
            source: "same",
            version: "1.0",
            after: 2,
        };
        let before = r#"<jobhistlist><jobhist package="obsr-app" srcmd5="same" versrel="unknown-1" bcnt="2" code="succeeded" endtime="123"/></jobhistlist>"#;
        let after = before.replace(r#"bcnt="2""#, r#"bcnt="3""#);
        let old = Document::parse(before)?;
        let new = Document::parse(&after)?;
        assert!(!expected.matches(latest_job(&old, APP)?.context("missing old job")?));
        assert!(expected.matches(latest_job(&new, APP)?.context("missing new job")?));
        assert!(same_app_job(before, &after).is_err());
        assert!(
            same_app_job(
                before,
                &before.replace(r#"endtime="123""#, r#"endtime="124""#)
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn support_dependency_must_be_current_and_untracked() -> Result<()> {
        let info = format!(
            r#"<buildinfo><bdep name="{SUPPORT}" project="{PROJECT}" repository="{REPO}" version="2.0" release="1" arch="all" hdrmd5="0123456789abcdef0123456789abcdef" notmeta="1"/></buildinfo>"#
        );
        let verify = |xml: &str| {
            let doc = Document::parse(xml)?;
            check_dependency(doc.root_element(), SUPPORT, "2.0-1", "all", Tracked::No)
        };
        verify(&info)?;
        assert!(verify(&info.replace("2.0", "1.0")).is_err());
        assert!(verify(&info.replace(r#"notmeta="1""#, r#"notmeta="0""#)).is_err());
        Ok(())
    }

    #[test]
    fn debian_source_group_must_match_downloaded_tarball() -> Result<()> {
        let member = "obsr-app_1.0.tar.xz";
        let artifact = BuildArtifacts {
            version: "1.0",
            dsc: "obsr-app_1.0.dsc",
            tarball: member,
        };
        let digest = "a".repeat(64);
        let dsc = format!(
            "Format: 3.0 (native)\nSource: obsr-app\nVersion: 1.0\nChecksums-Sha256:\n {digest} 32 {member}\nFiles:\n"
        );
        let sizes = BTreeMap::from([(member, 32)]);
        let hashes = BTreeMap::from([(member, digest.as_str())]);
        check_source_group(&dsc, &artifact, &sizes, &hashes, APP)?;
        assert!(
            check_source_group(
                &dsc.replace(" 32 ", " 33 "),
                &artifact,
                &sizes,
                &hashes,
                APP
            )
            .is_err()
        );
        assert!(
            check_source_group(
                &dsc.replace(member, "other.tar.xz"),
                &artifact,
                &sizes,
                &hashes,
                APP
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn all_metadata_and_regular_outputs_are_required_for_a_successful_app_build() -> Result<()> {
        let wanted = first_job(APP);
        let xml = binarylist(APP_FILES)?;
        let doc = Document::parse(&xml)?;
        check_artifact_names(&inventory(&doc)?, wanted)?;
        for missing in APP_FILES {
            let xml = binarylist(APP_FILES.into_iter().filter(|&name| name != missing))?;
            let doc = Document::parse(&xml)?;
            assert!(
                check_artifact_names(&inventory(&doc)?, wanted).is_err(),
                "accepted missing {missing}"
            );
        }
        let wrong_debug = xml.replace(
            "obsr-app-dbgsym_1.0-1_amd64.ddeb",
            "obsr-app-dbgsym_1.0-2_amd64.ddeb",
        );
        let doc = Document::parse(&wrong_debug)?;
        assert!(check_artifact_names(&inventory(&doc)?, wanted).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn maintainer_download_requires_http_200_and_exact_original_bytes() -> Result<()> {
        let original = b"\xff\0original";
        for name in [
            "obsr-app-dbgsym_2.0-1_amd64.ddeb",
            "_buildenv",
            "_statistics",
        ] {
            check_maintainer_download(
                APP,
                name,
                StatusCode::OK,
                async { Ok(original.as_slice()) },
                original,
            )
            .await?;
            for (status, actual) in [
                (StatusCode::NOT_FOUND, original.as_slice()),
                (StatusCode::PARTIAL_CONTENT, original.as_slice()),
                (StatusCode::OK, b"\xfe\0original".as_slice()),
                (StatusCode::OK, &original[..original.len() - 1]),
            ] {
                let error =
                    check_maintainer_download(APP, name, status, async { Ok(actual) }, original)
                        .await
                        .expect_err("wrong status or bytes must reject the download");
                let message = error.to_string();
                assert!(message.contains(&format!("{APP}/{name}")), "{message}");
                assert!(message.contains(&format!("HTTP {status}")), "{message}");
            }
        }
        Ok(())
    }

    #[test]
    fn reader_inventory_rejects_protected_artifacts_even_with_the_expected_binary() -> Result<()> {
        let expected = BTreeMap::from([("obsr-app_1.0_amd64.deb", vec![0; 8])]);
        let visible = r#"<binary filename="obsr-app_1.0_amd64.deb" size="8"/>"#;
        check_visible_inventory(&format!("<binarylist>{visible}</binarylist>"), &expected)?;
        for hidden in [
            "obsr-app_1.0.tar.xz",
            "obsr-app_1.0.dsc",
            "obsr-app-dbgsym_1.0_amd64.ddeb",
            "_buildenv",
            "_statistics",
        ] {
            let leaked = format!(
                r#"<binarylist>{visible}<binary filename="{hidden}" size="11"/></binarylist>"#
            );
            assert!(
                check_visible_inventory(&leaked, &expected).is_err(),
                "leaked {hidden}"
            );
        }
        Ok(())
    }

    #[test]
    fn reader_cpio_rejects_protected_artifacts_and_checks_remaining_payload() -> Result<()> {
        fn archive(members: &[(&str, &[u8])]) -> Vec<u8> {
            let mut archive = Vec::new();
            for &(name, payload) in members.iter().chain(&[("TRAILER!!!", b"".as_slice())]) {
                archive.extend_from_slice(b"070701");
                for field in [
                    0,
                    0o100644,
                    0,
                    0,
                    1,
                    0,
                    payload.len(),
                    0,
                    0,
                    0,
                    0,
                    name.len() + 1,
                    0,
                ] {
                    archive.extend_from_slice(format!("{field:08x}").as_bytes());
                }
                archive.extend_from_slice(name.as_bytes());
                archive.resize((archive.len() + 1).next_multiple_of(4), 0);
                archive.extend_from_slice(payload);
                archive.resize(archive.len().next_multiple_of(4), 0);
            }
            archive
        }
        let name = "obsr-app_1.0_amd64.deb";
        let expected = BTreeMap::from([(name, b"debian".to_vec())]);
        check_visible_archive(&archive(&[(name, b"debian")]), &expected)?;
        assert!(check_visible_archive(&archive(&[(name, b"broken")]), &expected).is_err());
        for hidden in ["obsr-app-dbgsym_1.0_amd64.ddeb", "_buildenv", "_statistics"] {
            let leaked = archive(&[(name, b"debian"), (hidden, b"protected")]);
            assert!(
                check_visible_archive(&leaked, &expected).is_err(),
                "leaked {hidden}"
            );
        }
        Ok(())
    }
}
