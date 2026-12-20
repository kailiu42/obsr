use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::Instant;

use anyhow::{Context, Result, ensure};
use md5::{Digest, Md5};
use reqwest::{Method, RequestBuilder, StatusCode, header};
use roxmltree::Document;
use tokio::process::Command;

use super::{BASE, PROJECT};
use crate::e2e::{Run, exec};
use crate::{checksum, cpio, rewrite::Rewrites, xml};

// Only the disposable Compose oracle may receive the development Basic credentials.
pub(in crate::e2e) const UPSTREAM: &str = "http://127.0.0.1:3000";
const PASSWORD: &str = "opensuse";
const OSC_VERSION: &str = "1.28.0";
const TARGET: &str = "standard/x86_64";
const MISSING: &str = "obsr-oracle-missing";
const SOURCES: &[(&str, &[&str])] = &[
    ("obsr-lib", &["PKGBUILD", "obsr.c", "obsr.h"]),
    ("obsr-app", &["PKGBUILD", "main.c"]),
];

pub(in crate::e2e) fn upstream(
    run: &Run,
    user: &str,
    method: Method,
    path: &str,
) -> RequestBuilder {
    run.client
        .request(method, format!("{UPSTREAM}{path}"))
        .basic_auth(user, Some(PASSWORD))
}

pub(in crate::e2e) async fn write_upstream(
    run: &Run,
    user: &str,
    method: Method,
    path: &str,
    content_type: &str,
    body: Vec<u8>,
) -> Result<()> {
    upstream(run, user, method, path)
        .header(header::CONTENT_TYPE, content_type)
        .body(body)
        .send()
        .await?
        .error_for_status()
        .with_context(|| format!("provisioning upstream {path}"))?;
    Ok(())
}

pub(in crate::e2e) async fn response(
    request: RequestBuilder,
    status: StatusCode,
) -> Result<reqwest::Response> {
    let response = request.send().await?;
    ensure!(
        response.status() == status,
        "{}: expected HTTP {status}, got {}",
        response.url(),
        response.status()
    );
    Ok(response)
}

pub(in crate::e2e) async fn upstream_text(run: &Run, path: &str) -> Result<String> {
    Ok(
        response(upstream(run, "alice", Method::GET, path), StatusCode::OK)
            .await?
            .text()
            .await?,
    )
}

fn is_published(result: &str) -> Result<bool> {
    let document = Document::parse(result)?;
    Ok(document.descendants().any(|node| {
        node.has_tag_name("result")
            && node.attribute("repository") == Some("standard")
            && node.attribute("arch") == Some("x86_64")
            && node.attribute("code") == Some("published")
            && node.attribute("dirty") != Some("true")
            && SOURCES.iter().all(|(name, _)| {
                node.children().any(|status| {
                    status.has_tag_name("status")
                        && status.attribute("package") == Some(*name)
                        && status.attribute("code") == Some("succeeded")
                })
            })
    }))
}

async fn build_sources(run: &Run, fixtures: &Path, work: &Path) -> Result<String> {
    for &(name, files) in SOURCES {
        let checkout = checkout_fixture(run, PROJECT, name, work).await?;
        for file in files {
            fs::copy(fixtures.join(name).join(file), checkout.join(file))?;
        }
        let mut add = vec!["add"];
        add.extend_from_slice(files);
        upstream_osc(run, work, &add, &checkout).await?;
        upstream_osc(
            run,
            work,
            &["commit", "-m", "Add Arch lifecycle fixture"],
            &checkout,
        )
        .await?;
    }

    let path = format!("/build/{PROJECT}/_result?repository=standard&arch=x86_64");
    let deadline = Instant::now() + run.build_timeout;
    loop {
        let result = upstream_text(run, &path).await?;
        if is_published(&result)? {
            return Ok(result);
        }
        ensure!(
            Instant::now() < deadline,
            "pinned upstream did not publish v1: {result}"
        );
        tokio::time::sleep(run.poll).await;
    }
}

pub(in crate::e2e) async fn provision_projects(
    run: &Run,
    fixtures: &Path,
    base_project: &str,
    project: &str,
    seed: &[PathBuf],
) -> Result<()> {
    setup_projects(run, fixtures, base_project, project).await?;
    let base = format!("/build/{base_project}/{TARGET}/_repository");
    for (i, path) in seed.iter().enumerate() {
        let filename = path
            .file_name()
            .and_then(|name| name.to_str())
            .context("invalid locked base filename")?;
        let wipe = if i == 0 { "?wipe=1" } else { "" };
        write_upstream(
            run,
            "Admin",
            Method::PUT,
            &format!("{base}/{filename}{wipe}"),
            "application/octet-stream",
            fs::read(path)?,
        )
        .await?;
    }
    Ok(())
}

pub(super) async fn setup_projects(
    run: &Run,
    fixtures: &Path,
    base_project: &str,
    project: &str,
) -> Result<()> {
    for project in [project, base_project] {
        let path = format!("/source/{project}?force=1");
        let status = upstream(run, "Admin", Method::DELETE, &path)
            .send()
            .await?
            .status();
        ensure!(
            status.is_success() || status == StatusCode::NOT_FOUND,
            "resetting upstream {project}: {status}"
        );
    }
    for (project, file) in [(base_project, "base.xml"), (project, "project.xml")] {
        let meta = fs::read_to_string(fixtures.join(file))?;
        let maintainer = r#"userid="obsr-e2e" role="maintainer""#;
        ensure!(meta.contains(maintainer), "{file} has no test maintainer");
        write_upstream(
            run,
            "Admin",
            Method::PUT,
            &format!("/source/{project}/_meta"),
            "application/xml",
            meta.replace(maintainer, r#"userid="alice" role="maintainer""#)
                .into_bytes(),
        )
        .await?;
    }
    write_upstream(
        run,
        "alice",
        Method::PUT,
        &format!("/source/{base_project}/_config"),
        "text/plain",
        fs::read(fixtures.join("prjconf"))?,
    )
    .await?;
    write_upstream(
        run,
        "alice",
        Method::POST,
        &format!("/source/{project}?cmd=createkey"),
        "application/octet-stream",
        Vec::new(),
    )
    .await?;
    Ok(())
}

pub(in crate::e2e) async fn checkout_fixture(
    run: &Run,
    project: &str,
    name: &str,
    work: &Path,
) -> Result<PathBuf> {
    let meta = format!(
        r#"<package project="{project}" name="{name}">
  <title>{name}</title><description>OBSR lifecycle fixture</description>
</package>"#
    );
    write_upstream(
        run,
        "alice",
        Method::PUT,
        &format!("/source/{project}/{name}/_meta"),
        "application/xml",
        meta.into_bytes(),
    )
    .await?;
    upstream_osc(run, work, &["checkout", project, name], work).await?;
    Ok(work.join(project).join(name))
}

pub(in crate::e2e) async fn upstream_osc(
    run: &Run,
    work: &Path,
    args: &[&str],
    cwd: &Path,
) -> Result<String> {
    run.exec(
        Command::new(&run.python_osc)
            .arg("--config")
            .arg(work.join("upstream.oscrc"))
            .env_remove("HTTP_PROXY")
            .env_remove("http_proxy")
            .env("XDG_STATE_HOME", work)
            .args(args)
            .current_dir(cwd),
    )
    .await
}

pub(in crate::e2e) struct Differential<'a> {
    pub(in crate::e2e) run: &'a mut Run,
    reports: PathBuf,
    failures: Vec<String>,
    raw_xml: &'static [&'static str],
}

#[derive(Clone, Copy)]
pub(in crate::e2e) enum Side {
    Upstream,
    Obsr,
}

impl Side {
    pub(in crate::e2e) fn label(self) -> &'static str {
        match self {
            Self::Upstream => "upstream",
            Self::Obsr => "obsr",
        }
    }

    pub(in crate::e2e) fn request(self, run: &Run, method: Method, path: &str) -> RequestBuilder {
        match self {
            Self::Upstream => upstream(run, "alice", method, path),
            Self::Obsr => run.request(method, path),
        }
    }
}

impl<'a> Differential<'a> {
    pub(in crate::e2e) fn new(run: &'a mut Run, reports: PathBuf) -> Self {
        Self {
            run,
            reports,
            failures: Vec::new(),
            raw_xml: &[],
        }
    }

    fn save_raw(&self, name: &str, side: &str, body: &[u8]) -> Result<()> {
        if self.raw_xml.contains(&name) {
            fs::write(
                self.reports.join(format!("{name}.{side}.xml")),
                self.run.scrub(&String::from_utf8_lossy(body)),
            )?;
        }
        Ok(())
    }

    pub(in crate::e2e) fn finish(self) -> Result<()> {
        ensure!(
            self.failures.is_empty(),
            "differential failed (see {}): {}",
            self.reports.display(),
            self.failures.join(", ")
        );
        Ok(())
    }

    fn compare(&mut self, name: &str, upstream: String, candidate: String) -> Result<()> {
        let equal = upstream == candidate;
        for (target, data) in [("upstream", upstream), ("obsr", candidate)] {
            fs::write(
                self.reports.join(format!("{name}.{target}.txt")),
                self.run.scrub(&data),
            )?;
        }
        if !equal {
            self.failures.push(name.to_owned());
        }
        Ok(())
    }

    pub(in crate::e2e) fn compare_results(
        &mut self,
        name: &str,
        upstream: Result<String>,
        obsr: Result<String>,
    ) -> Result<()> {
        let [upstream, obsr] =
            [(Side::Upstream, upstream), (Side::Obsr, obsr)].map(|(side, value)| match value {
                Ok(text) => text,
                Err(err) => {
                    self.failures.push(format!("{name}:{}", side.label()));
                    format!("{err:#}")
                }
            });
        self.compare(name, upstream, obsr)
    }

    pub(in crate::e2e) async fn probe(
        &mut self,
        name: &str,
        method: Method,
        path: &str,
        status: StatusCode,
        data: Option<&[u8]>,
        normalize: impl Fn(Side, &[u8]) -> Result<String>,
    ) -> Result<()> {
        self.run.refresh().await?;
        let mut normalized = Vec::with_capacity(2);
        for source in [Side::Upstream, Side::Obsr] {
            let side = source.label();
            let mut request = source.request(self.run, method.clone(), path);
            request = request.header(header::ACCEPT, "application/xml");
            if let Some(data) = data {
                request = request
                    .header(header::CONTENT_TYPE, "text/plain")
                    .body(data.to_vec());
            }
            let fetched = request
                .send()
                .await
                .with_context(|| format!("{side} {path}"))?;
            let observed = fetched.status();
            let error = fetched
                .headers()
                .get("x-opensuse-errorcode")
                .map(|value| value.to_str().map(str::to_owned))
                .transpose()?
                .unwrap_or_default();
            let body = fetched.bytes().await?;
            self.save_raw(name, side, &body)?;
            let summary = if observed == status {
                normalize(source, &body)
            } else {
                Err(anyhow::anyhow!("expected HTTP {status}"))
            };
            let summary = match summary {
                Ok(summary) => summary,
                Err(err) => {
                    self.failures.push(format!("{name}:{side}"));
                    match std::str::from_utf8(&body) {
                        Ok(text) if body.len() <= 32 * 1024 => format!("{err:#}\n{text}"),
                        _ => format!("{err:#}\n{} bytes; MD5 {}", body.len(), digest(&body)),
                    }
                }
            };
            normalized.push(format!("HTTP {observed}\nerrorcode={error}\n{summary}"));
        }
        let candidate = normalized.pop().context("missing OBSR response")?;
        let baseline = normalized.pop().context("missing upstream response")?;
        self.compare(name, baseline, candidate)
    }

    pub(in crate::e2e) async fn osc(
        &mut self,
        work: &Path,
        name: &str,
        args: &[&str],
        normalize: impl Fn(Side, &[u8]) -> Result<String>,
    ) -> Result<()> {
        self.run.refresh().await?;
        let baseline = upstream_osc(self.run, work, args, work).await;
        let candidate = self.run.python_args(args, Some(work)).await;
        for (side, result) in [("upstream", &baseline), ("obsr", &candidate)] {
            if let Ok(text) = result {
                self.save_raw(name, side, text.as_bytes())?;
            }
        }
        self.compare_results(
            name,
            baseline.and_then(|text| normalize(Side::Upstream, text.as_bytes())),
            candidate.and_then(|text| normalize(Side::Obsr, text.as_bytes())),
        )
    }
}

pub(in crate::e2e) fn xml_body(body: &[u8]) -> Result<String> {
    Ok(xml::normalize(body, &xml::Options::default(), &Rewrites::default())?.canonical)
}

fn buildinfo(body: &[u8], headers: &BTreeMap<&str, String>, stored_recipe: bool) -> Result<String> {
    let text = std::str::from_utf8(body)?;
    let document = Document::parse(text)?;
    let root = document.root_element();
    ensure!(root.has_tag_name("buildinfo"), "not a buildinfo document");
    ensure!(
        root.children().all(|node| !node.has_tag_name("error")),
        "unexpected build dependency error"
    );
    if stored_recipe {
        ensure!(
            root.children()
                .any(|node| node.has_tag_name("file") && node.text() == Some("PKGBUILD")),
            "the stored recipe selection is not PKGBUILD"
        );
    }
    let mut dependencies = HashSet::new();
    let mut replacements = Vec::new();
    let mut preinstalled_curl = false;
    let mut preinstalled_ca_certificates = false;
    for dep in root.children().filter(|node| node.has_tag_name("bdep")) {
        let name = dep.attribute("name").context("unnamed build dependency")?;
        dependencies.insert(name);
        if dep.attribute("preinstall") == Some("1") {
            match name {
                "curl" => preinstalled_curl = true,
                "ca-certificates" => preinstalled_ca_certificates = true,
                _ => {}
            }
        }
        if let Some(expected) = headers.get(name) {
            let checksum = dep
                .attribute_node("hdrmd5")
                .with_context(|| format!("missing .PKGINFO checksum for {name}"))?;
            ensure!(
                checksum.value() == expected.as_str(),
                "wrong .PKGINFO checksum for {name}"
            );
            replacements.push(checksum.range_value());
        }
    }
    ensure!(
        dependencies.contains("obsr-lib")
            && dependencies.contains("obsr-data")
            && !dependencies.contains("obsr-wrong-arch"),
        "buildinfo did not select the x86_64 dependencies"
    );
    ensure!(preinstalled_curl, "buildinfo did not preinstall curl");
    ensure!(
        preinstalled_ca_certificates,
        "buildinfo did not preinstall ca-certificates"
    );
    // Only the two independently built inputs have volatile .PKGINFO
    // contents. Verify their references first; leave locked-base hashes and
    // all dependency ordering, versions, origins and flags in the comparison.
    let mut checked = text.to_owned();
    for range in replacements.into_iter().rev() {
        checked.replace_range(range, "verified-PKGINFO");
    }
    xml_body(checked.as_bytes())
}

fn missing_buildinfo(_: Side, body: &[u8]) -> Result<String> {
    let document = Document::parse(std::str::from_utf8(body)?)?;
    ensure!(
        document.root_element().has_tag_name("buildinfo")
            && document.descendants().any(|node| {
                node.has_tag_name("error") && node.text().is_some_and(|text| text.contains(MISSING))
            }),
        "buildinfo did not report the requested missing dependency"
    );
    xml_body(body)
}

pub(in crate::e2e) fn binary_list(_: Side, body: &[u8]) -> Result<String> {
    Ok(xml::normalize(
        body,
        &xml::Options {
            mask: vec![xml::Mask::Required("/binarylist/binary/@mtime".into())],
            // A directory listing is a set; cpio request order is tested separately.
            unordered: vec!["/binarylist".into()],
        },
        &Rewrites::default(),
    )?
    .canonical)
}

fn digest(body: &[u8]) -> String {
    checksum::lowercase_hex(&Md5::digest(body))
}

fn archive(body: &[u8], first: &[u8], second: &[u8]) -> Result<String> {
    let mut members = Vec::new();
    cpio::for_each_member(body, |name, content| {
        let info = match members.len() {
            0 if content == first => digest(content),
            1 if content == second => digest(content),
            2 if name == ".errors" => {
                let error = std::str::from_utf8(content)?;
                ensure!(error.contains(MISSING), "cpio .errors omitted {MISSING}");
                error.to_owned()
            }
            _ => anyhow::bail!("unexpected newc member {name} at {}", members.len()),
        };
        members.push(format!("{name}\t{info}"));
        Ok(())
    })?;
    ensure!(
        members.len() == 3,
        "newc did not return two packages and .errors"
    );
    Ok(members.join("\n"))
}

fn build_config(_: Side, body: &[u8]) -> Result<String> {
    let text = std::str::from_utf8(body)?;
    ensure!(
        text.lines().any(|line| line == "Type: arch"),
        "not an Arch build config"
    );
    normalize_config(text)
}

pub(in crate::e2e) fn normalize_config(text: &str) -> Result<String> {
    // The upstream config renderer gets the vendor host from instance configuration.
    // Instances are intentionally distinct; the signing project stays literal.
    let vendor = "%vendor obs://";
    let mut config = String::new();
    for line in text.lines() {
        if let Some((host, project)) = line
            .strip_prefix(vendor)
            .and_then(|value| value.split_once('/'))
        {
            ensure!(!host.is_empty(), "empty build configuration vendor host");
            config.push_str(vendor);
            config.push_str("instance/");
            config.push_str(project);
        } else {
            config.push_str(line);
        }
        config.push('\n');
    }
    Ok(config)
}

async fn built_headers(
    run: &Run,
    side: Side,
    repository: &str,
    dir: &Path,
) -> Result<BTreeMap<&'static str, String>> {
    let package = dir.join(format!("{}.pkg.tar", side.label()));
    let mut headers = BTreeMap::new();
    for name in ["obsr-lib", "obsr-data"] {
        let response = response(
            side.request(run, Method::GET, &format!("{repository}/{name}")),
            StatusCode::OK,
        )
        .await?;
        fs::write(&package, response.bytes().await?)?;
        let output = exec::capture(
            Command::new("bsdtar")
                .arg("-xOf")
                .arg(&package)
                .arg(".PKGINFO"),
            &run.private,
        )
        .await?;
        ensure!(
            output.status.success(),
            "{}: cannot inspect {name} .PKGINFO: {}",
            side.label(),
            String::from_utf8_lossy(&output.stderr)
        );
        ensure!(
            std::str::from_utf8(&output.stdout)?
                .lines()
                .any(|line| line.strip_prefix("pkgname = ") == Some(name)),
            "{}: by-name binary is not {name}",
            side.label()
        );
        headers.insert(name, digest(&output.stdout));
    }
    Ok(headers)
}

async fn indexes(run: &Run, side: Side, work: &Path) -> Result<String> {
    let name = PROJECT.replace(':', "_");
    let work = work.join(format!("{}-index", side.label()));
    fs::create_dir(&work)?;
    let url = match side {
        Side::Upstream => format!("{UPSTREAM}/published/{PROJECT}/{TARGET}"),
        Side::Obsr => run.arch_url().await?,
    };
    let fetch = |file: &str| {
        let request = run.client.get(format!("{url}/{file}"));
        match side {
            Side::Upstream => request.basic_auth("alice", Some(PASSWORD)),
            Side::Obsr => request,
        }
    };
    for stem in ["db", "files"] {
        for suffix in ["", ".sig", ".tar.gz", ".tar.gz.sig"] {
            let file = format!("{name}.{stem}{suffix}");
            let response = response(fetch(&file), StatusCode::OK).await?;
            fs::write(work.join(&file), response.bytes().await?)?;
        }
    }
    let script = run.root.join("e2e/fixtures/arch/oracle/index.py");
    let list = run
        .exec(
            Command::new("python3")
                .arg(&script)
                .args(["list", &name])
                .arg(&work),
        )
        .await?;
    for package in list.lines() {
        ensure!(
            package
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._+-:".contains(&byte))
                && package.contains(".pkg.tar."),
            "unsafe Arch package filename {package:?}"
        );
        for file in [package.to_owned(), format!("{package}.sig")] {
            let response = response(fetch(&file), StatusCode::OK).await?;
            fs::write(work.join(&file), response.bytes().await?)?;
        }
    }
    run.exec(
        Command::new("python3")
            .arg(script)
            .args(["compare", &name])
            .arg(work),
    )
    .await
}

pub(in crate::e2e) async fn prepare(run: &Run, work: &Path, reports: &Path) -> Result<()> {
    fs::create_dir(work)?;
    fs::create_dir_all(reports)?;
    let oracle = run.root.join("../../target/compat-oracle");
    let pin = fs::read_to_string(run.root.join("upstream/UPSTREAM_REF"))?;
    let actual = run
        .exec(
            Command::new("git")
                .arg("-C")
                .arg(oracle.join("open-build-service"))
                .args(["rev-parse", "HEAD"]),
        )
        .await
        .context("start the independent pinned OBS via crates/obsr-compat-qa/oracle/up.sh")?;
    ensure!(
        pin.trim() == actual.trim(),
        "upstream checkout is not at UPSTREAM_REF"
    );
    let images =
        fs::read(oracle.join("images.json")).context("missing upstream image provenance")?;
    let images: serde_json::Value = serde_json::from_slice(&images)?;
    for service in ["db", "cache", "backend", "worker", "frontend"] {
        ensure!(
            images[service]
                .as_str()
                .and_then(|value| value.strip_prefix("sha256:"))
                .is_some_and(|hash| {
                    hash.len() == 64 && hash.bytes().all(|byte| byte.is_ascii_hexdigit())
                }),
            "missing upstream {service} image digest"
        );
    }
    let mut config = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(work.join("upstream.oscrc"))?;
    writeln!(
        config,
        "[general]\napiurl = {UPSTREAM}\nuse_keyring = 0\n[{UPSTREAM}]\nuser = alice\npass = {PASSWORD}"
    )?;
    let version = upstream_osc(run, work, &["version"], work).await?;
    ensure!(
        version.trim() == OSC_VERSION,
        "upstream osc must be {OSC_VERSION}, found {version:?}"
    );
    fs::write(
        reports.join("provenance.json"),
        serde_json::to_vec_pretty(&serde_json::json!({
            "upstream_ref": pin.trim(),
            "python_osc": version.trim(),
            "images": images,
        }))?,
    )?;
    Ok(())
}

impl Run {
    /// Compare v1 with independent OBS builds and Python osc on the pinned stack.
    pub(in crate::e2e) async fn arch_oracle(&mut self, seed: &[PathBuf]) -> Result<()> {
        ensure!(!seed.is_empty(), "Arch oracle needs verified base packages");
        let fixtures = self.root.join("e2e/fixtures/arch");
        let work = self.private.join("arch-oracle");
        let reports = self.artifacts.join("arch-oracle");
        let result = build_sources(self, &fixtures, &work).await?;
        fs::write(reports.join("v1-result.upstream.xml"), self.scrub(&result))?;
        // Building on the oracle can outlast the OBSR token lifetime.
        self.refresh().await?;
        let mut diff = Differential::new(self, reports);
        diff.raw_xml = &[
            "buildinfo-get",
            "buildinfo-post-raw",
            "osc-buildinfo-post-newc",
        ];
        let recipe = fs::read(fixtures.join("obsr-app/PKGBUILD"))?;
        // osc splits arguments at slashes before deciding which one is the recipe.
        fs::write(work.join("PKGBUILD"), &recipe)?;
        let build = format!("/build/{PROJECT}/{TARGET}");
        let base = format!("/build/{BASE}/{TARGET}/_repository");
        let info = format!("{build}/obsr-app/_buildinfo");
        let submitted = format!("{build}/_repository/_buildinfo");
        let ok = StatusCode::OK;

        diff.osc(
            &work,
            "osc-targets",
            &["repos", PROJECT, "obsr-app"],
            |_, body| {
                let text = std::str::from_utf8(body)?;
                ensure!(
                    text.split_whitespace().eq(["standard", "x86_64"]),
                    "osc did not select standard/x86_64"
                );
                Ok("standard x86_64".to_owned())
            },
        )
        .await?;
        diff.osc(
            &work,
            "osc-buildconfig",
            &["buildconfig", PROJECT, "standard"],
            build_config,
        )
        .await?;
        let repo = format!("{build}/_repository");
        let upstream_headers = built_headers(diff.run, Side::Upstream, &repo, &work).await;
        let obsr_headers = built_headers(diff.run, Side::Obsr, &repo, &work).await;
        let normalize_buildinfo = |side, body: &[u8], stored_recipe| {
            let headers = match side {
                Side::Upstream => &upstream_headers,
                Side::Obsr => &obsr_headers,
            };
            buildinfo(
                body,
                headers.as_ref().map_err(|err| anyhow::anyhow!("{err:#}"))?,
                stored_recipe,
            )
        };
        diff.probe(
            "buildinfo-get",
            Method::GET,
            &info,
            ok,
            None,
            |side, body| normalize_buildinfo(side, body, true),
        )
        .await?;
        diff.probe(
            "buildinfo-post-raw",
            Method::POST,
            &submitted,
            ok,
            Some(&recipe),
            |side, body| normalize_buildinfo(side, body, false),
        )
        .await?;
        // osc 1.28 sends local recipes as newc, with the recipe as the first member.
        diff.osc(
            &work,
            "osc-buildinfo-post-newc",
            &[
                "buildinfo",
                "--no-debug-packages",
                PROJECT,
                "_repository",
                "standard",
                "x86_64",
                "PKGBUILD",
            ],
            |side, body| normalize_buildinfo(side, body, false),
        )
        .await?;
        diff.probe(
            "buildinfo-missing",
            Method::POST,
            &submitted,
            ok,
            Some(&fs::read(fixtures.join("oracle/PKGBUILD.missing"))?),
            missing_buildinfo,
        )
        .await?;
        diff.probe("repository-list", Method::GET, &base, ok, None, binary_list)
            .await?;
        let package = |name: &str| {
            let prefix = format!("{name}-");
            seed.iter()
                .find(|path| {
                    path.file_name()
                        .and_then(|value| value.to_str())
                        .and_then(|value| value.strip_prefix(&prefix))
                        .and_then(|version| version.as_bytes().first())
                        .is_some_and(u8::is_ascii_digit)
                })
                .with_context(|| format!("missing locked oracle input {name}"))
        };
        let first = package("filesystem")?;
        let second = package("zlib")?;
        let first_bytes = fs::read(first)?;
        let second_bytes = fs::read(second)?;
        for (label, binary) in [
            ("repository-by-name", "filesystem"),
            (
                "repository-by-filename",
                first
                    .file_name()
                    .and_then(|name| name.to_str())
                    .context("invalid filename")?,
            ),
        ] {
            diff.probe(
                label,
                Method::GET,
                &format!("{base}/{binary}"),
                ok,
                None,
                |_, body| {
                    ensure!(
                        body == first_bytes.as_slice(),
                        "binary differs from locked input"
                    );
                    Ok(digest(body))
                },
            )
            .await?;
        }
        diff.probe(
            "repository-error",
            Method::GET,
            &format!("{base}/{MISSING}"),
            StatusCode::NOT_FOUND,
            None,
            |_, body| xml_body(body),
        )
        .await?;
        diff.probe(
            "repository-cpio",
            Method::GET,
            &format!("{base}?view=cpio&binary=filesystem&binary=zlib&binary={MISSING}"),
            ok,
            None,
            |_, body| archive(body, &first_bytes, &second_bytes),
        )
        .await?;
        diff.run.refresh().await?;
        let upstream_index = indexes(diff.run, Side::Upstream, &work).await;
        let obsr_index = indexes(diff.run, Side::Obsr, &work).await;
        diff.compare_results("indexes", upstream_index, obsr_index)?;
        diff.finish()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use roxmltree::Document;

    use super::buildinfo;

    #[test]
    fn buildinfo_only_normalizes_verified_local_checksums() -> anyhow::Result<()> {
        let body = br#"<buildinfo><file>PKGBUILD</file>
            <bdep name="obsr-lib" hdrmd5="first" preinstall="1"/>
            <bdep name="obsr-data" hdrmd5="shared"/>
            <bdep name="filesystem" hdrmd5="shared"/>
            <bdep name="curl" preinstall="1"/>
            <bdep name="ca-certificates" preinstall="1"/>
        </buildinfo>"#;
        let upstream =
            BTreeMap::from([("obsr-lib", "first".into()), ("obsr-data", "shared".into())]);
        let candidate = BTreeMap::from([
            ("obsr-lib", "second".into()),
            ("obsr-data", "shared".into()),
        ]);
        let normalized = buildinfo(body, &upstream, true)?;
        let view = Document::parse(&normalized)?;
        let filesystem = view
            .descendants()
            .find(|node| node.attribute("name") == Some("filesystem"));
        assert_eq!(
            filesystem.and_then(|node| node.attribute("hdrmd5")),
            Some("shared")
        );
        assert!(buildinfo(body, &candidate, true).is_err());

        let different = std::str::from_utf8(body)?.replace("first", "second");
        assert_eq!(
            buildinfo(different.as_bytes(), &candidate, true)?,
            normalized
        );

        let different = different.replace(
            "hdrmd5=\"second\" preinstall",
            "hdrmd5=\"second\" vminstall",
        );
        assert_ne!(
            buildinfo(different.as_bytes(), &candidate, true)?,
            normalized
        );
        Ok(())
    }

    #[test]
    fn buildinfo_requires_preinstalled_curl_and_ca_certificates() -> anyhow::Result<()> {
        let curl = r#"<bdep name="curl" preinstall="1"/>"#;
        let certificates = r#"<bdep name="ca-certificates" preinstall="1"/>"#;
        let response = |curl, certificates| {
            format!(
                r#"<buildinfo>
                    <bdep name="obsr-lib"/>
                    <bdep name="obsr-data"/>
                    <bdep name="ca-certificates-utils" preinstall="1"/>
                    {curl}
                    {certificates}
                </buildinfo>"#
            )
        };
        let headers = BTreeMap::new();
        buildinfo(response(curl, certificates).as_bytes(), &headers, false)?;

        for (curl, certificates, missing) in [
            (curl, "", "ca-certificates"),
            (curl, r#"<bdep name="ca-certificates"/>"#, "ca-certificates"),
            ("", certificates, "curl"),
            (r#"<bdep name="curl"/>"#, certificates, "curl"),
        ] {
            let body = response(curl, certificates);
            let error = buildinfo(body.as_bytes(), &headers, false)
                .expect_err("buildinfo must reject an incomplete preinstall closure");
            assert_eq!(
                error.to_string(),
                format!("buildinfo did not preinstall {missing}")
            );
        }
        Ok(())
    }
}
