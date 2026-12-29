//! HTTP transport, provenance, and evidence for the independent OBS oracle.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use md5::{Digest, Md5};
use reqwest::{Method, RequestBuilder, StatusCode, header};
use roxmltree::Document;
use tokio::process::Command;

use super::{Run, exec};
use crate::{checksum, rewrite::Rewrites, xml};

// Only the disposable Compose oracle may receive the development Basic credentials.
pub(in crate::e2e) const UPSTREAM: &str = "http://127.0.0.1:3000";
pub(in crate::e2e) const EVIDENCE_TIMEOUT: Duration = Duration::from_secs(10);
const PASSWORD: &str = "opensuse";
const TARGET: &str = "standard/x86_64";
const PROJECT_ERROR_LIMIT: usize = 8 * 1024;
static BASIC_VALUES: LazyLock<[String; 3]> = LazyLock::new(|| {
    ["Admin", "alice", "bob"].map(|user| STANDARD.encode(format!("{user}:{PASSWORD}")))
});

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

/// Scrub known Basic payloads even if an application echoes one outside the header.
pub(in crate::e2e) fn scrub_upstream_auth(mut text: String) -> String {
    for value in &*BASIC_VALUES {
        if text.contains(value) {
            text = text.replace(value, "[REDACTED]");
        }
    }
    text
}

pub(in crate::e2e) fn scrub_evidence(run: &Run, text: &str) -> String {
    let mut safe = String::new();
    for line in text.split_inclusive('\n') {
        let lower = line.to_ascii_lowercase();
        if [
            "authorization:",
            "cookie:",
            "http_headers",
            "client-secret",
            "pass =",
        ]
        .iter()
        .any(|marker| lower.contains(marker))
        {
            safe.push_str("[redacted credential line]\n");
        } else {
            safe.push_str(line);
        }
    }
    run.scrub(&safe).replace(PASSWORD, "[REDACTED]")
}

pub(in crate::e2e) fn save_evidence(run: &Run, path: &Path, text: &str) -> Result<()> {
    fs::write(path, scrub_evidence(run, text))
        .with_context(|| format!("writing {}", path.display()))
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

fn upstream_project_meta(mut meta: String) -> Result<String> {
    let document = Document::parse(&meta)?;
    let mut replacements = Vec::new();
    let mut has_maintainer = false;
    for person in document
        .root_element()
        .children()
        .filter(|node| node.has_tag_name("person"))
    {
        let Some(userid) = person.attribute_node("userid") else {
            continue;
        };
        if userid.value() != "obsr-e2e" {
            continue;
        }
        match person.attribute("role") {
            Some("maintainer") => has_maintainer = true,
            Some("reader") => (),
            _ => continue,
        }
        replacements.push(userid.range_value());
    }
    ensure!(has_maintainer, "project meta has no test maintainer");
    for range in replacements.into_iter().rev() {
        meta.replace_range(range, "alice");
    }
    Ok(meta)
}

async fn project_error_detail(run: &Run, mut response: reqwest::Response) -> Option<String> {
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.ok()? {
        if chunk.len() > PROJECT_ERROR_LIMIT - body.len() {
            return None;
        }
        body.extend_from_slice(&chunk);
    }
    let document = Document::parse(str::from_utf8(&body).ok()?).ok()?;
    let status = document.root_element();
    if !status.has_tag_name("status") {
        return None;
    }
    let code = status.attribute("code")?;
    let summary = status
        .children()
        .find(|node| node.has_tag_name("summary"))
        .and_then(|node| node.text())
        .unwrap_or_default();
    let safe = scrub_evidence(run, &format!("{code}: {summary}"));
    Some(safe.chars().take(512).collect())
}

async fn put_project_meta(run: &Run, path: &str, request: RequestBuilder) -> Result<()> {
    let response = request
        .timeout(EVIDENCE_TIMEOUT)
        .send()
        .await
        .with_context(|| format!("provisioning upstream {path}"))?;
    let status = response.status();
    if status.is_success() {
        return Ok(());
    }
    if let Some(detail) = project_error_detail(run, response).await {
        bail!("provisioning upstream {path}: HTTP {status}: {detail:?}");
    }
    bail!("provisioning upstream {path}: HTTP {status}");
}

pub(in crate::e2e) async fn setup_projects(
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
        let file = fixtures.join(file);
        let meta = upstream_project_meta(fs::read_to_string(&file)?)
            .with_context(|| format!("mapping upstream identities in {}", file.display()))?;
        let path = format!("/source/{project}/_meta");
        let request = upstream(run, "Admin", Method::PUT, &path)
            .header(header::CONTENT_TYPE, "application/xml")
            .body(meta);
        put_project_meta(run, &path, request).await?;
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

pub(in crate::e2e) fn xml_body(body: &[u8]) -> Result<String> {
    Ok(xml::normalize(body, &xml::Options::default(), &Rewrites::default())?.canonical)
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

pub(in crate::e2e) fn digest(body: &[u8]) -> String {
    checksum::lowercase_hex(&Md5::digest(body))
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

pub(in crate::e2e) async fn prepare(run: &Run, work: &Path, reports: &Path) -> Result<()> {
    require_independent_origin(run)?;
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
    fs::write(
        reports.join("provenance.json"),
        serde_json::to_vec_pretty(&serde_json::json!({
            "upstream_ref": pin.trim(),
            "upstream_transport": "HTTP Basic",
            "obsr_transport": "HTTP Bearer",
            "images": images,
        }))?,
    )?;
    Ok(())
}

fn require_independent_origin(run: &Run) -> Result<()> {
    let api = reqwest::Url::parse(&run.api).context("invalid OBSR API origin")?;
    let oracle = reqwest::Url::parse(UPSTREAM)?;
    let host = api.host_str().context("OBSR API URL has no host")?;
    let ip = host.trim_matches(['[', ']']).parse::<std::net::IpAddr>();
    let local = host.trim_end_matches('.').eq_ignore_ascii_case("localhost")
        || ip.is_ok_and(|ip| {
            let ip = ip.to_canonical();
            ip.is_loopback() || ip.is_unspecified()
        });
    ensure!(
        !local || api.port_or_known_default() != oracle.port_or_known_default(),
        "OBSR's API points at the pinned upstream frontend ({UPSTREAM})"
    );
    Ok(())
}

pub(in crate::e2e) fn safe_filename(name: &str) -> bool {
    !name.starts_with('.')
        && !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b".+_~-".contains(&byte))
}

struct SourceBlob {
    contents: Vec<u8>,
    md5: String,
}

type SourceFiles = BTreeMap<String, SourceBlob>;

fn load_sources(paths: impl IntoIterator<Item = PathBuf>) -> Result<SourceFiles> {
    let mut files = BTreeMap::new();
    for path in paths {
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .filter(|name| safe_filename(name))
            .with_context(|| format!("invalid fixture source filename {}", path.display()))?;
        let contents = fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
        let md5 = digest(&contents);
        ensure!(
            files
                .insert(name.to_owned(), SourceBlob { contents, md5 })
                .is_none(),
            "duplicate fixture source {name}"
        );
    }
    ensure!(!files.is_empty(), "empty fixture source manifest");
    Ok(files)
}

fn source_digest(files: &SourceFiles) -> String {
    // OBS hashes its sorted _files manifest as "md5  filename\n" lines.
    let mut hash = Md5::new();
    for (name, file) in files {
        hash.update(file.md5.as_bytes());
        hash.update(b"  ");
        hash.update(name.as_bytes());
        hash.update(b"\n");
    }
    checksum::lowercase_hex(&hash.finalize())
}

fn manifest_xml(files: &SourceFiles) -> String {
    let mut xml = String::from("<directory>");
    for (name, file) in files {
        // Names are restricted to safe_filename's ASCII allowlist.
        _ = write!(xml, r#"<entry name="{name}" md5="{}"/>"#, file.md5);
    }
    xml.push_str("</directory>");
    xml
}

fn directory(text: &str) -> Result<Document<'_>> {
    let document = Document::parse(text).context("invalid source directory XML")?;
    ensure!(
        document.root_element().has_tag_name("directory"),
        "expected source directory"
    );
    Ok(document)
}

fn validate_entries<'a>(
    document: &'a Document<'_>,
    files: &SourceFiles,
) -> Result<BTreeSet<&'a str>> {
    let mut entries = BTreeSet::new();
    for node in document
        .root_element()
        .children()
        .filter(|node| node.is_element())
    {
        ensure!(
            node.has_tag_name("entry"),
            "unexpected child in fixture source directory"
        );
        let name = node
            .attribute("name")
            .context("source entry name is missing")?;
        let file = files
            .get(name)
            .with_context(|| format!("unexpected fixture source {name}"))?;
        ensure!(
            node.attribute("md5") == Some(file.md5.as_str()),
            "fixture source {name} has unexpected MD5 (expected {})",
            file.md5
        );
        ensure!(entries.insert(name), "duplicate fixture source {name}");
    }
    Ok(entries)
}

fn validate_digest(document: &Document<'_>, expected: &str) -> Result<()> {
    let node = document.root_element();
    ensure!(
        node.attribute("error").is_none(),
        "source manifest returned an error"
    );
    ensure!(
        node.attribute("rev")
            .and_then(|rev| rev.parse::<u64>().ok())
            .is_some_and(|rev| rev > 0),
        "fixture source manifest has no committed revision"
    );
    ensure!(
        node.attribute("srcmd5") == Some(expected),
        "fixture source manifest digest differs: expected {expected}, got {:?}",
        node.attribute("srcmd5")
    );
    Ok(())
}

fn validate_head(text: &str, files: &SourceFiles, expected: &str) -> Result<()> {
    let head = directory(text)?;
    validate_digest(&head, expected)?;
    ensure!(
        validate_entries(&head, files)?.len() == files.len(),
        "HEAD omitted a fixture source"
    );
    Ok(())
}

async fn commit_sources(
    request: impl Fn(Method, &str) -> RequestBuilder,
    path: &str,
    files: &mut SourceFiles,
    expected: &str,
) -> Result<()> {
    let commit = request(Method::POST, &format!("{path}?cmd=commitfilelist"))
        .header(header::CONTENT_TYPE, "application/xml")
        .body(manifest_xml(files));
    let first = response(
        commit
            .try_clone()
            .context("cannot replay fixture manifest")?,
        StatusCode::OK,
    )
    .await?
    .text()
    .await?;
    let first = directory(&first)?;
    match first.root_element().attribute("error") {
        None => validate_digest(&first, expected),
        Some("missing") => {
            let missing = validate_entries(&first, files)?;
            ensure!(
                !missing.is_empty(),
                "missing source response listed no blobs"
            );
            for name in missing {
                let blob = files
                    .get_mut(name)
                    .context("missing blob was not present in fixture")?;
                response(
                    request(Method::PUT, &format!("{path}/{name}?rev=repository"))
                        .header(header::CONTENT_TYPE, "application/octet-stream")
                        .body(std::mem::take(&mut blob.contents)),
                    StatusCode::OK,
                )
                .await?;
            }
            let second = response(commit, StatusCode::OK).await?.text().await?;
            validate_digest(&directory(&second)?, expected)
                .context("retrying fixture commitfilelist")
        }
        Some(error) => bail!("commitfilelist returned unexpected directory error {error:?}"),
    }
}

pub(in crate::e2e) async fn submit_fixture(
    run: &mut Run,
    project: &str,
    package: &str,
    sources: impl IntoIterator<Item = PathBuf>,
    reports: &Path,
) -> Result<()> {
    let mut files = load_sources(sources)?;
    let expected = source_digest(&files);
    let path = format!("/source/{project}/{package}");
    let meta = format!(
        r#"<package project="{project}" name="{package}">
  <title>{package}</title><description>OBSR lifecycle fixture</description>
</package>"#
    );
    write_upstream(
        run,
        "alice",
        Method::PUT,
        &format!("{path}/_meta"),
        "application/xml",
        meta.into_bytes(),
    )
    .await?;
    commit_sources(
        |method, path| Side::Upstream.request(run, method, path),
        &path,
        &mut files,
        &expected,
    )
    .await
    .with_context(|| format!("committing upstream fixture {path}"))?;

    // OBSR created its own revision through the Rust CLI. Read both HEADs
    // against the same fixture without mutating the candidate.
    run.refresh().await?;
    let head = format!("{path}?rev=latest");
    let mut failures = Vec::new();
    for side in [Side::Upstream, Side::Obsr] {
        let result = async {
            let body = response(side.request(run, Method::GET, &head), StatusCode::OK)
                .await?
                .text()
                .await?;
            save_evidence(
                run,
                &reports.join(format!("source-{package}.{}.xml", side.label())),
                &body,
            )?;
            validate_head(&body, &files, &expected)
        }
        .await;
        if let Err(error) = result {
            failures.push(format!("{}: {error:#}", side.label()));
        }
    }
    ensure!(
        failures.is_empty(),
        "{head}: {}",
        scrub_evidence(run, &failures.join("; "))
    );
    Ok(())
}

pub(in crate::e2e) async fn recipe_archive(run: &Run, path: &Path, name: &str) -> Result<Vec<u8>> {
    let output = exec::capture(
        Command::new("sh").current_dir(path).args([
            "-c",
            "printf '%s\\n' \"$1\" | cpio -o -H newc",
            "sh",
            name,
        ]),
        &run.private,
    )
    .await?;
    ensure!(output.status.success(), "packing {name} for _buildinfo");
    Ok(output.stdout)
}

fn configured_target(body: &[u8], repo: &str, arch: &str) -> Result<String> {
    let document = Document::parse(str::from_utf8(body)?)?;
    let root = document.root_element();
    ensure!(root.has_tag_name("project"), "expected project metadata");
    let mut targets = root
        .children()
        .filter(|node| node.has_tag_name("repository"))
        .flat_map(|node| {
            node.children()
                .filter(|child| child.has_tag_name("arch"))
                .map(move |child| (node.attribute("name"), child.text()))
        });
    ensure!(
        targets.next() == Some((Some(repo), Some(arch))) && targets.next().is_none(),
        "expected {repo}/{arch} as the only configured build target"
    );
    Ok(format!("{repo} {arch}"))
}

fn enabled_target(body: &[u8], package: &str, repo: &str, arch: &str) -> Result<String> {
    let document = Document::parse(str::from_utf8(body)?)?;
    let root = document.root_element();
    ensure!(
        root.has_tag_name("package") && root.attribute("name") == Some(package),
        "expected metadata for {package}"
    );
    let disabled = root
        .children()
        .filter(|node| node.has_tag_name("build"))
        .flat_map(|node| node.children())
        .any(|flag| {
            flag.has_tag_name("disable")
                && flag.attribute("repository").is_none_or(|name| name == repo)
                && flag.attribute("arch").is_none_or(|name| name == arch)
        });
    ensure!(!disabled, "{package} disables build target {repo}/{arch}");
    Ok(format!("{repo} {arch} enabled"))
}

pub(in crate::e2e) struct Differential<'a> {
    pub(in crate::e2e) run: &'a mut Run,
    reports: PathBuf,
    failures: Vec<String>,
}

impl<'a> Differential<'a> {
    pub(in crate::e2e) fn new(run: &'a mut Run, reports: PathBuf) -> Self {
        Self {
            run,
            reports,
            failures: Vec::new(),
        }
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

    pub(in crate::e2e) fn compare_results(
        &mut self,
        name: &str,
        upstream: Result<String>,
        obsr: Result<String>,
    ) -> Result<()> {
        let equal = matches!((&upstream, &obsr), (Ok(left), Ok(right)) if left == right);
        for (side, value) in [(Side::Upstream, upstream), (Side::Obsr, obsr)] {
            let side = side.label();
            let data = match value {
                Ok(text) => text,
                Err(error) => {
                    self.failures.push(format!("{name}:{side}"));
                    format!("{error:#}")
                }
            };
            save_evidence(
                self.run,
                &self.reports.join(format!("{name}.{side}.txt")),
                &data,
            )?;
        }
        if !equal {
            self.failures.push(name.to_owned());
        }
        Ok(())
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
        let requests = self
            .requests(method, path, data.map(|body| ("text/plain", body)))
            .await?;
        self.probe_both(name, requests, status, None, normalize)
            .await
    }

    pub(in crate::e2e) async fn probe_text(
        &mut self,
        name: &str,
        path: &str,
        data: Option<&[u8]>,
        normalize: impl Fn(Side, &str) -> Result<String>,
    ) -> Result<()> {
        let method = if data.is_some() {
            Method::POST
        } else {
            Method::GET
        };
        let requests = self
            .requests(method, path, data.map(|body| ("text/plain", body)))
            .await?;
        self.probe_both(
            name,
            requests,
            StatusCode::OK,
            Some("raw.txt"),
            |side, body| normalize(side, str::from_utf8(body)?),
        )
        .await
    }

    pub(in crate::e2e) async fn probe_xml(
        &mut self,
        name: &str,
        path: &str,
        data: Option<(&str, &[u8])>,
        normalize: impl Fn(Side, &[u8]) -> Result<String>,
    ) -> Result<()> {
        let method = if data.is_some() {
            Method::POST
        } else {
            Method::GET
        };
        let requests = self.requests(method, path, data).await?;
        self.probe_both(name, requests, StatusCode::OK, Some("xml"), normalize)
            .await
    }

    pub(in crate::e2e) async fn targets(
        &mut self,
        project: &str,
        package: &str,
        repo: &str,
        arch: &str,
    ) -> Result<()> {
        self.probe_xml(
            "targets",
            &format!("/source/{project}/_meta"),
            None,
            |_, body| configured_target(body, repo, arch),
        )
        .await?;
        self.probe_xml(
            "target-package-meta",
            &format!("/source/{project}/{package}/_meta"),
            None,
            |_, body| enabled_target(body, package, repo, arch),
        )
        .await
    }

    async fn requests(
        &mut self,
        method: Method,
        path: &str,
        data: Option<(&str, &[u8])>,
    ) -> Result<[RequestBuilder; 2]> {
        self.run.refresh().await?;
        Ok([Side::Upstream, Side::Obsr].map(|side| {
            let request = side
                .request(self.run, method.clone(), path)
                .header(header::ACCEPT, "application/xml");
            if let Some((content_type, body)) = data {
                request
                    .header(header::CONTENT_TYPE, content_type)
                    .body(body.to_vec())
            } else {
                request
            }
        }))
    }

    async fn probe_both(
        &mut self,
        name: &str,
        [upstream, obsr]: [RequestBuilder; 2],
        status: StatusCode,
        raw: Option<&str>,
        normalize: impl Fn(Side, &[u8]) -> Result<String>,
    ) -> Result<()> {
        let left = self
            .fetch_probe(name, Side::Upstream, upstream, status, raw, &normalize)
            .await;
        let right = self
            .fetch_probe(name, Side::Obsr, obsr, status, raw, &normalize)
            .await;
        self.compare_results(name, left, right)
    }

    async fn fetch_probe(
        &self,
        name: &str,
        side: Side,
        request: RequestBuilder,
        status: StatusCode,
        raw: Option<&str>,
        normalize: &impl Fn(Side, &[u8]) -> Result<String>,
    ) -> Result<String> {
        let fetched = request.timeout(Duration::from_secs(30)).send().await?;
        let observed = fetched.status();
        let error = fetched
            .headers()
            .get("x-opensuse-errorcode")
            .map(|value| value.to_str().map(str::to_owned))
            .transpose()?;
        let body = fetched.bytes().await?;
        if let Some(ext) = raw {
            save_evidence(
                self.run,
                &self.reports.join(format!("{name}.{}.{ext}", side.label())),
                &String::from_utf8_lossy(&body),
            )?;
        }
        let result = if observed != status {
            Err(anyhow::anyhow!("expected HTTP {status}"))
        } else if observed.is_success() && error.is_some() {
            Err(anyhow::anyhow!(
                "successful response carried an OBS error code"
            ))
        } else {
            normalize(side, &body)
        };
        let prefix = format!(
            "HTTP {observed}\nerrorcode={}\n",
            error.as_deref().unwrap_or_default()
        );
        match result {
            Ok(summary) => Ok(format!("{prefix}{summary}")),
            Err(error) => {
                let detail = match str::from_utf8(&body) {
                    Ok(text) if body.len() <= 32 * 1024 => text.to_owned(),
                    _ => format!("{} bytes; MD5 {}", body.len(), digest(&body)),
                };
                bail!("{prefix}{error:#}\n{detail}");
            }
        }
    }
}

#[cfg(test)]
pub(in crate::e2e) mod tests {
    use std::time::Instant;

    use axum::{Router, http::Uri};
    use tokio::net::TcpListener;

    use super::*;

    pub(in crate::e2e) fn replay_run(directory: &Path, timeout: Duration) -> Result<Run> {
        let url = reqwest::Url::parse("http://127.0.0.1")?;
        Ok(Run {
            root: directory.into(),
            private: directory.into(),
            artifacts: directory.into(),
            cache: directory.into(),
            api: String::new(),
            download_url: url.clone(),
            token_url: url,
            ca: None,
            engine: String::new(),
            osc: PathBuf::new(),
            p2_source_url: None,
            pod_worker: None,
            client: crate::e2e::obs::client(None)?,
            token: "obsr-evidence-token".into(),
            admin_token: String::new(),
            secret: "obsr-evidence-secret".into(),
            refresh_at: Instant::now(),
            step: "arch.oracle",
            poll: Duration::ZERO,
            build_timeout: timeout,
        })
    }

    #[test]
    fn upstream_meta_preserves_roles_and_repository_paths_for_real_fixtures() -> Result<()> {
        for (fixture, reader) in [
            (include_str!("../../e2e/fixtures/debian/project.xml"), true),
            (include_str!("../../e2e/fixtures/debian/base.xml"), false),
            (include_str!("../../e2e/fixtures/arch/project.xml"), false),
            (include_str!("../../e2e/fixtures/arch/base.xml"), false),
        ] {
            let mapped = upstream_project_meta(fixture.into())?;
            let doc = Document::parse(&mapped)?;
            let people: Vec<_> = doc
                .root_element()
                .children()
                .filter(|node| node.has_tag_name("person"))
                .map(|node| (node.attribute("userid"), node.attribute("role")))
                .collect();
            let roles = [
                (Some("alice"), Some("maintainer")),
                (Some("alice"), Some("reader")),
            ];
            assert_eq!(people, roles[..if reader { 2 } else { 1 }]);
            assert_eq!(
                mapped.replace("userid=\"alice\"", "userid=\"obsr-e2e\""),
                fixture
            );
        }
        Ok(())
    }

    #[test]
    fn upstream_meta_maps_only_the_fixture_users_direct_roles() -> Result<()> {
        let fixture = r#"<project name="obsr-e2e:test">
            <person role='maintainer' userid = 'obsr-e2e'/>
            <person userid='obsr-e2e' role='downloader'/>
            <person userid='another-user' role='reader'/>
            <group groupid='obsr-e2e' role='maintainer'/>
            <description><![CDATA[<person role='maintainer' userid='obsr-e2e'/>]]></description>
            <extension><person userid='obsr-e2e' role='reader'/></extension>
        </project>"#;
        assert_eq!(
            upstream_project_meta(fixture.into())?,
            fixture.replace("userid = 'obsr-e2e'", "userid = 'alice'")
        );
        let no_maintainer = r#"<project name="test">
            <person role="maintainer" userid="another-user"/>
            <person role="reader" userid="obsr-e2e"/>
        </project>"#;
        assert!(
            upstream_project_meta(no_maintainer.into())
                .expect_err("the fixture reader is not a substitute for the maintainer")
                .to_string()
                .contains("no test maintainer")
        );
        Ok(())
    }

    #[tokio::test]
    async fn project_put_reports_only_bounded_scrubbed_obs_status() -> Result<()> {
        let app = Router::new().fallback(|uri: Uri| async move {
            let body = match uri.path() {
                "/obs" => format!(
                    "<status code=\"not_found\"><summary>User {PASSWORD} obsr-evidence-token \
                    obsr-evidence-secret not found\nAuthorization: Basic encoded-credential</summary>\
                    <details>private details</details></status>"
                ),
                "/large" => format!(
                    "<status code=\"private-code\"><summary>{}</summary></status>",
                    "x".repeat(PROJECT_ERROR_LIMIT)
                ),
                _ => "<html>private error page</html>".into(),
            };
            (StatusCode::NOT_FOUND, body)
        });
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let server = tokio::spawn(async move { axum::serve(listener, app).await });
        let dir = tempfile::tempdir()?;
        let run = replay_run(dir.path(), Duration::from_secs(2))?;
        for path in ["/obs", "/large", "/html"] {
            let error =
                put_project_meta(&run, path, run.client.put(format!("http://{addr}{path}")))
                    .await
                    .expect_err("failed project PUT must fail setup")
                    .to_string();
            let prefix = format!("provisioning upstream {path}: HTTP 404 Not Found");
            if path == "/obs" {
                assert!(error.starts_with(&prefix));
                assert!(
                    error.contains("not_found: User [REDACTED] [redacted] [redacted] not found")
                );
                for value in [
                    PASSWORD,
                    &run.token,
                    &run.secret,
                    "encoded-credential",
                    "private details",
                ] {
                    assert!(
                        !error.contains(value),
                        "leaked upstream evidence in {error}"
                    );
                }
            } else {
                assert_eq!(error, prefix);
            }
        }
        server.abort();
        Ok(())
    }

    #[test]
    fn transport_uses_same_path_with_separate_auth_and_rejects_self_diff() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let mut run = replay_run(temp.path(), Duration::from_secs(1))?;
        run.api = "https://obsr.example:3000".into();
        require_independent_origin(&run)?;
        let path = "/source/home:alice:probe/demo?rev=latest";
        let up = Side::Upstream.request(&run, Method::GET, path).build()?;
        let obsr = Side::Obsr.request(&run, Method::GET, path).build()?;
        assert_eq!(up.url().path(), obsr.url().path());
        assert_eq!(up.url().query(), obsr.url().query());
        assert_eq!(up.url().origin(), reqwest::Url::parse(UPSTREAM)?.origin());
        assert_eq!(
            up.headers()[header::AUTHORIZATION],
            "Basic YWxpY2U6b3BlbnN1c2U="
        );
        assert_eq!(
            obsr.headers()[header::AUTHORIZATION],
            "Bearer obsr-evidence-token"
        );
        for api in [
            UPSTREAM,
            "http://localhost:3000/prefix",
            "http://[::1]:3000",
            "https://127.3.2.1:3000",
        ] {
            run.api = api.into();
            assert!(require_independent_origin(&run).is_err(), "{api}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn failed_http_side_still_writes_both_scrubbed_reports() -> Result<()> {
        let app = Router::new().fallback(|uri: Uri| async move {
            if uri.path() == "/reference" {
                (
                    StatusCode::NOT_FOUND,
                    [("x-opensuse-errorcode", "unknown_package")],
                    "Authorization: Basic encoded-credential\n\
                     echo Basic YWxpY2U6b3BlbnN1c2U=\n\
                     opensuse obsr-evidence-token",
                )
            } else {
                (
                    StatusCode::OK,
                    [("x-irrelevant", "value")],
                    "valid candidate",
                )
            }
        });
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let server = tokio::spawn(async move { axum::serve(listener, app).await });
        let temp = tempfile::tempdir()?;
        let mut run = replay_run(temp.path(), Duration::from_secs(1))?;
        let requests =
            ["/reference", "/candidate"].map(|path| run.client.get(format!("http://{addr}{path}")));
        let mut diff = Differential::new(&mut run, temp.path().to_owned());
        diff.probe_both(
            "probe",
            requests,
            StatusCode::OK,
            Some("raw.txt"),
            |_, body| Ok(str::from_utf8(body)?.to_owned()),
        )
        .await?;
        assert!(
            diff.finish()
                .expect_err("the failed reference side must fail the differential")
                .to_string()
                .contains("probe:upstream")
        );
        let failure = fs::read_to_string(temp.path().join("probe.upstream.txt"))?;
        assert!(
            failure.contains("HTTP 404 Not Found\nerrorcode=unknown_package\nexpected HTTP 200 OK")
        );
        let raw = fs::read_to_string(temp.path().join("probe.upstream.raw.txt"))?;
        for report in [&failure, &raw] {
            assert!(report.contains("[REDACTED] [redacted]"));
            for secret in [
                PASSWORD,
                &run.token,
                "encoded-credential",
                "YWxpY2U6b3BlbnN1c2U=",
            ] {
                assert!(!report.contains(secret));
            }
        }
        assert_eq!(
            fs::read_to_string(temp.path().join("probe.obsr.txt"))?,
            "HTTP 200 OK\nerrorcode=\nvalid candidate"
        );
        server.abort();
        Ok(())
    }

    #[tokio::test]
    async fn commit_uploads_only_missing_blobs_and_retries_identical_manifest_once() -> Result<()> {
        use std::sync::{Arc, Mutex};

        use axum::{body::to_bytes, extract::Request};

        let temp = tempfile::tempdir()?;
        let a = temp.path().join("a.txt");
        let b = temp.path().join("b.txt");
        fs::write(&a, b"one")?;
        fs::write(&b, b"two")?;
        let mut files = load_sources([b, a])?;
        let expected = source_digest(&files);
        let manifest = manifest_xml(&files);
        let missing = format!(
            r#"<directory error="missing"><entry name="b.txt" md5="{}"/></directory>"#,
            files["b.txt"].md5
        );
        let committed = manifest.replace(
            "<directory>",
            &format!(r#"<directory rev="1" srcmd5="{expected}">"#),
        );
        validate_head(&committed, &files, &expected)?;
        let corrupt = committed.replace(&files["b.txt"].md5, "incorrect");
        assert!(validate_head(&corrupt, &files, &expected).is_err());
        let unexpected_head = committed.replace(&expected, &digest(b"other manifest"));
        assert!(validate_head(&unexpected_head, &files, &expected).is_err());

        let requests = Arc::new(Mutex::new(Vec::new()));
        let observed = requests.clone();
        let app = Router::new().fallback(move |request: Request| {
            let (parts, body) = request.into_parts();
            let requests = requests.clone();
            let missing = missing.clone();
            let committed = committed.clone();
            async move {
                let bytes = to_bytes(body, 4096).await.expect("fixture body");
                let mut requests = requests.lock().expect("recording fixture requests");
                requests.push((parts.method, parts.uri.to_string(), bytes.to_vec()));
                match requests.len() {
                    1 => (StatusCode::OK, missing),
                    2 => (StatusCode::OK, String::new()),
                    3 => (StatusCode::OK, committed),
                    _ => (StatusCode::BAD_REQUEST, "unexpected retry".into()),
                }
            }
        });
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let server = tokio::spawn(async move { axum::serve(listener, app).await });
        let run = replay_run(temp.path(), Duration::from_secs(1))?;
        commit_sources(
            |method, path| run.client.request(method, format!("http://{addr}{path}")),
            "/source/test/doc",
            &mut files,
            &expected,
        )
        .await?;
        let requests = observed.lock().expect("recording fixture requests");
        assert_eq!(
            requests.as_slice(),
            &[
                (
                    Method::POST,
                    "/source/test/doc?cmd=commitfilelist".into(),
                    manifest.as_bytes().to_vec()
                ),
                (
                    Method::PUT,
                    "/source/test/doc/b.txt?rev=repository".into(),
                    b"two".to_vec()
                ),
                (
                    Method::POST,
                    "/source/test/doc?cmd=commitfilelist".into(),
                    manifest.into_bytes()
                ),
            ]
        );
        server.abort();
        Ok(())
    }
}
