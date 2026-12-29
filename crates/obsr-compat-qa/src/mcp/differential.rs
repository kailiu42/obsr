use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    env, fs, io,
    path::Path,
    time::Duration,
};

use anyhow::{Context as _, Result, anyhow, bail, ensure};
use base64::prelude::{BASE64_STANDARD, Engine as _};
use md5::{Digest as _, Md5};
use reqwest::{Method, StatusCode, header};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::Sha256;
use tokio::{
    process::Command,
    sync::{Mutex, MutexGuard},
};
use uuid::Uuid;

use super::{
    auth::{Audience, Authority, BffSession, Identity, Role, access_near_expiry},
    client::{Client, Reply},
    egress::Trace,
    lifecycle::{ARCH, REPO, Tools},
    report,
};
use crate::{rewrite::Rewrites, xml};

mod artifact_reads;
mod attribute_writes;
mod build_writes;
mod key_writes;
mod project_writes;
mod repository_uploads;
mod resource_writes;
mod scm_writes;
mod service_writes;
mod source_writes;
mod stock_reads;
mod token_writes;
mod yocto_reads;
mod yocto_writes;

pub(super) use artifact_reads::{
    gate as gate_artifact_reads, is_matrix_action as is_artifact_matrix_action,
    run as run_artifact_reads,
};

/// OBSR-578 requires a preflight-passing isolated runner and a real layer Git
/// fixture. These rows stay explicitly unaccepted in the stock Kind report.
pub(super) const DEFERRED_ACTIONS: &[&str] = &[
    "obsr_scm_write.sync_package_scmsync",
    "obsr_scm_write.sync_project",
    "obsr_scm_write.sync_project_scmsync",
    "obsr_service_read.source_service_events",
    "obsr_service_read.wait",
    "obsr_service_write.merge",
    "obsr_service_write.merge_source_services",
    "obsr_service_write.run",
    "obsr_service_write.run_source_services",
    "obsr_yocto_read.get_layer_diff",
    "obsr_yocto_read.get_layer_file",
    "obsr_yocto_read.get_layer_tree",
    "obsr_yocto_read.list_layer_snapshots",
];

fn is_deferred(action: &str) -> bool {
    DEFERRED_ACTIONS.contains(&action)
}

const READS: &str = include_str!("../../../obsr-mcp/contracts/v1/reads.tsv");
const WRITES: &str = include_str!("../../../obsr-mcp/contracts/v1/writes.tsv");
const OPERATIONS: &str = include_str!("../../../obsr-mcp/contracts/v1/operations.json");
const PACKAGE: &str = "differential";
const FILE: &str = "fixture.txt";
const SOURCE: &str = "OBSR differential fixture\n";
const LINK_PACKAGE: &str = "differential-linked";
const ATTRIBUTE_NAME: &str = "ReadProbe";
const XML: &str = "application/xml";
const MAX_BODY: usize = 4 * 1024 * 1024;
const MAX_PAGES: usize = 128;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum RustOsc {
    NotApplicable,
    Missing,
    Failed,
    Passed,
}

impl RustOsc {
    fn expected(required: bool) -> Self {
        if required {
            Self::Missing
        } else {
            Self::NotApplicable
        }
    }

    fn observed(matched: bool) -> Self {
        if matched { Self::Passed } else { Self::Failed }
    }

    fn required(self) -> bool {
        self != Self::NotApplicable
    }

    fn passed(self, required: bool) -> bool {
        self == if required {
            Self::Passed
        } else {
            Self::NotApplicable
        }
    }
}

#[derive(Serialize)]
struct Evidence {
    effect: &'static str,
    comparison: &'static str,
    rust_osc: RustOsc,
    #[serde(skip_serializing_if = "Option::is_none")]
    sysrq_dispatch: Option<build_writes::SysrqDispatchEvidence>,
}

impl Evidence {
    fn passed(&self, required: bool) -> bool {
        self.comparison == "matched" && self.rust_osc.passed(required)
    }
}

#[derive(Default, Serialize)]
struct ReadDetail {
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    scope: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    direct_http: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mcp_http: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rpc_code: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    upstream_http: Option<u64>,
}

struct Api<'a> {
    client: Client,
    authority: &'a Authority,
    token: Mutex<Identity>,
    bff: BffSession,
}

struct Representation {
    mime: String,
    bytes: Vec<u8>,
}

impl Api<'_> {
    async fn token(&self) -> Result<MutexGuard<'_, Identity>> {
        let mut current = self.token.lock().await;
        if access_near_expiry(current.token())? {
            *current = self.authority.human(Role::Admin, Audience::Api).await?;
        }
        Ok(current)
    }

    async fn request(
        &self,
        method: Method,
        path: &str,
        body: Option<(&str, &str)>,
    ) -> Result<reqwest::Response> {
        let mut reply = self
            .builder(method.clone(), path, body)
            .await?
            .send()
            .await
            .map_err(|_| anyhow!("direct request failed"))?;
        if method == Method::GET
            && reply.status() == StatusCode::TOO_MANY_REQUESTS
            && let Some(seconds) = reply
                .headers()
                .get(header::RETRY_AFTER)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.parse().ok())
                .filter(|seconds| (1..=60).contains(seconds))
        {
            drop(reply);
            tokio::time::sleep(Duration::from_secs(seconds)).await;
            reply = self
                .builder(method, path, body)
                .await?
                .send()
                .await
                .map_err(|_| anyhow!("direct read failed after Retry-After"))?;
        }
        Ok(reply)
    }

    async fn builder(
        &self,
        method: Method,
        path: &str,
        body: Option<(&str, &str)>,
    ) -> Result<reqwest::RequestBuilder> {
        let mut request = if path.starts_with("/ui-api/v1/") {
            self.bff
                .http()
                .request(method, self.bff.url(path)?)
                .header("x-csrf-token", self.bff.csrf())
        } else {
            self.client
                .http()
                .request(method, self.client.url(path)?)
                .bearer_auth(self.token().await?.token())
        };
        if let Some((mime, body)) = body {
            request = request
                .header(header::CONTENT_TYPE, mime)
                .body(body.to_owned());
        }
        Ok(request)
    }

    async fn conditional(
        &self,
        method: Method,
        path: &str,
        revision_path: &str,
        body: Option<(&str, &str)>,
    ) -> Result<()> {
        let current = self.request(Method::GET, revision_path, None).await?;
        ensure!(
            current.status().is_success(),
            "direct validator HTTP {}",
            current.status()
        );
        let revision = current
            .headers()
            .get(header::ETAG)
            .context("missing direct validator")?;
        let updated = self
            .builder(method, path, body)
            .await?
            .header(header::IF_MATCH, revision)
            .send()
            .await
            .map_err(|_| anyhow!("direct conditional request failed"))?;
        ensure!(
            updated.status().is_success(),
            "direct conditional HTTP {}",
            updated.status()
        );
        Ok(())
    }

    async fn body(
        &self,
        method: Method,
        path: &str,
        body: Option<(&str, &str)>,
    ) -> Result<Representation> {
        Self::representation(self.request(method, path, body).await?).await
    }

    async fn representation(mut response: reqwest::Response) -> Result<Representation> {
        ensure!(
            response.status().is_success(),
            "direct HTTP {}",
            response.status()
        );
        let mime = response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or("")
            .split(';')
            .next()
            .unwrap_or_default()
            .to_owned();
        let mut bytes = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| anyhow!("direct response body failed"))?
        {
            ensure!(
                chunk.len() <= MAX_BODY - bytes.len(),
                "direct response exceeds comparison limit"
            );
            bytes.extend_from_slice(&chunk);
        }
        Ok(Representation { mime, bytes })
    }

    async fn get(&self, path: &str) -> Result<Representation> {
        self.body(Method::GET, path, None).await
    }
}

fn canonical_xml(bytes: &[u8], masks: &[&str]) -> Result<String> {
    let options = xml::Options {
        mask: masks
            .iter()
            .map(|selector| xml::Mask::Detailed {
                selector: (*selector).to_owned(),
                optional: true,
            })
            .collect(),
        ..Default::default()
    };
    Ok(xml::normalize(bytes, &options, &Rewrites::default())?.canonical)
}

fn canonical(representation: &Representation) -> Result<Cow<'_, [u8]>> {
    let mime = representation.mime.as_str();
    if mime == "application/json" || mime.ends_with("+json") {
        let mut data: Value = serde_json::from_slice(&representation.bytes)?;
        data.sort_all_objects();
        let mut canonical = Vec::new();
        serde_json::to_writer(&mut canonical, &data)?;
        Ok(Cow::Owned(canonical))
    } else if mime == "text/xml" || mime == "application/xml" || mime.ends_with("+xml") {
        Ok(Cow::Owned(
            canonical_xml(&representation.bytes, &[])?.into_bytes(),
        ))
    } else {
        Ok(Cow::Borrowed(&representation.bytes))
    }
}

fn same(left: &Representation, right: &Representation) -> Result<()> {
    ensure!(
        canonical(left)? == canonical(right)?,
        "normalized response differs"
    );
    Ok(())
}

fn route_for_trace(tool: &str, action: &str) -> Option<String> {
    match action {
        "about" => Some("/internal/mcp/v1/ro/instance/about".into()),
        "current_principal" => None,
        _ => Some(format!("/internal/mcp/v1/ro/read/{tool}/{action}")),
    }
}

#[derive(Clone, Copy)]
struct Read {
    tool: &'static str,
    action: &'static str,
    profile: &'static str,
    target: &'static str,
}

fn reads() -> impl Iterator<Item = Read> {
    READS.lines().filter_map(|line| {
        if line.starts_with('#') {
            return None;
        }
        let mut f = line.split('\t');
        Some(Read {
            tool: f.next()?,
            action: f.next()?,
            profile: f.next()?,
            target: f.next()?,
        })
    })
}

fn write_inventory() -> impl Iterator<Item = (&'static str, &'static str)> {
    WRITES.lines().filter_map(|line| {
        if line.starts_with('#') {
            return None;
        }
        let mut f = line.split('\t');
        Some((f.next()?, f.next()?))
    })
}

fn key(tool: &str, action: &str) -> String {
    format!("{tool}.{action}")
}

struct Fixture<'a> {
    project: &'a str,
    attribute_namespace: Option<&'a str>,
    group: Option<&'a str>,
    linked: bool,
    signing_key: bool,
}

impl Fixture<'_> {
    fn selector(&self, key: &str, target: &str) -> Option<&str> {
        Some(match key {
            "project" => self.project,
            "package" if target == "@linkdiff" => LINK_PACKAGE,
            "package" => PACKAGE,
            "repository" => REPO,
            "arch" => ARCH,
            "file" => FILE,
            "login" => "admin",
            "namespace" => self.attribute_namespace?,
            "name" => ATTRIBUTE_NAME,
            "title" => self.group?,
            "binary" => FILE,
            _ => return None,
        })
    }

    fn path(&self, target: &str, template: &str, args: &mut Value) -> Result<String> {
        let mut path = String::with_capacity(template.len());
        let mut remainder = template;
        while let Some((prefix, input)) = remainder.split_once('{') {
            let (name, suffix) = input
                .split_once('}')
                .context("unclosed operation placeholder")?;
            let name = name.trim_start_matches('*');
            let attribute;
            let value: &str = if name == "attribute" {
                let namespace = self
                    .attribute_namespace
                    .context("attribute fixture missing")?;
                attribute = format!("{namespace}:{ATTRIBUTE_NAME}");
                &attribute
            } else {
                self.selector(name, target)
                    .context("no fixture selector for route")?
            };
            ensure!(
                !value.is_empty()
                    && value
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b":._-".contains(&b)),
                "invalid disposable fixture selector"
            );
            path.push_str(prefix);
            path.push_str(value);
            args[name] = json!(value);
            remainder = suffix;
        }
        path.push_str(remainder);
        Ok(path)
    }
}

struct Oracle {
    method: Method,
    path: String,
    args: Value,
}

impl Oracle {
    fn query(&mut self, name: &str, value: &str) {
        self.path
            .push(if self.path.contains('?') { '&' } else { '?' });
        self.path.push_str(name);
        self.path.push('=');
        self.path.push_str(value);
        self.args[name] = json!(value);
    }
}

impl Read {
    fn gap(self, fixture: &Fixture<'_>) -> Option<(&'static str, &'static str)> {
        let missing = |reason| Some(("missing_read_fixture", reason));
        let no_oracle = |reason| Some(("no_direct_oracle", reason));
        match self.action {
            "binaries_download"
            | "download_build_binary"
            | "download_build_log"
            | "log_get"
            | "log_metadata"
            | "stream_build_log" => missing("completed_build_with_artifacts_and_log"),
            "published_descendant" | "published_repository" => missing("published_output"),
            "pubkey" if !fixture.signing_key => missing("project_signing_key"),
            "get_config" | "get_yocto_config" | "config_history" => missing("yocto_configuration"),
            "get_layer_diff" | "get_layer_file" | "get_layer_tree" | "list_layer_snapshots" => {
                missing("yocto_layer_snapshots")
            }
            "group_show" if fixture.group.is_none() => missing("identity_group"),
            "linkdiff" if !fixture.linked => missing("committed_source_link"),
            _ if fixture.attribute_namespace.is_none()
                && (self.target.starts_with("/attribute/")
                    || self.target.contains("/_attribute")) =>
            {
                missing("attribute_catalog_and_history")
            }
            _ => match self.target {
                "@buildinfo_get" => no_oracle("saved_build_attempt_projection"),
                target if target.starts_with("@dev_") || target.starts_with("@diag_") => {
                    Some(("native_evidence_required", "independent_diagnostic_fixture"))
                }
                _ => None,
            },
        }
    }

    fn oracle(self, fixture: &Fixture<'_>) -> Result<Oracle> {
        let mut args = json!({"action": self.action});
        let (method, template) = match self.target {
            "@about" => (Method::GET, "/about"),
            "@directory" | "@list_files" => (Method::GET, "/source/{project}/{package}"),
            "@get_file" => (Method::GET, "/source/{project}/{package}/{file}"),
            "@get_source_file" => (
                Method::GET,
                "/ui-api/v1/projects/{project}/packages/{package}/files/{file}",
            ),
            "@project_result_events" => (Method::GET, "/ui-api/v1/projects/{project}/results"),
            "@repository_uploads" => (
                Method::GET,
                "/build/{project}/{repository}/{arch}/_repository",
            ),
            "@source_service_events" | "@wait" => (
                Method::GET,
                "/ui-api/v1/projects/{project}/packages/{package}/services",
            ),
            "@diff" => (Method::POST, "/source/{project}/{package}?cmd=diff"),
            "@linkdiff" => (Method::POST, "/source/{project}/{package}?cmd=linkdiff"),
            "@project_services" => (
                Method::POST,
                "/source/{project}/{package}?cmd=getprojectservices",
            ),
            target if target.starts_with('/') => (Method::GET, self.target),
            _ => bail!("read oracle route is not configured"),
        };
        let path = fixture.path(self.target, template, &mut args)?;
        let mut oracle = Oracle { method, path, args };
        match self.action {
            "diff" => {
                oracle.query("rev", "2");
                oracle.query("orev", "1");
            }
            "linkdiff" => oracle.query("view", "xml"),
            "get_project_role_principals" | "get_package_role_principals" => {
                oracle.query("kind", "user");
                oracle.query("q", "admin");
            }
            _ => {}
        }

        if self.tool == "obsr_search_read" {
            match self.action {
                "owner" | "missing_owner" => oracle.query("project", fixture.project),
                action => {
                    let predicate = match action {
                        "project" | "project_id" => format!("@name='{}'", fixture.project),
                        "person" => "@login='admin'".to_owned(),
                        _ => format!("@project='{}'", fixture.project),
                    };
                    oracle.query("match", &predicate);
                    oracle.query("limit", "20");
                }
            }
        }
        Ok(oracle)
    }
}

async fn rpc_read(
    tools: &Tools<'_>,
    operation: Read,
    args: &Value,
    traces: &mut Vec<Trace>,
    detail: &mut ReadDetail,
) -> Result<super::client::Reply> {
    let mut reply = tools.reply(operation.tool, args).await?;
    // Reads are safe to retry only for a server-directed rate-limit delay.
    if reply.status == StatusCode::TOO_MANY_REQUESTS {
        let wait = reply
            .headers
            .get(header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|s| (1..=60).contains(s))
            .context("invalid read Retry-After")?;
        tokio::time::sleep(Duration::from_secs(wait)).await;
        reply = tools.reply(operation.tool, args).await?;
    }
    detail.mcp_http = Some(reply.status.as_u16());
    detail.rpc_code = reply.body["error"]["code"].as_i64();
    detail.upstream_http = reply.body["result"]["structuredContent"]["upstream_status"].as_u64();
    traces.push(Trace {
        id: reply.trace()?,
        read: route_for_trace(operation.tool, operation.action),
    });
    Ok(reply)
}

fn mcp_text(value: &Value) -> Option<&str> {
    (value["byte_offset"].is_u64() && value["total_known"].is_boolean())
        .then(|| value["text"].as_str())
        .flatten()
}

fn paged_collection(action: &str) -> Option<&'static str> {
    Some(match action {
        "list_files" => "files",
        "get_project_results" => "rows",
        "get_project_result_summary" => "targets",
        "list_revisions"
        | "get_project_role_principals"
        | "get_package_role_principals"
        | "list_yocto_config_revisions"
        | "list_layer_snapshots" => "items",
        "get_project_flags" | "get_package_flags" => "flags",
        "get_layer_tree" => "entries",
        "get_layer_diff" => "changes",
        "get_components" => "components",
        "get_resource_pools" | "get_resource_statistics" => "pools",
        _ => return None,
    })
}

fn merge_page(action: &str, full: &mut Value, mut page: Value) -> Result<()> {
    if let Some(combined) = full.as_array_mut() {
        let entries = page.as_array_mut().context("MCP JSON page changed shape")?;
        combined.append(entries);
    } else {
        let key = paged_collection(action).context("unexpected MCP JSON continuation")?;
        let entries = page
            .get_mut(key)
            .context("missing MCP page collection")?
            .take();
        let mut entries = match entries {
            Value::Array(entries) => entries,
            _ => bail!("invalid MCP page collection"),
        };
        let previous = full
            .get_mut(key)
            .context("missing first MCP page collection")?
            .take();
        ensure!(*full == page, "MCP page metadata changed");
        let mut previous = match previous {
            Value::Array(previous) => previous,
            _ => bail!("invalid first MCP page collection"),
        };
        previous.append(&mut entries);
        full[key] = Value::Array(previous);
    }
    Ok(())
}

struct JsonBudget(usize);

impl io::Write for JsonBudget {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0 = self
            .0
            .checked_sub(bytes.len())
            .ok_or_else(|| io::Error::other("MCP JSON exceeds comparison limit"))?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

async fn mcp_representation(
    tools: &Tools<'_>,
    operation: Read,
    mut args: Value,
    mime: &str,
    traces: &mut Vec<Trace>,
    detail: &mut ReadDetail,
) -> Result<Representation> {
    let mut reply = rpc_read(tools, operation, &args, traces, detail).await?;
    let first = reply.data()?;
    let mut bytes = Vec::new();
    if let Some(handle) = first
        .get("id")
        .and_then(Value::as_str)
        .filter(|_| matches!(operation.profile, "download" | "dynamic"))
    {
        let expected = first.get("size").and_then(Value::as_u64);
        args["handle"] = json!(handle);
        args["encoding"] = json!("base64");
        args["length"] = json!(48 * 1024);
        for _ in 0..MAX_PAGES {
            args["offset"] = json!(bytes.len());
            let reply = rpc_read(tools, operation, &args, traces, detail).await?;
            let data = reply.data()?;
            ensure!(
                data["byte_offset"].as_u64() == Some(bytes.len() as u64),
                "incorrect MCP chunk offset"
            );
            let chunk = BASE64_STANDARD
                .decode(data["base64"].as_str().context("missing MCP chunk bytes")?)?;
            ensure!(
                !chunk.is_empty() && chunk.len() <= MAX_BODY - bytes.len(),
                "invalid MCP chunk size"
            );
            bytes.extend_from_slice(&chunk);
            if let Some(next) = data.get("next_offset") {
                ensure!(
                    next.as_u64() == Some(bytes.len() as u64),
                    "incorrect MCP continuation offset"
                );
            } else {
                ensure!(
                    data["total_bytes"].as_u64() == Some(bytes.len() as u64),
                    "incorrect MCP final size"
                );
                ensure!(
                    expected.is_none_or(|size| size == bytes.len() as u64),
                    "incorrect MCP descriptor size"
                );
                return Ok(Representation {
                    mime: mime.to_owned(),
                    bytes,
                });
            }
        }
        bail!("MCP download exceeded comparison chunk limit");
    }
    let mut value = Value::Null;
    let text = mcp_text(first).is_some();
    let mut cursors = BTreeSet::new();
    let mut budget = JsonBudget(MAX_BODY);
    for page in 0..MAX_PAGES {
        let data = reply.data()?;
        if text {
            let chunk = mcp_text(data).context("MCP text page changed shape")?;
            ensure!(
                data["byte_offset"].as_u64() == Some(bytes.len() as u64)
                    && chunk.len() <= MAX_BODY - bytes.len(),
                "invalid MCP text page offset or size"
            );
            bytes.extend_from_slice(chunk.as_bytes());
        } else {
            let data = reply.body["result"]["structuredContent"]["data"].take();
            serde_json::to_writer(&mut budget, &data)?;
            if page == 0 {
                value = data;
            } else {
                merge_page(operation.action, &mut value, data)?;
            }
        }
        let envelope = &reply.body["result"]["structuredContent"];
        let Some(cursor) = envelope["next_cursor"].as_str() else {
            ensure!(
                envelope["truncated"] != true,
                "MCP omitted truncated response content"
            );
            if text {
                ensure!(
                    envelope["data"]["total_bytes"].as_u64() == Some(bytes.len() as u64),
                    "incorrect MCP text size"
                );
            } else {
                bytes = serde_json::to_vec(&value)?;
            }
            return Ok(Representation {
                mime: if text { mime } else { "application/json" }.into(),
                bytes,
            });
        };
        ensure!(
            cursors.insert(cursor.to_owned()),
            "MCP reused a page continuation"
        );
        ensure!(
            page + 1 < MAX_PAGES,
            "MCP response exceeded comparison page limit"
        );
        args["cursor"] = json!(cursor);
        reply = rpc_read(tools, operation, &args, traces, detail).await?;
    }
    bail!("MCP response exceeded comparison page limit")
}

fn compare_read(
    operation: Read,
    direct: &Representation,
    etag: Option<&str>,
    mcp: &Representation,
) -> Result<()> {
    if operation.target == "@about" {
        let tree = roxmltree::Document::parse(std::str::from_utf8(&direct.bytes)?)?;
        let mut expected = serde_json::Map::new();
        for name in ["title", "description", "revision", "commit"] {
            if let Some(text) = tree
                .root_element()
                .children()
                .find(|node| node.has_tag_name(name))
                .and_then(|node| node.text())
            {
                expected.insert(name.into(), json!(text));
            }
        }
        ensure!(
            expected.len() >= 3
                && Value::Object(expected) == serde_json::from_slice::<Value>(&mcp.bytes)?,
            "MCP about data differs from API"
        );
    } else if operation.target == "@project_result_events" {
        let etag = etag
            .and_then(|tag| tag.strip_prefix('"')?.strip_suffix('"'))
            .filter(|tag| valid_poll_etag(tag))
            .context("direct result matrix lacks a cursor ETag")?;
        let mcp: Value = serde_json::from_slice(&mcp.bytes)?;
        ensure!(
            mcp == json!({"etag": etag, "changed": true, "finished": false}),
            "MCP initial result poll differs from public result matrix ETag"
        );
    } else if matches!(operation.target, "@source_service_events" | "@wait") {
        let direct: Value = serde_json::from_slice(&direct.bytes)?;
        let mut mcp: Value = serde_json::from_slice(&mcp.bytes)?;
        let tag = mcp
            .as_object_mut()
            .context("MCP source-service poll is not an object")?
            .remove("etag");
        ensure!(
            tag.as_ref()
                .and_then(Value::as_str)
                .is_some_and(valid_poll_etag),
            "invalid MCP source-service poll cursor"
        );
        // The committed fixture has no _service; do not compare observations of a running job.
        ensure!(
            direct["state"] == "idle"
                && direct["revision"] == 2
                && direct.get("runId") == Some(&Value::Null),
            "direct source-service fixture is not idle at revision two"
        );
        let mut expected = json!({
            "state": direct["state"], "revision": direct["revision"], "changed": true, "finished": true,
        });
        if operation.target == "@wait" {
            expected["done"] = json!(true);
        }
        ensure!(
            mcp == expected,
            "MCP source-service poll differs from public status"
        );
    } else if operation.action == "get_resource_options" {
        let direct: Value = serde_json::from_slice(&direct.bytes)?;
        let mut mcp: Value = serde_json::from_slice(&mcp.bytes)?;
        let versions = mcp
            .as_object_mut()
            .context("MCP resource options are not an object")?
            .remove("capability_versions")
            .context("MCP resource options lack capability versions")?;
        let versions = versions
            .as_object()
            .context("invalid capability versions")?;
        let capabilities = direct["capabilities"]
            .as_array()
            .context("direct resource options lack capabilities")?;
        ensure!(
            mcp == direct
                && versions.len() == capabilities.len()
                && capabilities.iter().all(|capability| capability
                    .as_str()
                    .and_then(|name| versions.get(name))
                    .and_then(Value::as_str)
                    .is_some_and(|version| {
                        version.starts_with('"') && version.ends_with('"') && version.len() > 2
                    })),
            "MCP resource options differ outside their version extension"
        );
    } else if operation.target == "@list_files" {
        let xml = roxmltree::Document::parse(std::str::from_utf8(&direct.bytes)?)?;
        let data: Value = serde_json::from_slice(&mcp.bytes)?;
        let root = xml.root_element();
        let entries = root.children().filter(|node| node.has_tag_name("entry"));
        let files = data["files"]
            .as_array()
            .context("MCP file list missing files")?;
        ensure!(
            root.has_tag_name("directory")
                && root.attribute("rev").is_some_and(|rev| {
                    data["rev"].as_str() == Some(rev)
                        || rev
                            .parse::<u64>()
                            .ok()
                            .is_some_and(|number| data["rev"] == number)
                })
                && root.attribute("srcmd5") == data["srcmd5"].as_str()
                && entries.clone().count() == files.len()
                && entries.zip(files).all(|(node, file)| {
                    node.attribute("name") == file["name"].as_str()
                        && node.attribute("md5") == file["md5"].as_str()
                        && node.attribute("size").and_then(|n| n.parse::<u64>().ok())
                            == file["size"].as_u64()
                        && node.attribute("mtime").and_then(|n| n.parse::<u64>().ok())
                            == file["mtime"].as_u64()
                }),
            "MCP JSON manifest differs from XML directory"
        );
    } else {
        same(direct, mcp)?;
    }
    Ok(())
}

fn valid_poll_etag(tag: &str) -> bool {
    tag.len() == 43
        && tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
}

struct Osc<'a> {
    private: tempfile::TempDir,
    api: &'a Api<'a>,
}

impl<'a> Osc<'a> {
    fn new(api: &'a Api<'a>) -> Result<Self> {
        let private = tempfile::tempdir()?;
        let origin = api.client.url("/")?;
        let origin = origin.as_str().trim_end_matches('/');
        let ca = env::var("OBSR_MCP_CA").ok();
        let ca = ca
            .as_deref()
            .filter(|value| !value.contains(['\r', '\n']))
            .map_or_else(String::new, |value| format!("cafile = {value}\n"));
        let common = format!(
            "[general]\napiurl = {origin}\nuse_keyring = 0\ncheck_for_request_on_action = 0\n[{origin}]\n{ca}"
        );
        fs::write(private.path().join("rust.oscrc"), &common)?;
        Ok(Self { private, api })
    }

    fn cwd(&self) -> &Path {
        self.private.path()
    }

    async fn command(&self, cwd: &Path, args: &[&str]) -> Result<Vec<u8>> {
        let token = self.api.token().await?;
        let mut command =
            Command::new(env::var_os("OBSR_MCP_OSC").unwrap_or_else(|| "obsr-osc".into()));
        command
            .kill_on_drop(true)
            .arg("--config")
            .arg(self.private.path().join("rust.oscrc"))
            .args(args)
            .current_dir(cwd)
            .env("LC_ALL", "C")
            .env("OSC_ACCESS_TOKEN", token.token())
            .env_remove("OSC_OIDC_CLIENT_SECRET");
        drop(token);
        let output = tokio::time::timeout(Duration::from_secs(30), command.output())
            .await
            .map_err(|_| anyhow!("osc timed out"))?
            .map_err(|_| anyhow!("cannot start osc consumer"))?;
        ensure!(
            output.status.success(),
            "osc consumer returned nonzero status"
        );
        ensure!(
            output.stdout.len() <= MAX_BODY,
            "osc response exceeds comparison limit"
        );
        Ok(output.stdout)
    }

    async fn oracle(&self, oracle: &Oracle, direct: &Representation) -> Result<()> {
        let bytes = self
            .command(
                self.cwd(),
                &["api", "-X", oracle.method.as_str(), &oracle.path],
            )
            .await?;
        same(
            direct,
            &Representation {
                mime: direct.mime.clone(),
                bytes,
            },
        )
    }

    async fn create_meta(&self, project: &str, package: bool) -> Result<()> {
        let cwd = self.cwd();
        if package {
            fs::write(
                cwd.join("package.xml"),
                format!(
                    r#"<package name="{PACKAGE}" project="{project}"><title>Differential package</title><description>Disposable comparison fixture</description></package>"#
                ),
            )?;
            self.command(cwd, &["meta", "pkg", project, PACKAGE, "-F", "package.xml"])
                .await?;
        } else {
            fs::write(
                cwd.join("project.xml"),
                format!(
                    r#"<project name="{project}"><title>Differential fixture</title><description>Disposable comparison fixture</description><repository name="{REPO}"><arch>{ARCH}</arch></repository></project>"#
                ),
            )?;
            self.command(cwd, &["meta", "prj", project, "-F", "project.xml"])
                .await?;
        }
        Ok(())
    }

    async fn commit_fixture(&self, project: &str) -> Result<()> {
        let cwd = self.cwd();
        self.command(cwd, &["co", project, PACKAGE]).await?;
        let wc = cwd.join(project).join(PACKAGE);
        fs::write(wc.join(FILE), SOURCE)?;
        self.command(&wc, &["add", FILE]).await?;
        self.command(&wc, &["ci", "-m", "Differential fixture"])
            .await?;
        Ok(())
    }
}

fn osc_actions() -> Result<BTreeSet<String>> {
    let manifest: Value = serde_json::from_str(OPERATIONS)?;
    // Trigger uses the Rust CLI's dedicated secret-input flow.
    let mut result = BTreeSet::from([key("obsr_token_write", "trigger")]);
    for operation in manifest["osc"]
        .as_object()
        .context("missing osc inventory")?
        .values()
    {
        for endpoint in ["routes", "selectors"]
            .into_iter()
            .filter_map(|key| operation[key].as_array())
            .flatten()
            .filter_map(Value::as_str)
        {
            for section in ["variants", "api"] {
                let entry = &manifest[section][endpoint];
                if entry["availability"] == "exposed" {
                    let tool = entry["tool"]
                        .as_str()
                        .context("osc inventory missing tool")?;
                    let action = entry["action"]
                        .as_str()
                        .context("osc inventory missing action")?;
                    result.insert(key(tool, action));
                }
            }
        }
    }
    Ok(result)
}

async fn read_all(
    api: &Api<'_>,
    tools: &Tools<'_>,
    fixture: &Fixture<'_>,
    osc: Option<&Osc<'_>>,
    actions: &BTreeSet<String>,
    evidence: &mut BTreeMap<String, Evidence>,
    traces: &mut Vec<Trace>,
) -> BTreeMap<String, ReadDetail> {
    let mut details = BTreeMap::new();
    for operation in reads() {
        let key = key(operation.tool, operation.action);
        if operation.action == "buildinfo_get" && evidence.contains_key(&key) {
            continue;
        }
        let covered_by_osc = actions.contains(&key);
        let mut observed = Evidence {
            effect: "read",
            comparison: "invalid_oracle_setup",
            rust_osc: RustOsc::expected(covered_by_osc),
            sysrq_dispatch: None,
        };
        if is_deferred(&key) || is_artifact_matrix_action(&key) {
            observed.comparison = if is_deferred(&key) {
                "deferred_obsr_578"
            } else {
                "artifact_fixture_evidence_required"
            };
            evidence.insert(key, observed);
            continue;
        }
        let mut detail = ReadDetail::default();
        if matches!(
            operation.action,
            "buildinfo_get" | "current_principal" | "get_resource_options"
        ) {
            observed.comparison =
                stock_reads::compare(api, tools, operation, traces, &mut detail, None).await;
        } else if let Some((comparison, reason)) = operation.gap(fixture) {
            observed.comparison = comparison;
            detail.reason = Some(reason);
        } else if let Ok(oracle) = operation.oracle(fixture) {
            detail.scope = match operation.target {
                "@project_result_events" => Some("initial_poll_vs_result_matrix_etag"),
                "@source_service_events" | "@wait" => Some("initial_idle_service_poll"),
                "@repository_uploads" => Some("empty_disposable_repository_upload_set"),
                _ => None,
            };
            let mut etag = None;
            let direct = async {
                let response = api
                    .request(oracle.method.clone(), &oracle.path, None)
                    .await?;
                detail.direct_http = Some(response.status().as_u16());
                if operation.target == "@project_result_events" {
                    etag = response.headers().get(header::ETAG).cloned();
                }
                let response = Api::representation(response).await?;
                if operation.target == "@repository_uploads" {
                    repository_uploads::empty_validator(&response)
                } else {
                    Ok(response)
                }
            }
            .await;
            let mime = direct.as_ref().map_or("", |body| body.mime.as_str());
            let mcp = mcp_representation(
                tools,
                operation,
                oracle.args.clone(),
                mime,
                traces,
                &mut detail,
            )
            .await;
            let etag = etag.as_ref().and_then(|value| value.to_str().ok());
            observed.comparison = match (&direct, mcp) {
                (Ok(direct), Ok(mcp)) if compare_read(operation, direct, etag, &mcp).is_ok() => {
                    detail.reason = match (operation.target, operation.action) {
                        ("@source_service_events" | "@wait", _) => {
                            Some("service_cursor_not_exposed_by_bff")
                        }
                        (_, "get_resource_options") => {
                            Some("capability_versions_not_exposed_by_bff")
                        }
                        _ => None,
                    };
                    if detail.reason.is_some() {
                        "partial_projection"
                    } else {
                        "matched"
                    }
                }
                (Ok(_), Ok(_)) => "different",
                (Err(_), Ok(_)) => "direct_failed",
                (Err(_), Err(_)) => "both_failed",
                (Ok(_), Err(_)) => "mcp_failed",
            };
            if let (Some(osc), Ok(direct)) = (osc, direct)
                && covered_by_osc
                // BFF-only routes are exercised by the Web consumer.
                && !oracle.path.starts_with("/ui-api/v1/")
            {
                observed.rust_osc = RustOsc::observed(osc.oracle(&oracle, &direct).await.is_ok());
            }
        }
        details.insert(key.clone(), detail);
        evidence.insert(key, observed);
    }
    details
}

async fn read_group(api: &Api<'_>) -> Result<Option<String>> {
    let directory = api.get("/person/admin/group").await?;
    let tree = roxmltree::Document::parse(std::str::from_utf8(&directory.bytes)?)?;
    let root = tree.root_element();
    ensure!(
        root.has_tag_name("directory"),
        "group list is not a directory"
    );
    Ok(root
        .children()
        .filter(|node| node.has_tag_name("entry"))
        .filter_map(|node| node.attribute("name"))
        .filter(|title| {
            !title.is_empty()
                && !matches!(*title, "." | "..")
                && title
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        })
        .min()
        .map(str::to_owned))
}

async fn seed_read_link(api: &Api<'_>, project: &str) -> Result<()> {
    let root = format!("/source/{project}/{LINK_PACKAGE}");
    let link = format!(r#"<link package="{PACKAGE}" rev="2"/>"#);
    for (file, mime, body) in [
        ("_meta", XML, "<package/>"),
        ("_link", XML, &link),
        ("local.txt", "text/plain", "Differential link overlay\n"),
    ] {
        api.body(Method::PUT, &format!("{root}/{file}"), Some((mime, body)))
            .await?;
    }
    Ok(())
}

async fn seed_read_attributes(api: &Api<'_>, project: &str, namespace: &str) -> Result<()> {
    let catalog = format!("/attribute/{namespace}");
    for (path, body) in [
        (
            format!("{catalog}/_meta"),
            format!(r#"<namespace name="{namespace}"/>"#),
        ),
        (
            format!("{catalog}/{ATTRIBUTE_NAME}/_meta"),
            format!(r#"<definition namespace="{namespace}" name="{ATTRIBUTE_NAME}"/>"#),
        ),
    ] {
        api.body(Method::PUT, &path, Some((XML, &body))).await?;
    }
    let root = format!("/source/{project}");
    for (scope, binary, value) in [
        (root.clone(), String::new(), "project"),
        (format!("{root}/{PACKAGE}"), String::new(), "package"),
        (
            format!("{root}/{PACKAGE}/{FILE}"),
            format!(r#" binary="{FILE}""#),
            "binary",
        ),
    ] {
        let body = format!(
            r#"<attributes><attribute namespace="{namespace}" name="{ATTRIBUTE_NAME}"{binary}><value>{value}</value></attribute></attributes>"#
        );
        let path = format!("{scope}/_attribute/{namespace}:{ATTRIBUTE_NAME}");
        api.body(Method::POST, &path, Some((XML, &body))).await?;
    }
    Ok(())
}

async fn cleanup_read_attributes(api: &Api<'_>, namespace: &str) -> Result<()> {
    let path = format!("/attribute/{namespace}");
    let meta = format!("{path}/_meta");
    let status = api.request(Method::GET, &meta, None).await?.status();
    if status != StatusCode::NOT_FOUND {
        ensure!(
            status.is_success(),
            "read attribute cleanup lookup HTTP {status}"
        );
        api.body(Method::DELETE, &path, None).await?;
        assert_absent(api, &meta).await?;
    }
    Ok(())
}

fn project_body(project: &str) -> Value {
    json!({
        "name": project, "title": "Differential fixture", "description": "Disposable comparison fixture",
        "repositories": [{"name": REPO, "archs": [ARCH], "paths": []}]
    })
}

fn package_body() -> Value {
    json!({"name": PACKAGE, "title": "Differential package", "description": "Disposable comparison fixture"})
}

async fn web_json(
    api: &Api<'_>,
    method: Method,
    path: &str,
    body: &Value,
) -> Result<Representation> {
    api.body(method, path, Some(("application/json", &body.to_string())))
        .await
}

async fn direct_commit(api: &Api<'_>, project: &str, base_rev: u64, source: &str) -> Result<Value> {
    let root = format!("/ui-api/v1/projects/{project}/packages/{PACKAGE}");
    let receipt = api
        .body(
            Method::PUT,
            &format!("{root}/blobs/{FILE}"),
            Some(("application/octet-stream", source)),
        )
        .await?;
    let receipt: Value = serde_json::from_slice(&receipt.bytes)?;
    let commit = web_json(
        api,
        Method::POST,
        &format!("{root}/commits"),
        &commit_body(source, base_rev),
    )
    .await?;
    Ok(json!({"blob": receipt, "commit": serde_json::from_slice::<Value>(&commit.bytes)?}))
}

fn commit_body(source: &str, base_rev: u64) -> Value {
    let md5 = crate::checksum::lowercase_hex(&Md5::digest(source.as_bytes()));
    json!({
        "base_rev": base_rev, "upsert": [{"name": FILE, "md5": md5}],
        "delete": [], "comment": "Differential fixture",
    })
}

async fn mcp_commit(
    tools: &Tools<'_>,
    project: &str,
    base_rev: u64,
    source: &str,
) -> Result<Value> {
    let digest = crate::checksum::lowercase_hex(&Sha256::digest(source.as_bytes()));
    let mut args = json!({"action": "upload_source_blob", "project": project, "package": PACKAGE, "file": FILE,
        "upload": {"size": source.len(), "sha256": digest}});
    let started = tools.call("obsr_source_write", args.clone()).await?;
    let id = started
        .pointer("/structuredContent/data/upload_id")
        .and_then(Value::as_str)
        .context("no upload handle")?;
    args["upload"] = json!({"id": id, "offset": 0, "data": BASE64_STANDARD.encode(source), "chunk_sha256": digest});
    tools.call("obsr_source_write", args.clone()).await?;
    args["upload"] = json!({"id": id, "complete": true});
    let blob = tools.call("obsr_source_write", args).await?;
    let response = tools
        .call(
            "obsr_source_write",
            json!({
                "action": "commit_sources", "project": project, "package": PACKAGE,
                "if_match": base_rev.to_string(), "body": commit_body(source, base_rev).to_string()
            }),
        )
        .await?;
    Ok(
        json!({"blob": blob["structuredContent"]["data"], "commit": response["structuredContent"]["data"]}),
    )
}

async fn assert_source(api: &Api<'_>, project: &str, source: &str, revision: &str) -> Result<()> {
    let path = format!("/source/{project}/{PACKAGE}");
    let contents = api.get(&format!("{path}/{FILE}")).await?;
    ensure!(
        contents.bytes == source.as_bytes(),
        "committed source file differs"
    );
    let manifest = api.get(&path).await?;
    let doc = roxmltree::Document::parse(std::str::from_utf8(&manifest.bytes)?)?;
    let root = doc.root_element();
    let md5 = crate::checksum::lowercase_hex(&Md5::digest(source.as_bytes()));
    let entries: Vec<_> = root
        .children()
        .filter(|node| node.has_tag_name("entry"))
        .collect();
    ensure!(
        root.has_tag_name("directory")
            && root.attribute("rev") == Some(revision)
            && entries.len() == 1
            && entries[0].attribute("name") == Some(FILE)
            && entries[0].attribute("md5") == Some(md5.as_str()),
        "committed revision or MD5 manifest differs"
    );
    Ok(())
}

async fn assert_meta(api: &Api<'_>, a: &str, b: &str, package: bool, title: &str) -> Result<()> {
    let suffix = if package {
        format!("/{PACKAGE}/_meta")
    } else {
        "/_meta".to_owned()
    };
    let a = api.get(&format!("/source/{a}{suffix}")).await?;
    let b = api.get(&format!("/source/{b}{suffix}")).await?;
    let mask = if package {
        "/package/@project"
    } else {
        "/project/@name"
    };
    for meta in [&a, &b] {
        let doc = roxmltree::Document::parse(std::str::from_utf8(&meta.bytes)?)?;
        ensure!(
            doc.root_element()
                .children()
                .find(|node| node.has_tag_name("title"))
                .and_then(|node| node.text())
                == Some(title),
            "write did not install requested metadata"
        );
    }
    ensure!(
        canonical_xml(&a.bytes, &[mask])? == canonical_xml(&b.bytes, &[mask])?,
        "twin metadata differs"
    );
    Ok(())
}

fn observe_write(
    evidence: &mut BTreeMap<String, Evidence>,
    tool: &str,
    action: &str,
    outcome: Result<()>,
) {
    if let Some(observed) = evidence.get_mut(&key(tool, action)) {
        observed.comparison = if outcome.is_ok() {
            "matched"
        } else {
            "write_or_readback_failed"
        };
    }
}

fn observe_rust_osc(
    evidence: &mut BTreeMap<String, Evidence>,
    tool: &str,
    action: &str,
    matched: bool,
) {
    if let Some(row) = evidence.get_mut(&key(tool, action))
        && row.rust_osc.required()
    {
        row.rust_osc = RustOsc::observed(matched);
    }
}

async fn confirmed(tools: &Tools<'_>, tool: &str, mut args: Value) -> Result<()> {
    let preview = tools.call(tool, args.clone()).await?;
    let id = preview
        .pointer("/structuredContent/data/confirmation/id")
        .and_then(Value::as_str)
        .context("MCP preview did not return a confirmation ID")?;
    args["confirmation_id"] = json!(id);
    tools.call(tool, args).await?;
    Ok(())
}

async fn mcp_revision(
    tools: &Tools<'_>,
    project: &str,
    package: bool,
    action: &str,
) -> Result<String> {
    let mut args = json!({"action": action, "project": project});
    if package {
        args["package"] = json!(PACKAGE);
    }
    let reply = tools.call("obsr_meta_read", args).await?;
    Ok(reply
        .pointer("/structuredContent/revision")
        .and_then(Value::as_str)
        .context("missing MCP write precondition")?
        .to_owned())
}

const CONFIG: &str = "# Differential fixture project configuration\n";
const AFTER_PROJECT_TITLE: &str = "Differential updated project";
const AFTER_PACKAGE_TITLE: &str = "Differential updated package";
const META_TOOL: &str = "obsr_meta_write";
const PROJECT_META_PUT: &str = "put_project_meta";
const PROJECT_META_WRITE_ROUTE: &str = "/internal/mcp/v1/rw/write/obsr_meta_write/put_project_meta";
const STALE_CODE: &str = "precondition_failed";
const RACE_TITLES: [&str; 2] = ["Differential race A", "Differential race B"];

fn project_meta(project: &str, title: &str) -> String {
    format!(
        r#"<project name="{project}"><title>{title}</title><description>Disposable comparison fixture</description><repository name="{REPO}"><arch>{ARCH}</arch></repository></project>"#
    )
}

fn updated_meta(project: &str, package: bool) -> String {
    if package {
        format!(
            r#"<package name="{PACKAGE}" project="{project}"><title>{AFTER_PACKAGE_TITLE}</title><description>Disposable comparison fixture</description></package>"#
        )
    } else {
        project_meta(project, AFTER_PROJECT_TITLE)
    }
}

#[derive(Deserialize, Serialize)]
struct ConditionalRace {
    winner_trace: Uuid,
    rejected_trace: Uuid,
    readback_title: String,
}

enum RaceOutcome {
    Success,
    Stale,
}

fn race_outcome(reply: &Reply) -> Result<RaceOutcome> {
    let result = &reply.body["result"];
    let structured = &result["structuredContent"];
    let data = &structured["data"];
    ensure!(
        reply.status == StatusCode::OK
            && reply.body.get("error").is_none()
            && structured["truncated"] == false
            && data.is_object(),
        "conditional write did not return a complete MCP tool result (HTTP {})",
        reply.status
    );
    match result.get("isError") {
        Some(flag)
            if flag == true
                && data["code"] == STALE_CODE
                && data.get("outcome").is_none()
                && structured
                    .get("upstream_status")
                    .is_none_or(|status| status.as_u64() == Some(412)) =>
        {
            Ok(RaceOutcome::Stale)
        }
        None | Some(Value::Bool(false))
            if data.get("code").is_none() && data.get("outcome").is_none() =>
        {
            Ok(RaceOutcome::Success)
        }
        _ => bail!("conditional write result was neither success nor a typed stale rejection"),
    }
}

fn race_winner(replies: [&Reply; 2]) -> Result<usize> {
    match (race_outcome(replies[0])?, race_outcome(replies[1])?) {
        (RaceOutcome::Success, RaceOutcome::Stale) => Ok(0),
        (RaceOutcome::Stale, RaceOutcome::Success) => Ok(1),
        _ => {
            bail!("conditional write race did not produce exactly one success and one stale error")
        }
    }
}

fn race_trace(reply: &Reply) -> Result<Uuid> {
    let trace = reply.trace()?;
    ensure!(
        !trace.is_nil()
            && reply.body["result"]["structuredContent"]["trace_id"]
                .as_str()
                .and_then(|id| id.parse().ok())
                == Some(trace),
        "conditional write result is missing matching trace evidence"
    );
    Ok(trace)
}

fn race_readback(bytes: &[u8], project: &str, winner_title: &str) -> Result<String> {
    let doc = roxmltree::Document::parse(std::str::from_utf8(bytes)?)?;
    let root = doc.root_element();
    ensure!(
        root.has_tag_name("project") && root.attribute("name") == Some(project),
        "conditional write readback identifies the wrong project"
    );
    let mut titles = root.children().filter(|node| node.has_tag_name("title"));
    let title = titles
        .next()
        .and_then(|node| node.text())
        .context("conditional write readback is missing its project title")?;
    ensure!(
        title == winner_title && titles.next().is_none(),
        "public API did not read back the conditional write winner"
    );
    Ok(title.to_owned())
}

async fn race_project_meta(
    api: &Api<'_>,
    first: &Tools<'_>,
    second: &Tools<'_>,
    project: &str,
) -> Result<ConditionalRace> {
    let revision = mcp_revision(first, project, false, "get_project_meta").await?;
    let [left, right] = RACE_TITLES.map(|title| {
        json!({"action": PROJECT_META_PUT, "project": project, "if_match": revision,
            "body": project_meta(project, title)})
    });
    // Separate Tools instances avoid serializing the calls on the token refresh lock.
    // Do not retry either contender: a retry cannot serve as race evidence.
    let (left, right) = tokio::join!(first.reply(META_TOOL, left), second.reply(META_TOOL, right));
    let (left, right) = (left?, right?);
    let replies = [&left, &right];
    let winner = race_winner(replies)?;
    let winner_trace = race_trace(replies[winner])?;
    let rejected_trace = race_trace(replies[1 - winner])?;
    ensure!(
        winner_trace != rejected_trace,
        "conditional write race reused a trace ID"
    );
    let current = api.get(&format!("/source/{project}/_meta")).await?;
    let readback_title = race_readback(&current.bytes, project, RACE_TITLES[winner])?;
    Ok(ConditionalRace {
        winner_trace,
        rejected_trace,
        readback_title,
    })
}

fn race_upstream_statuses(race: &ConditionalRace, logs: impl io::BufRead) -> Result<[u64; 2]> {
    let traces = [race.winner_trace, race.rejected_trace];
    ensure!(
        traces[0] != traces[1] && traces.iter().all(|trace| !trace.is_nil()),
        "conditional write race requires two distinct trace IDs"
    );
    ensure!(
        RACE_TITLES.contains(&race.readback_title.as_str()),
        "conditional write race is missing winner readback"
    );
    let expected = [
        u64::from(StatusCode::OK.as_u16()),
        u64::from(StatusCode::PRECONDITION_FAILED.as_u16()),
    ];
    let mut observed = [None; 2];
    for line in logs.lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let event: Value = serde_json::from_str(&line).context("invalid API audit JSONL")?;
        let fields = &event["fields"];
        if fields["message"] != "MCP internal request"
            || fields["route"] == "/internal/mcp/v1/rw/principal"
        {
            continue;
        }
        let Some(trace) = fields["request_id"]
            .as_str()
            .and_then(|id| id.parse::<Uuid>().ok())
        else {
            continue;
        };
        let Some(index) = traces.iter().position(|id| *id == trace) else {
            continue;
        };
        ensure!(
            fields["method"] == "POST"
                && fields["route"] == PROJECT_META_WRITE_ROUTE
                && fields["outcome"] == "completed",
            "conditional write trace {trace} did not complete the expected API request"
        );
        let status = fields["status"].as_u64().with_context(|| {
            format!("conditional write trace {trace} has no numeric API status")
        })?;
        ensure!(
            status == expected[index],
            "conditional write trace {trace} returned API status {status}, expected {}",
            expected[index]
        );
        ensure!(
            observed[index].replace(status).is_none(),
            "conditional write trace {trace} has duplicate API completions"
        );
    }
    let [Some(winner), Some(rejected)] = observed else {
        bail!("conditional write race is missing one or both API completions");
    };
    Ok([winner, rejected])
}

pub(super) fn verify_conditional_race(report: &Path, logs: &Path) -> Result<()> {
    #[derive(Deserialize)]
    struct DifferentialReport {
        conditional_race: ConditionalRace,
    }
    let file = fs::File::open(report.join("differential-both.json"))?;
    let DifferentialReport {
        conditional_race: race,
    } = serde_json::from_reader(io::BufReader::new(file))
        .context("missing or malformed conditional write race observation")?;
    // The MCP write envelope exposes a typed error code, not the upstream
    // HTTP status. Prove the numeric status separately from the API audit.
    let logs =
        fs::File::open(logs).context("open API audit JSONL for the conditional write race")?;
    let [winner_status, rejected_status] = race_upstream_statuses(&race, io::BufReader::new(logs))?;
    report::write(
        report,
        "conditional-race-verified.json",
        &json!({
            "winner_trace": race.winner_trace, "rejected_trace": race.rejected_trace,
            "winner_upstream_status": winner_status, "rejected_upstream_status": rejected_status,
            "rejected_code": STALE_CODE, "readback_title": race.readback_title,
        }),
    )
}

async fn amend_meta(
    api: &Api<'_>,
    tools: &Tools<'_>,
    a: &str,
    b: &str,
    package: bool,
) -> Result<()> {
    let (put, get, suffix, title) = if package {
        (
            "put_package_meta",
            "get_package_meta",
            format!("/packages/{PACKAGE}"),
            AFTER_PACKAGE_TITLE,
        )
    } else {
        (
            PROJECT_META_PUT,
            "get_project_meta",
            String::new(),
            AFTER_PROJECT_TITLE,
        )
    };
    let revision = mcp_revision(tools, a, package, get).await?;
    let mut args = json!({"action": put, "project": a, "if_match": revision, "body": updated_meta(a, package)});
    if package {
        args["package"] = json!(PACKAGE);
    }
    tools.call(META_TOOL, args).await?;
    let path = format!("/ui-api/v1/projects/{b}{suffix}/meta");
    let edit = json!({"content": updated_meta(b, package)}).to_string();
    api.conditional(Method::PUT, &path, &path, Some(("application/json", &edit)))
        .await?;
    assert_meta(api, a, b, package, title).await
}

async fn assert_prjconf(api: &Api<'_>, project: &str) -> Result<()> {
    let config = api.get(&format!("/source/{project}/_config")).await?;
    ensure!(
        config.bytes == CONFIG.as_bytes(),
        "updated project configuration differs"
    );
    Ok(())
}

async fn amend_prjconf(api: &Api<'_>, tools: &Tools<'_>, a: &str, b: &str) -> Result<()> {
    let revision = mcp_revision(tools, a, false, "get_prjconf").await?;
    tools
        .call(
            "obsr_meta_write",
            json!({
                "action": "put_prjconf", "project": a, "if_match": revision, "body": CONFIG,
            }),
        )
        .await?;
    let path = format!("/ui-api/v1/projects/{b}/prjconf");
    let body = json!({"content": CONFIG}).to_string();
    api.conditional(Method::PUT, &path, &path, Some(("application/json", &body)))
        .await?;
    assert_prjconf(api, a).await?;
    assert_prjconf(api, b).await
}

async fn amend_repositories(api: &Api<'_>, tools: &Tools<'_>, a: &str, b: &str) -> Result<()> {
    const REPLACEMENT: &str = "differential";
    let body =
        json!({"repositories": [{"name": REPLACEMENT, "archs": [ARCH], "paths": []}]}).to_string();
    let revision = mcp_revision(tools, a, false, "get_project_meta").await?;
    tools.call("obsr_project_write", json!({
        "action": "put_project_repositories", "project": a, "if_match": revision, "body": body,
    })).await?;
    let root = format!("/ui-api/v1/projects/{b}");
    api.conditional(
        Method::PUT,
        &format!("{root}/repositories"),
        &format!("{root}/meta"),
        Some(("application/json", &body)),
    )
    .await?;
    for project in [a, b] {
        let meta = api.get(&format!("/source/{project}/_meta")).await?;
        let doc = roxmltree::Document::parse(std::str::from_utf8(&meta.bytes)?)?;
        let mut repositories = doc
            .root_element()
            .children()
            .filter(|node| node.has_tag_name("repository"));
        ensure!(
            repositories.next().is_some_and(|repo| {
                repo.attribute("name") == Some(REPLACEMENT)
                    && repo
                        .children()
                        .any(|node| node.has_tag_name("arch") && node.text() == Some(ARCH))
            }) && repositories.next().is_none(),
            "replacement repository differs"
        );
    }
    Ok(())
}

async fn amend_assignments(
    api: &Api<'_>,
    tools: &Tools<'_>,
    a: &str,
    b: &str,
    package: bool,
    roles: bool,
) -> Result<()> {
    let object = if package { "package" } else { "project" };
    let section = if roles { "roles" } else { "flags" };
    let get = format!("get_{object}_{section}");
    let put = format!("put_{object}_{section}");
    let body = if roles {
        json!({"users": [{"login": "alice", "role": "maintainer"}], "groups": []})
    } else {
        json!({"flags": [{"kind": "publish", "state": "disable", "arch": null, "repository": null}]})
    };
    let revision = mcp_revision(tools, a, package, &get).await?;
    let serialized = body.to_string();
    let mut args = json!({"action": put, "project": a, "if_match": revision, "body": serialized});
    let suffix = if package {
        args["package"] = json!(PACKAGE);
        format!("/packages/{PACKAGE}/{section}")
    } else {
        format!("/{section}")
    };
    tools.call("obsr_meta_write", args).await?;
    let path = format!("/ui-api/v1/projects/{b}{suffix}");
    api.conditional(
        Method::PUT,
        &path,
        &path,
        Some(("application/json", &serialized)),
    )
    .await?;
    for project in [a, b] {
        let current = api
            .get(&format!("/ui-api/v1/projects/{project}{suffix}"))
            .await?;
        ensure!(
            serde_json::from_slice::<Value>(&current.bytes)? == body,
            "updated roles or flags differ"
        );
    }
    Ok(())
}

async fn assert_absent(api: &Api<'_>, path: &str) -> Result<()> {
    let gone = api.request(Method::GET, path, None).await?;
    ensure!(
        gone.status() == StatusCode::NOT_FOUND,
        "deleted fixture object still exists"
    );
    Ok(())
}

async fn delete_twins(
    api: &Api<'_>,
    tools: &Tools<'_>,
    a: &str,
    b: &str,
    package: bool,
) -> Result<()> {
    let (action, get, suffix, direct_suffix) = if package {
        (
            "delete_package",
            "get_package_meta",
            format!("/packages/{PACKAGE}"),
            format!("/{PACKAGE}"),
        )
    } else {
        (
            "delete_project",
            "get_project_meta",
            String::new(),
            String::new(),
        )
    };
    let revision = mcp_revision(tools, a, package, get).await?;
    let mut args = json!({"action": action, "project": a, "if_match": revision});
    if package {
        args["package"] = json!(PACKAGE);
    }
    confirmed(tools, "obsr_project_write", args).await?;
    let path = format!("/ui-api/v1/projects/{b}{suffix}");
    api.conditional(Method::DELETE, &path, &format!("{path}/meta"), None)
        .await?;
    for project in [a, b] {
        assert_absent(api, &format!("/source/{project}{direct_suffix}/_meta")).await?;
    }
    Ok(())
}

async fn create_direct(api: &Api<'_>, project: &str) -> Result<()> {
    web_json(
        api,
        Method::POST,
        "/ui-api/v1/projects",
        &project_body(project),
    )
    .await?;
    web_json(
        api,
        Method::POST,
        &format!("/ui-api/v1/projects/{project}/packages"),
        &package_body(),
    )
    .await?;
    Ok(())
}

async fn write_twins(
    api: &Api<'_>,
    endpoints: (&Tools<'_>, &Tools<'_>),
    race_probe: (&Tools<'_>, &mut Option<ConditionalRace>),
    [a, b]: [&str; 2],
    osc: Option<&Osc<'_>>,
    evidence: &mut BTreeMap<String, Evidence>,
    traces: &mut Vec<Trace>,
) -> Result<()> {
    let (tools, _) = endpoints;
    let (race_tools, race_evidence) = race_probe;
    tools
        .call(
            "obsr_project_write",
            json!({"action": "create_project", "body": project_body(a).to_string()}),
        )
        .await?;
    tools
        .call(
            "obsr_project_write",
            json!({"action": "create_package", "project": a, "body": package_body().to_string()}),
        )
        .await?;
    observe_write(
        evidence,
        "obsr_project_write",
        "create_project",
        assert_meta(api, a, b, false, "Differential fixture").await,
    );
    observe_write(
        evidence,
        "obsr_project_write",
        "create_package",
        assert_meta(api, a, b, true, "Differential package").await,
    );
    let race_error = match race_project_meta(api, tools, race_tools, a).await {
        Ok(race) => {
            *race_evidence = Some(race);
            None
        }
        Err(error) => Some(error),
    };
    let expected = direct_commit(api, b, 0, SOURCE).await?;
    let actual = mcp_commit(tools, a, 0, SOURCE).await?;
    let expected_md5 = crate::checksum::lowercase_hex(&Md5::digest(SOURCE.as_bytes()));
    let expected_sha = crate::checksum::lowercase_hex(&Sha256::digest(SOURCE.as_bytes()));
    observe_write(
        evidence,
        "obsr_source_write",
        "upload_source_blob",
        async {
            for receipt in [&expected["blob"], &actual["blob"]] {
                ensure!(
                    receipt["md5"] == expected_md5
                        && receipt["sha256"] == expected_sha
                        && receipt["size"] == SOURCE.len(),
                    "twin blob digest differs"
                );
            }
            Ok(())
        }
        .await,
    );
    let committed = async {
        assert_source(api, a, SOURCE, "1").await?;
        assert_source(api, b, SOURCE, "1").await
    }
    .await;
    observe_write(evidence, "obsr_source_write", "commit_sources", committed);
    for (package, action) in [(false, "put_project_meta"), (true, "put_package_meta")] {
        observe_write(
            evidence,
            "obsr_meta_write",
            action,
            amend_meta(api, tools, a, b, package).await,
        );
    }
    observe_write(
        evidence,
        "obsr_meta_write",
        "put_prjconf",
        amend_prjconf(api, tools, a, b).await,
    );
    let mut errors = Vec::new();
    if let Some(osc) = osc {
        let other = format!("{b}-osc");
        let created = async {
            for (package, action, title) in [
                (false, "create_project", "Differential fixture"),
                (true, "create_package", "Differential package"),
            ] {
                let result = async {
                    osc.create_meta(&other, package).await?;
                    assert_meta(api, &other, &other, package, title).await
                }
                .await;
                observe_rust_osc(evidence, "obsr_project_write", action, result.is_ok());
                result?;
            }
            let result = async {
                osc.commit_fixture(&other).await?;
                assert_source(api, &other, SOURCE, "1").await
            }
            .await;
            for action in ["upload_source_blob", "commit_sources"] {
                observe_rust_osc(evidence, "obsr_source_write", action, result.is_ok());
            }
            result
        }
        .await;
        if created.is_ok() {
            let dir = osc.cwd();
            for package in [false, true] {
                let (action, args) = if package {
                    (
                        "put_package_meta",
                        vec!["meta", "pkg", &other, PACKAGE, "-F", "update.xml"],
                    )
                } else {
                    (
                        "put_project_meta",
                        vec!["meta", "prj", &other, "-F", "update.xml"],
                    )
                };
                let result = async {
                    fs::write(dir.join("update.xml"), updated_meta(&other, package))?;
                    osc.command(dir, &args).await?;
                    assert_meta(
                        api,
                        a,
                        &other,
                        package,
                        if package {
                            AFTER_PACKAGE_TITLE
                        } else {
                            AFTER_PROJECT_TITLE
                        },
                    )
                    .await
                }
                .await;
                observe_rust_osc(evidence, "obsr_meta_write", action, result.is_ok());
            }
            let result = async {
                fs::write(dir.join("prjconf"), CONFIG)?;
                osc.command(dir, &["meta", "prjconf", &other, "-F", "prjconf"])
                    .await?;
                assert_prjconf(api, &other).await
            }
            .await;
            observe_rust_osc(evidence, "obsr_meta_write", "put_prjconf", result.is_ok());
            for (action, suffix) in [
                ("delete_package", format!("/{PACKAGE}")),
                ("delete_project", String::new()),
            ] {
                let path = format!("/source/{other}{suffix}");
                let result = async {
                    osc.command(dir, &["api", "-X", "DELETE", &path]).await?;
                    assert_absent(api, &format!("{path}/_meta")).await
                }
                .await;
                observe_rust_osc(evidence, "obsr_project_write", action, result.is_ok());
            }
        }
        if let Err(error) = remove_project(api, &other).await {
            errors.push(format!("Rust osc fixture cleanup: {error:#}"));
        }
    }
    let upload_checks = repository_uploads::run(api, tools, [a, b], evidence).await;
    observe_write(
        evidence,
        "obsr_project_write",
        "put_project_repositories",
        amend_repositories(api, tools, a, b).await,
    );
    for (package, roles, action) in [
        (false, false, "put_project_flags"),
        (true, false, "put_package_flags"),
        (false, true, "put_project_roles"),
        (true, true, "put_package_roles"),
    ] {
        observe_write(
            evidence,
            "obsr_meta_write",
            action,
            amend_assignments(api, tools, a, b, package, roles).await,
        );
    }
    let projects = [a, b];
    for (suite, result) in [
        (
            "project",
            project_writes::run(api, tools, projects, evidence).await,
        ),
        (
            "resource",
            resource_writes::run(api, tools, projects, evidence).await,
        ),
        (
            "source",
            source_writes::run(api, tools, projects, osc, evidence).await,
        ),
        (
            "attribute",
            attribute_writes::run(api, tools, projects, osc, evidence).await,
        ),
        (
            "key",
            key_writes::run(api, tools, projects, osc, evidence).await,
        ),
        (
            "token",
            token_writes::run(api, tools, projects, osc, evidence).await,
        ),
        (
            "yocto",
            yocto_writes::run(api, tools, projects, osc, evidence).await,
        ),
        ("scm", scm_writes::run(api, tools, projects, evidence).await),
        (
            "build",
            build_writes::run(api, endpoints, projects, osc, evidence, traces).await,
        ),
        ("repository uploads", upload_checks),
    ] {
        if let Err(error) = result {
            errors.push(format!("{suite}: {error:#}"));
        }
    }
    if env::var("OBSR_MCP_COMPARE_ISOLATED_SERVICES").as_deref() == Ok("1")
        && let Err(error) = service_writes::run(api, tools, projects, osc, evidence).await
    {
        errors.push(format!("isolated source services: {error:#}"));
    }
    for (package, action) in [(true, "delete_package"), (false, "delete_project")] {
        observe_write(
            evidence,
            "obsr_project_write",
            action,
            delete_twins(api, tools, a, b, package).await,
        );
    }
    ensure!(
        errors.is_empty(),
        "write differential fixtures: {}",
        errors.join("; ")
    );
    match race_error {
        Some(error) => Err(error.context("project metadata conditional write race")),
        None => Ok(()),
    }
}

async fn remove_project(api: &Api<'_>, project: &str) -> Result<()> {
    let path = format!("/source/{project}");
    let current = api
        .request(Method::GET, &format!("{path}/_meta"), None)
        .await?;
    if current.status() == StatusCode::NOT_FOUND {
        return Ok(());
    }
    ensure!(
        current.status().is_success(),
        "disposable fixture lookup returned {}",
        current.status()
    );
    let reply = api.request(Method::DELETE, &path, None).await?;
    ensure!(
        reply.status().is_success() || reply.status() == StatusCode::NOT_FOUND,
        "disposable fixture removal returned {}",
        reply.status()
    );
    assert_absent(api, &format!("{path}/_meta")).await
}

async fn snapshot(api: &Api<'_>, fixture: &Fixture<'_>) -> Result<String> {
    let project = fixture.project;
    let mut paths = vec![
        format!("/source/{project}/_meta"),
        format!("/source/{project}/{PACKAGE}/_meta"),
        format!("/source/{project}/{PACKAGE}"),
        format!("/source/{project}/{PACKAGE}/_history"),
        format!("/build/{project}/_jobhistory"),
        format!("/build/{project}/_result"),
        "/person/admin/token".into(),
    ];
    if fixture.linked {
        paths.push(format!("/source/{project}/{LINK_PACKAGE}"));
    }
    if fixture.signing_key {
        paths.push(format!("/source/{project}/_pubkey"));
    }
    if let Some(namespace) = fixture.attribute_namespace {
        paths.extend([
            format!("/attribute/{namespace}/{ATTRIBUTE_NAME}/_meta"),
            format!("/source/{project}/_attribute?view=history"),
            format!("/source/{project}/{PACKAGE}/_attribute?view=history"),
        ]);
    }
    let mut digest = Sha256::new();
    for path in paths {
        let response = api.get(&path).await?;
        let bytes = canonical(&response)?;
        digest.update(bytes.len().to_be_bytes());
        digest.update(bytes.as_ref());
    }
    Ok(crate::checksum::lowercase_hex(&digest.finalize()))
}

pub(super) async fn run(
    client: &Client,
    authority: &Authority,
    project: &str,
    report: &Path,
    readonly: bool,
) -> Result<()> {
    let phase = if readonly { "readonly" } else { "both" };
    ensure!(
        project.starts_with("obsr-mcp-")
            && project
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-'),
        "expected a disposable MCP run fixture project"
    );
    let direct_name = format!("{project}-diff-{phase}");
    let mcp_name = format!("{direct_name}-mcp");
    let api_token = authority.human(Role::Admin, Audience::Api).await?;
    let read_token = authority.human(Role::Admin, Audience::ReadOnly).await?;
    let api_origin = authority.api_url("/")?;
    let ca = env::var_os("OBSR_MCP_CA").map(std::path::PathBuf::from);
    let api = Api {
        client: Client::new(api_origin.as_str(), ca.as_deref())?,
        authority,
        token: Mutex::new(api_token),
        bff: authority.bff(Role::Admin).await?,
    };
    let ro = Tools::new(client, read_token.token(), "/readonly");
    let actions = osc_actions()?;
    let osc = Osc::new(&api).ok();
    let mut evidence = BTreeMap::new();
    let mut traces = Vec::new();
    let twin_name = format!("{direct_name}-web");
    let seed = async {
        create_direct(&api, &direct_name).await?;
        direct_commit(&api, &direct_name, 0, SOURCE).await?;
        let second = "OBSR differential fixture revision two\n";
        direct_commit(&api, &direct_name, 1, second).await?;
        assert_source(&api, &direct_name, second, "2").await
    }
    .await;
    let linked = if seed.is_ok() {
        Some(seed_read_link(&api, &direct_name).await)
    } else {
        None
    };
    let fixture_hash = Sha256::digest(direct_name.as_bytes());
    let namespace = format!(
        "ObsrRead{}",
        crate::checksum::lowercase_hex(&fixture_hash[..16])
    );
    // Only clean up a namespace after proving it wasn't already present.
    let owns_namespace = assert_absent(&api, &format!("/attribute/{namespace}/_meta")).await;
    let attributes = if seed.is_ok() && owns_namespace.is_ok() {
        Some(seed_read_attributes(&api, &direct_name, &namespace).await)
    } else {
        None
    };
    let group = read_group(&api).await;
    let signing_key = if seed.is_ok() {
        let path = format!("/source/{direct_name}");
        api.body(Method::POST, &format!("{path}?cmd=createkey"), None)
            .await
            .is_ok()
            && api
                .get(&format!("{path}/_pubkey"))
                .await
                .is_ok_and(|reply| !reply.bytes.is_empty())
    } else {
        false
    };
    let fixture = Fixture {
        project: &direct_name,
        attribute_namespace: attributes
            .as_ref()
            .is_some_and(Result::is_ok)
            .then_some(namespace.as_str()),
        group: group.as_ref().ok().and_then(|title| title.as_deref()),
        linked: linked.as_ref().is_some_and(Result::is_ok),
        signing_key,
    };
    let mut conditional_race = None;
    let writes_ready = if readonly {
        None
    } else {
        for (tool, action) in write_inventory() {
            let key = key(tool, action);
            let rust_osc = RustOsc::expected(actions.contains(&key));
            evidence.insert(
                key,
                Evidence {
                    effect: "write",
                    comparison: "no_write_oracle",
                    rust_osc,
                    sysrq_dispatch: None,
                },
            );
        }
        Some(
            async {
                let rw_token = authority.human(Role::Admin, Audience::ReadWrite).await?;
                let rw = Tools::new(client, rw_token.token(), "/");
                let race_peer = Tools::new(client, rw_token.token(), "/");
                create_direct(&api, &twin_name).await?;
                write_twins(
                    &api,
                    (&rw, &ro),
                    (&race_peer, &mut conditional_race),
                    [&mcp_name, &twin_name],
                    osc.as_ref(),
                    &mut evidence,
                    &mut traces,
                )
                .await
            }
            .await,
        )
    };
    let saved_readonly = if readonly {
        build_writes::run_saved_readonly(
            &api,
            &ro,
            &direct_name,
            osc.as_ref(),
            &mut evidence,
            &mut traces,
        )
        .await
    } else {
        Ok(())
    };
    let before = snapshot(&api, &fixture).await.ok();
    let mut read_details = read_all(
        &api,
        &ro,
        &fixture,
        osc.as_ref(),
        &actions,
        &mut evidence,
        &mut traces,
    )
    .await;
    let yocto = yocto_reads::run(
        &api,
        &ro,
        &direct_name,
        osc.as_ref(),
        &mut evidence,
        &mut read_details,
        &mut traces,
    )
    .await;
    let after = snapshot(&api, &fixture).await.ok();
    let unchanged = before.is_some() && before == after;
    let cleanup_mcp = if readonly {
        Ok(())
    } else {
        remove_project(&api, &mcp_name).await
    };
    let cleanup_web = if readonly {
        Ok(())
    } else {
        remove_project(&api, &twin_name).await
    };
    let cleanup_direct = remove_project(&api, &direct_name).await;
    let cleanup_attributes = if attributes.is_some() {
        cleanup_read_attributes(&api, &namespace).await
    } else {
        Ok(())
    };
    let deferred: Vec<_> = evidence.iter_mut().filter_map(|(action, entry)| {
        if !is_deferred(action) {
            return None;
        }
        let observation = entry.comparison;
        entry.comparison = "deferred_obsr_578";
        Some(json!({"action":action,"issue":"OBSR-578","accepted":false,"observation":observation}))
    }).collect();
    let missing = evidence
        .iter()
        .filter(|(action, entry)| {
            !super::native::is_required(action)
                && !is_deferred(action)
                && !is_artifact_matrix_action(action)
                && !entry.passed(actions.contains(*action))
        })
        .map(|(action, _)| action.as_str())
        .collect::<Vec<_>>();
    let native = evidence
        .keys()
        .filter(|action| super::native::is_required(action))
        .collect::<Vec<_>>();
    report::write(
        report,
        &format!("differential-egress-{phase}.json"),
        &traces,
    )?;
    report::write(
        report,
        &format!("differential-{phase}.json"),
        &json!({
            "phase": phase, "business_state": {"before": before, "after": after, "unchanged": unchanged},
            "fixture_seeded": seed.is_ok(),
            "read_fixture": {
                "committed_source_link": fixture.linked,
                "project_signing_key": fixture.signing_key,
                "attribute_catalog_and_history": fixture.attribute_namespace.is_some(),
                "identity_group": match &group {
                    Ok(Some(_)) => "available",
                    Ok(None) => "missing",
                    Err(_) => "lookup_failed",
                },
            },
            "fixture_cleanup": cleanup_mcp.is_ok() && cleanup_web.is_ok() && cleanup_direct.is_ok()
                && cleanup_attributes.is_ok(),
            "missing_successful_comparisons": missing,
            "deferred": deferred,
            "artifact_reads_requiring_fixture_evidence": evidence.keys()
                .filter(|action| is_artifact_matrix_action(action)).collect::<Vec<_>>(),
            "native_diagnostics_requiring_fixture_evidence": native,
            "conditional_race": conditional_race,
            "operations": evidence,
            "read_details": read_details,
        }),
    )?;
    seed?;
    yocto?;
    cleanup_mcp?;
    cleanup_web?;
    cleanup_direct?;
    cleanup_attributes?;
    owns_namespace?;
    if let Some(linked) = linked {
        linked?;
    }
    if let Some(attributes) = attributes {
        attributes?;
    }
    group?;
    if let Some(writes) = writes_ready {
        writes?;
    }
    saved_readonly?;
    ensure!(
        unchanged,
        "read-only business snapshot is missing or changed"
    );
    ensure!(
        missing.is_empty(),
        "{} required operation comparisons did not pass",
        missing.len()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn operation_acceptance_requires_the_mapped_consumer_and_a_base_match() -> Result<()> {
        let actions = osc_actions()?;
        let tool = "obsr_token_write";
        let trigger = key(tool, "trigger");
        let required = actions.contains(&trigger);
        assert!(required, "Rust CLI trigger has a dedicated comparator");
        let mut rows = BTreeMap::from([(
            trigger.clone(),
            Evidence {
                effect: "write",
                comparison: "matched",
                rust_osc: RustOsc::expected(required),
                sysrq_dispatch: None,
            },
        )]);
        assert!(!rows[&trigger].passed(required));
        assert_eq!(
            serde_json::to_value(&rows[&trigger])?["rust_osc"],
            "missing"
        );

        observe_rust_osc(&mut rows, tool, "trigger", false);
        assert!(!rows[&trigger].passed(required));
        assert_eq!(serde_json::to_value(&rows[&trigger])?["rust_osc"], "failed");

        observe_rust_osc(&mut rows, tool, "trigger", true);
        assert!(rows[&trigger].passed(required));
        assert_eq!(serde_json::to_value(&rows[&trigger])?["rust_osc"], "passed");

        let row = rows.get_mut(&trigger).context("missing trigger row")?;
        row.comparison = "different";
        assert!(!row.passed(required));
        row.comparison = "matched";
        row.rust_osc = RustOsc::NotApplicable;
        assert!(!row.passed(required));
        assert!(row.passed(false));
        assert_eq!(serde_json::to_value(row)?["rust_osc"], "not_applicable");
        Ok(())
    }

    fn race_reply(status: StatusCode, result: Value) -> Reply {
        Reply {
            status,
            headers: header::HeaderMap::new(),
            body: json!({"result": result}),
        }
    }

    #[test]
    fn conditional_write_race_requires_exactly_one_typed_stale_tool_error() -> Result<()> {
        let success = race_reply(
            StatusCode::OK,
            json!({"structuredContent": {"data": {}, "truncated": false}}),
        );
        let stale_result = json!({
            "isError": true,
            "structuredContent": {"data": {"code": STALE_CODE}, "truncated": false},
        });
        let stale = race_reply(StatusCode::OK, stale_result.clone());
        assert_eq!(race_winner([&success, &stale])?, 0);
        assert_eq!(race_winner([&stale, &success])?, 1);
        assert!(race_winner([&success, &success]).is_err());
        assert!(race_winner([&stale, &stale]).is_err());
        assert!(
            race_winner([
                &success,
                &race_reply(StatusCode::PRECONDITION_FAILED, stale_result.clone()),
            ])
            .is_err()
        );
        for (pointer, value) in [
            ("/isError", json!(false)),
            ("/structuredContent/data/code", json!("timeout")),
            ("/structuredContent/truncated", json!(true)),
        ] {
            let mut untyped = stale_result.clone();
            *untyped.pointer_mut(pointer).context("missing test field")? = value;
            assert!(race_winner([&success, &race_reply(StatusCode::OK, untyped)]).is_err());
        }
        Ok(())
    }

    #[test]
    fn conditional_write_readback_rejects_the_loser_and_wrong_project() -> Result<()> {
        let [winner, loser] = RACE_TITLES;
        let actual = project_meta("fixture", winner);
        assert_eq!(race_readback(actual.as_bytes(), "fixture", winner)?, winner);
        assert!(race_readback(actual.as_bytes(), "fixture", loser).is_err());
        assert!(race_readback(actual.as_bytes(), "other", winner).is_err());
        Ok(())
    }

    #[test]
    fn conditional_write_upstream_requires_one_matching_completion_per_trace() -> Result<()> {
        let race = ConditionalRace {
            winner_trace: Uuid::from_u128(1),
            rejected_trace: Uuid::from_u128(2),
            readback_title: RACE_TITLES[0].to_owned(),
        };
        let event = |trace: Uuid, route: &str, status: Value| {
            json!({
                "fields": {"message": "MCP internal request", "request_id": trace,
                    "method": "POST", "route": route, "status": status, "outcome": "completed"},
            })
        };
        let winner = event(race.winner_trace, PROJECT_META_WRITE_ROUTE, json!(200));
        let rejected = event(race.rejected_trace, PROJECT_META_WRITE_ROUTE, json!(412));
        let mut cancelled = rejected.clone();
        cancelled["fields"]["outcome"] = json!("cancelled");
        let valid = format!("{rejected}\n{winner}\n");
        assert_eq!(race_upstream_statuses(&race, valid.as_bytes())?, [200, 412]);
        for bad in [
            winner.to_string(),
            format!("{valid}{rejected}"),
            format!("{winner}\n{cancelled}"),
            format!(
                "{winner}\n{}",
                event(race.rejected_trace, PROJECT_META_WRITE_ROUTE, json!(409))
            ),
            format!(
                "{winner}\n{}",
                event(race.rejected_trace, PROJECT_META_WRITE_ROUTE, json!("412"))
            ),
            format!(
                "{winner}\n{}",
                event(race.rejected_trace, "/unexpected", json!(412))
            ),
        ] {
            assert!(race_upstream_statuses(&race, bad.as_bytes()).is_err());
        }
        Ok(())
    }

    fn json_representation(bytes: &str) -> Representation {
        Representation {
            mime: "application/json".to_owned(),
            bytes: bytes.as_bytes().to_owned(),
        }
    }

    #[test]
    fn ignores_object_key_order_but_preserves_list_order_and_values() -> Result<()> {
        let json = json_representation;
        let baseline = json(r#"{"a":[1,2],"b":{"x":true,"y":null}}"#);
        same(&baseline, &json(r#"{"b":{"y":null,"x":true},"a":[1,2]}"#))?;
        assert!(same(&baseline, &json(r#"{"a":[2,1],"b":{"x":true,"y":null}}"#)).is_err());
        assert!(same(&baseline, &json(r#"{"a":[1,2],"b":{"x":false,"y":null}}"#)).is_err());
        Ok(())
    }

    #[test]
    fn result_poll_requires_the_public_cursor_not_just_a_well_formed_token() -> Result<()> {
        let operation = reads()
            .find(|operation| operation.target == "@project_result_events")
            .context("missing project result poll")?;
        let cursor = "a".repeat(43);
        let tag = format!("\"{cursor}\"");
        let direct = json_representation("{}");
        let poll = |etag: &str| {
            json_representation(
                &json!({"etag": etag, "changed": true, "finished": false}).to_string(),
            )
        };
        compare_read(operation, &direct, Some(&tag), &poll(&cursor))?;
        assert!(compare_read(operation, &direct, Some(&tag), &poll(&"b".repeat(43))).is_err());
        Ok(())
    }

    #[test]
    fn resource_options_do_not_mask_missing_versions_or_changed_public_fields() -> Result<()> {
        let operation = reads()
            .find(|operation| operation.action == "get_resource_options")
            .context("missing resource options read")?;
        let direct = json_representation(r#"{"capabilities":["kvm"],"worker_pools":["vm"]}"#);
        let mcp = |pool: &str, version_key: &str| {
            json_representation(
                &json!({
                    "capabilities": ["kvm"], "worker_pools": [pool],
                    "capability_versions": {(version_key): "\"etag\""},
                })
                .to_string(),
            )
        };
        compare_read(operation, &direct, None, &mcp("vm", "kvm"))?;
        assert!(compare_read(operation, &direct, None, &mcp("other", "kvm")).is_err());
        assert!(compare_read(operation, &direct, None, &mcp("vm", "other")).is_err());
        Ok(())
    }
}
