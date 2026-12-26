//! Resolve only checked-in read operations; never accept a caller's route or HTTP headers.

use std::collections::{BTreeMap, HashSet};

use anyhow::{Context, ensure};
use axum::http::{StatusCode, Uri};
use obsr_model::types::{Arch, FileName, Login, MultibuildName, ProjectName, RepoName};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use url::form_urlencoded;

const MAX_QUERY: usize = 16 * 1024;
const TRANSFER: &[&str] = &["handle", "offset", "length", "encoding"];
const PAGE: &[&str] = &["cursor", "page_limit"];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Adapter {
    About,
    CurrentPrincipal,
    Source(SourceAdapter),
    Backend(BackendAdapter),
    Diagnostic(DiagnosticAdapter),
    DevDiagnostic,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum SourceAdapter {
    Diff,
    Directory,
    GetFile,
    GetSourceFile,
    LinkDiff,
    ListFiles,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum BackendAdapter {
    BuildInfoGet,
    ProjectResultEvents,
    ProjectServices,
    RepositoryUploads,
    SourceServiceEvents,
    StreamBuildLog,
    Wait,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum DiagnosticAdapter {
    SchedulerQueues,
    SchedulerExplain,
    DispatcherQueue,
    Workers,
    Daemons,
    Storage,
    Failures,
    Metrics,
}

const ADAPTERS: &[(&str, Adapter)] = &[
    ("about", Adapter::About),
    ("current_principal", Adapter::CurrentPrincipal),
    ("diff", Adapter::Source(SourceAdapter::Diff)),
    ("directory", Adapter::Source(SourceAdapter::Directory)),
    ("get_file", Adapter::Source(SourceAdapter::GetFile)),
    (
        "get_source_file",
        Adapter::Source(SourceAdapter::GetSourceFile),
    ),
    ("linkdiff", Adapter::Source(SourceAdapter::LinkDiff)),
    ("list_files", Adapter::Source(SourceAdapter::ListFiles)),
    (
        "buildinfo_get",
        Adapter::Backend(BackendAdapter::BuildInfoGet),
    ),
    (
        "project_result_events",
        Adapter::Backend(BackendAdapter::ProjectResultEvents),
    ),
    (
        "project_services",
        Adapter::Backend(BackendAdapter::ProjectServices),
    ),
    (
        "repository_uploads",
        Adapter::Backend(BackendAdapter::RepositoryUploads),
    ),
    (
        "source_service_events",
        Adapter::Backend(BackendAdapter::SourceServiceEvents),
    ),
    (
        "stream_build_log",
        Adapter::Backend(BackendAdapter::StreamBuildLog),
    ),
    ("wait", Adapter::Backend(BackendAdapter::Wait)),
    (
        "diag_scheduler_queues",
        Adapter::Diagnostic(DiagnosticAdapter::SchedulerQueues),
    ),
    (
        "diag_scheduler_explain",
        Adapter::Diagnostic(DiagnosticAdapter::SchedulerExplain),
    ),
    (
        "diag_dispatcher_queue",
        Adapter::Diagnostic(DiagnosticAdapter::DispatcherQueue),
    ),
    (
        "diag_workers",
        Adapter::Diagnostic(DiagnosticAdapter::Workers),
    ),
    (
        "diag_daemons",
        Adapter::Diagnostic(DiagnosticAdapter::Daemons),
    ),
    (
        "diag_storage",
        Adapter::Diagnostic(DiagnosticAdapter::Storage),
    ),
    (
        "diag_failures",
        Adapter::Diagnostic(DiagnosticAdapter::Failures),
    ),
    (
        "diag_metrics",
        Adapter::Diagnostic(DiagnosticAdapter::Metrics),
    ),
    ("dev_pods", Adapter::DevDiagnostic),
    ("dev_events", Adapter::DevDiagnostic),
    ("dev_container_log", Adapter::DevDiagnostic),
    ("dev_pg_activity", Adapter::DevDiagnostic),
    ("dev_pg_locks", Adapter::DevDiagnostic),
    ("dev_pg_backlog", Adapter::DevDiagnostic),
];

pub(super) struct Catalog(Vec<ReadOp>);

pub(super) struct ReadOp {
    pub(super) tool: &'static str,
    pub(super) action: &'static str,
    pub(super) profile: &'static str,
    pub(super) adapter: Option<Adapter>,
    target: &'static str,
    query: Vec<&'static str>,
}

impl Catalog {
    pub(super) fn load() -> anyhow::Result<Self> {
        Self::parse(include_str!("../../../obsr-mcp/contracts/v1/reads.tsv"))
    }

    fn parse(manifest: &'static str) -> anyhow::Result<Self> {
        let mut seen = HashSet::new();
        let mut actions = Vec::new();
        for line in manifest.lines() {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let [tool, action, profile, target, query] = line
                .split('\t')
                .collect::<Vec<_>>()
                .try_into()
                .ok()
                .context("MCP read columns")?;
            ensure!(
                tool.strip_prefix("obsr_")
                    .and_then(|name| name.strip_suffix("_read"))
                    .is_some_and(identifier)
                    && identifier(action)
                    && matches!(profile, "page" | "download" | "dynamic" | "native")
                    && match tool {
                        "obsr_diag_read" =>
                            profile == "native" && target.strip_prefix("@diag_") == Some(action),
                        "obsr_diag_dev_read" =>
                            profile == "native" && target.strip_prefix("@dev_") == Some(action),
                        _ => profile != "native",
                    }
                    && seen.insert((tool, action)),
                "invalid or duplicate MCP read operation {tool}/{action}"
            );
            let adapter = if let Some(name) = target.strip_prefix('@') {
                Some(
                    ADAPTERS
                        .iter()
                        .find_map(|&(registered, adapter)| (registered == name).then_some(adapter))
                        .with_context(|| {
                            format!("unknown MCP read adapter {target} for {tool}/{action}")
                        })?,
                )
            } else {
                ensure!(
                    valid_route(target),
                    "invalid route for MCP read {tool}/{action}"
                );
                None
            };
            ensure!(
                matches!(adapter, Some(Adapter::Diagnostic(_))) == (tool == "obsr_diag_read")
                    && (adapter == Some(Adapter::DevDiagnostic)) == (tool == "obsr_diag_dev_read"),
                "invalid diagnostics profile for {tool}/{action}"
            );
            let query: Vec<_> = query.split(',').filter(|key| !key.is_empty()).collect();
            let mut keys = HashSet::new();
            ensure!(
                query.iter().all(|key| {
                    let key = bare(key);
                    identifier(key) && key != "cmd" && !PAGE.contains(&key) && keys.insert(key)
                }),
                "invalid query list for MCP read {tool}/{action}"
            );
            actions.push(ReadOp {
                tool,
                action,
                profile,
                adapter,
                target,
                query,
            });
        }
        ensure!(!actions.is_empty(), "empty MCP read catalog");
        Ok(Self(actions))
    }

    pub(super) fn get(&self, tool: &str, action: &str) -> Option<&ReadOp> {
        self.0
            .iter()
            .find(|op| op.tool == tool && op.action == action)
    }
}

fn identifier(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

fn valid_route(target: &str) -> bool {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    path.starts_with('/')
        && !path.starts_with("//")
        && !path.contains(['%', '\\', '#'])
        && path.split('/').skip(1).enumerate().all(|(i, component)| {
            if let Some(name) = parameter(component) {
                identifier(name.trim_start_matches('*'))
                    && (!name.starts_with('*') || i + 2 == path.split('/').count())
            } else {
                !matches!(component, "." | "..")
                    && component
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_-.~".contains(&b))
            }
        })
        && (query.is_empty() || query.strip_prefix("view=").is_some_and(identifier))
}

fn parameter(component: &str) -> Option<&str> {
    component.strip_prefix('{')?.strip_suffix('}')
}

fn bare(key: &str) -> &str {
    key.strip_suffix("[]").unwrap_or(key)
}

impl ReadOp {
    fn path_params(&self) -> impl Iterator<Item = &str> {
        self.target.split('?').next().into_iter().flat_map(|path| {
            path.split('/')
                .filter_map(parameter)
                .map(|name| name.trim_start_matches('*'))
        })
    }

    pub(super) fn params(&self, raw: Option<&str>) -> Result<BTreeMap<String, String>, StatusCode> {
        let invalid = StatusCode::BAD_REQUEST;
        let mut params = BTreeMap::new();
        if let Some(raw) = raw {
            if raw.is_empty() || raw.len() > MAX_QUERY || !valid_encoding(raw) {
                return Err(invalid);
            }
            for (key, value) in form_urlencoded::parse(raw.as_bytes()) {
                let literal_file = key == "file"
                    && matches!(
                        self.adapter,
                        Some(Adapter::Source(
                            SourceAdapter::GetFile | SourceAdapter::GetSourceFile
                        ))
                    );
                if !self.allowed(&key)
                    || value.contains('\u{fffd}')
                    || value.chars().any(char::is_control)
                    || !literal_file && value.as_bytes().windows(3).any(escape)
                    || params
                        .insert(key.into_owned(), value.into_owned())
                        .is_some()
                {
                    return Err(invalid);
                }
            }
        }
        if self.path_params().any(|key| !params.contains_key(key)) {
            return Err(invalid);
        }
        for key in self.query.iter().filter(|key| key.ends_with("[]")) {
            if let Some(raw) = params.get(bare(key)) {
                repeated(raw)?;
            }
        }
        Ok(params)
    }

    fn allowed(&self, key: &str) -> bool {
        self.path_params().any(|field| field == key)
            || self.query.iter().any(|field| bare(field) == key)
            || PAGE.contains(&key)
                && match self.adapter {
                    Some(Adapter::DevDiagnostic) => match self.action {
                        "pods" | "events" => true,
                        "container_log" => false,
                        _ => key == "page_limit",
                    },
                    _ => self.profile != "download",
                }
            || matches!(self.profile, "download" | "dynamic") && TRANSFER.contains(&key)
    }

    pub(super) fn uri(&self, params: &BTreeMap<String, String>) -> Result<Uri, StatusCode> {
        let invalid = StatusCode::BAD_REQUEST;
        let (template, fixed) = self.target.split_once('?').unwrap_or((self.target, ""));
        let mut path = String::new();
        for part in template[1..].split('/') {
            path.push('/');
            if let Some(key) = parameter(part) {
                let key = key.trim_start_matches('*');
                let value = params.get(key).ok_or(invalid)?;
                if part.starts_with("{*") {
                    for (i, segment) in value.split('/').enumerate() {
                        if i != 0 {
                            path.push('/');
                        }
                        push_segment(&mut path, "file", segment)?;
                    }
                } else {
                    push_segment(&mut path, key, value)?;
                }
            } else {
                path.push_str(part);
            }
        }
        let mut query = form_urlencoded::Serializer::new(String::new());
        if let Some((key, value)) = fixed.split_once('=') {
            query.append_pair(key, value);
        }
        for &field in &self.query {
            let key = bare(field);
            if (!fixed.is_empty() && key == "view") || self.path_params().any(|param| param == key)
            {
                continue;
            }
            if let Some(value) = params.get(key) {
                if field.ends_with("[]") {
                    for value in repeated(value)? {
                        query.append_pair(key, &value);
                    }
                } else {
                    query.append_pair(key, value);
                }
            }
        }
        let query = query.finish();
        if !query.is_empty() {
            path.push('?');
            path.push_str(&query);
        }
        path.parse().map_err(|_| invalid)
    }
}

fn repeated(raw: &str) -> Result<Vec<String>, StatusCode> {
    let values: Vec<String> = serde_json::from_str(raw).map_err(|_| StatusCode::BAD_REQUEST)?;
    if values.len() > 100
        || values.iter().any(|value| {
            value.chars().any(char::is_control) || value.as_bytes().windows(3).any(escape)
        })
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(values)
}

pub(super) fn push_segment(path: &mut String, key: &str, segment: &str) -> Result<(), StatusCode> {
    let valid = !segment.is_empty()
        && !matches!(segment, "." | "..")
        && !segment.contains(['/', '\\', '%'])
        && match key {
            "project" => segment.parse::<ProjectName>().is_ok(),
            "package" => segment == "_repository" || segment.parse::<MultibuildName>().is_ok(),
            "repository" => segment.parse::<RepoName>().is_ok(),
            "arch" => segment.parse::<Arch>().is_ok(),
            "login" => segment.parse::<Login>().is_ok(),
            "file" | "filename" | "binary" => segment.parse::<FileName>().is_ok(),
            _ => segment.len() <= 255 && !segment.chars().any(char::is_control),
        };
    if !valid {
        return Err(StatusCode::BAD_REQUEST);
    }
    use std::fmt::Write as _;
    // Writing into a String cannot fail.
    let _ = write!(path, "{}", utf8_percent_encode(segment, NON_ALPHANUMERIC));
    Ok(())
}

fn escape(bytes: &[u8]) -> bool {
    bytes[0] == b'%' && bytes[1..].iter().all(u8::is_ascii_hexdigit)
}

fn valid_encoding(raw: &str) -> bool {
    let raw = raw.as_bytes();
    let mut i = 0;
    while let Some(byte) = raw.get(i) {
        if *byte == b'%' {
            if !raw.get(i..i + 3).is_some_and(escape) {
                return false;
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_rejects_unknown_adapter_at_load() {
        let error = Catalog::parse("obsr_source_read\tunknown\tpage\t@unknown\t")
            .err()
            .expect("unknown adapter must fail catalog loading");
        assert_eq!(
            error.to_string(),
            "unknown MCP read adapter @unknown for obsr_source_read/unknown"
        );
    }

    #[test]
    fn only_source_download_file_parameters_allow_literal_percent_escapes() {
        let catalog = Catalog::load().unwrap();
        for action in ["get_file", "get_source_file"] {
            let op = catalog.get("obsr_source_read", action).unwrap();
            let params = op
                .params(Some("project=p&package=q&file=literal%252F.txt"))
                .unwrap();
            assert_eq!(params["file"], "literal%2F.txt");
            for raw in [
                "project=p&package=q&file=literal%2",
                "project=p&package=q&file=literal%00",
                "project=p&package=q&file=literal%FF",
                "project=p&package=q&file=literal%252F.txt&rev=%2531",
            ] {
                assert_eq!(op.params(Some(raw)), Err(StatusCode::BAD_REQUEST));
            }
        }

        let artifact = catalog
            .get("obsr_artifact_read", "binaries_download")
            .unwrap();
        assert_eq!(
            artifact.params(Some(
                "project=p&repository=r&arch=a&package=q&file=literal%252F.txt"
            )),
            Err(StatusCode::BAD_REQUEST)
        );

        for action in ["diff", "linkdiff"] {
            let op = catalog.get("obsr_source_read", action).unwrap();
            // Reject an escape in the decoded list even if it only appears after JSON parsing.
            for file in ["literal%252F.txt", "literal%5Cu00252F.txt"] {
                let raw = format!("project=p&package=q&file=%5B%22{file}%22%5D");
                assert_eq!(op.params(Some(&raw)), Err(StatusCode::BAD_REQUEST));
            }
        }
    }

    #[test]
    fn read_parameters_do_not_select_methods_or_other_routes() {
        let op = ReadOp {
            tool: "obsr_artifact_read",
            action: "repo",
            profile: "download",
            adapter: None,
            target: "/published/{project}/{repository}/{*path}",
            query: vec![],
        };
        for raw in [
            "project=home%3Abob&repository=r&path=%252e%252e",
            "project=home%3Abob&repository=r&path=p&cmd=run",
            "project=home%3Abob&repository=r&path=p&path=q",
            "project=home%3Abob&repository=r&path=p%2",
        ] {
            assert_eq!(op.params(Some(raw)), Err(StatusCode::BAD_REQUEST));
        }
        let params = op
            .params(Some("project=home%3Abob&repository=r&path=.%2Ffoo"))
            .unwrap();
        assert_eq!(op.uri(&params), Err(StatusCode::BAD_REQUEST));
        let params = op
            .params(Some("project=home%3Abob&repository=r&path=d%2Fa-b"))
            .unwrap();
        assert_eq!(op.uri(&params).unwrap(), "/published/home%3Abob/r/d/a%2Db");
    }
}
