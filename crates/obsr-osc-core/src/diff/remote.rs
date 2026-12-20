use bytes::Bytes;
use obsr_model::xml::directory::{DirectoryItem, LinkInfo};
use reqwest::{Method, StatusCode};
use serde::Deserialize;

use crate::api::{ApiClient, ApiError, QueryValue, RequestBody};
use crate::remote::Remote;
use crate::remote::source::FilesQuery;

/// A package and optional revision on one OBS origin.
#[derive(Clone, Copy, Debug)]
pub struct DiffSource<'a> {
    /// OBS project name, or empty to omit the old project selector.
    pub project: &'a str,
    /// OBS package name, or empty to omit the old package selector.
    pub package: &'a str,
    /// Revision or source checksum.
    pub revision: Option<&'a str>,
}

/// Representation of the server diff to return to the caller.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ServerDiffFormat {
    /// Unified patch.
    Unified,
    /// Plain diff, including archive contents.
    Plain,
    /// Full XML diff.
    Xml,
    /// Groups of added, changed and deleted issue labels in plain text.
    Issues,
    /// Raw issue changes XML.
    IssuesXml,
}

/// Comparison requested from the OBS source server.
#[derive(Clone, Copy, Debug)]
pub struct ServerDiff<'a> {
    /// Sources before the compared change.
    pub old: DiffSource<'a>,
    /// Sources after the compared change.
    pub new: DiffSource<'a>,
    /// Expand source links.
    pub expand: bool,
    /// Requested representation of the diff or its issue changes.
    pub format: ServerDiffFormat,
    /// Treat missing packages as a diff diagnostic instead of an error.
    pub missing_ok: bool,
    /// Compare metadata rather than sources.
    pub meta: bool,
    /// Per-file display limit: `None` uses the server default, zero is unlimited.
    pub file_limit: Option<u32>,
    /// Archive display limit: `None` uses the server default, zero is unlimited.
    pub tar_limit: Option<u32>,
    /// Limit the comparison to these file arguments.
    pub files: &'a [&'a str],
}

impl Remote<'_> {
    /// Ask the source server to compare two revisions or source objects.
    ///
    /// # Errors
    ///
    /// Returns request and response errors, except a 404 tolerated by `missing_ok`.
    pub async fn server_diff(&self, options: ServerDiff<'_>) -> Result<Bytes, ApiError> {
        let mut query = Vec::with_capacity(14);
        query.push(("cmd", QueryValue::Text("diff")));
        if options.expand {
            query.push(("expand", QueryValue::Bool(true)));
        }
        if !options.old.project.is_empty() {
            query.push(("oproject", QueryValue::Text(options.old.project)));
        }
        if !options.old.package.is_empty() {
            query.push(("opackage", QueryValue::Text(options.old.package)));
        }
        if let Some(rev) = options.old.revision.filter(|rev| !rev.is_empty()) {
            query.push(("orev", QueryValue::Text(rev)));
        }
        if let Some(rev) = options.new.revision.filter(|rev| !rev.is_empty()) {
            query.push(("rev", QueryValue::Text(rev)));
        }
        if options.format == ServerDiffFormat::Unified {
            query.push(("unified", QueryValue::Bool(true)));
        }
        if options.missing_ok {
            query.push(("missingok", QueryValue::Bool(true)));
        }
        if options.meta {
            query.push(("meta", QueryValue::Bool(true)));
        }
        if let Some(limit) = options.file_limit {
            query.push(("filelimit", QueryValue::Number(limit.into())));
        }
        if let Some(limit) = options.tar_limit {
            query.push(("tarlimit", QueryValue::Number(limit.into())));
        }
        match options.format {
            ServerDiffFormat::Unified | ServerDiffFormat::Plain => {}
            ServerDiffFormat::Xml => query.push(("view", QueryValue::Text("xml"))),
            ServerDiffFormat::Issues | ServerDiffFormat::IssuesXml => {
                query.push(("onlyissues", QueryValue::Bool(true)));
                query.push(("view", QueryValue::Text("xml")));
                query.push(("unified", QueryValue::Bool(false)));
            }
        }
        if !options.files.is_empty() {
            query.push(("file", QueryValue::List(options.files)));
        }

        match self
            .send(
                Method::POST,
                &["source", options.new.project, options.new.package],
                &query,
                RequestBody::Empty,
            )
            .await
        {
            Ok(response) if options.format == ServerDiffFormat::Issues => {
                let diff: IssueDiff = ApiClient::decode_xml(response).await?;
                Ok(issue_summary(&diff.issues))
            }
            Ok(response) => Ok(response.bytes().await?),
            Err(
                error @ ApiError::Http {
                    code: StatusCode::NOT_FOUND,
                    ..
                },
            ) if options.missing_ok => {
                let Some(body) = error.http_body() else {
                    return Err(error);
                };
                let prefix = b"# diff failed: ";
                let mut diagnostic = Vec::with_capacity(prefix.len() + body.len());
                diagnostic.extend_from_slice(prefix);
                diagnostic.extend_from_slice(body);
                Ok(diagnostic.into())
            }
            Err(error) => Err(error),
        }
    }

    /// Find the link target and base revision of the package's latest sources.
    ///
    /// # Errors
    ///
    /// Returns request and directory decoding errors.
    pub async fn diff_link_base(
        &self,
        project: &str,
        package: &str,
    ) -> Result<Option<LinkInfo>, ApiError> {
        let directory = self
            .files_meta(project, package, FilesQuery::default())
            .await?;
        Ok(directory.items.into_iter().find_map(|item| match item {
            DirectoryItem::LinkInfo(link) => Some(link),
            _ => None,
        }))
    }
}

#[derive(Deserialize)]
struct IssueDiff {
    #[serde(default)]
    issues: Issues,
}

#[derive(Default, Deserialize)]
struct Issues {
    #[serde(default, rename = "issue")]
    items: Vec<Issue>,
}

#[derive(Deserialize)]
struct Issue {
    #[serde(rename = "@state")]
    state: Option<String>,
    #[serde(rename = "@label")]
    label: String,
}

fn issue_summary(issues: &Issues) -> Bytes {
    let mut summary = Vec::new();
    for heading in ["added", "changed", "deleted"] {
        if !summary.is_empty() {
            summary.extend_from_slice(b"\n\n");
        }
        summary.extend_from_slice(heading.as_bytes());
        summary.extend_from_slice(b":\n----------\n");
        let labels = issues.items.iter().filter_map(|issue| {
            let state = match issue.state.as_deref() {
                Some("added") => "added",
                Some("deleted") => "deleted",
                _ => "changed",
            };
            (state == heading).then_some(issue.label.as_bytes())
        });
        for (index, label) in labels.enumerate() {
            if index != 0 {
                summary.push(b'\n');
            }
            summary.extend_from_slice(label);
        }
    }
    summary.into()
}
