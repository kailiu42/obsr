use bytes::Bytes;
use obsr_model::xml::directory::{DirectoryItem, LinkInfo};
use reqwest::{Method, StatusCode};

use crate::api::{ApiError, QueryValue, RequestBody};
use crate::remote::Remote;
use crate::remote::source::FilesQuery;

/// A package and optional revision on one OBS origin.
#[derive(Clone, Copy, Debug)]
pub struct DiffSource<'a> {
    /// OBS project name.
    pub project: &'a str,
    /// OBS package name.
    pub package: &'a str,
    /// Revision or source checksum.
    pub revision: Option<&'a str>,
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
    /// Return unified rather than plain diff syntax.
    pub unified: bool,
    /// Treat missing packages as a diff diagnostic instead of an error.
    pub missing_ok: bool,
    /// Compare metadata rather than sources.
    pub meta: bool,
    /// Limit the comparison to these file arguments.
    pub files: &'a [&'a str],
}

impl Remote<'_> {
    /// Ask the source server for an untruncated diff.
    ///
    /// # Errors
    ///
    /// Returns request and response errors, except a 404 tolerated by `missing_ok`.
    pub async fn server_diff(&self, options: ServerDiff<'_>) -> Result<Bytes, ApiError> {
        let mut query = vec![("cmd", QueryValue::Text("diff"))];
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
        if options.unified {
            query.push(("unified", QueryValue::Bool(true)));
        }
        if options.missing_ok {
            query.push(("missingok", QueryValue::Bool(true)));
        }
        if options.meta {
            query.push(("meta", QueryValue::Bool(true)));
        }
        query.push(("filelimit", QueryValue::Number(0)));
        query.push(("tarlimit", QueryValue::Number(0)));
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
