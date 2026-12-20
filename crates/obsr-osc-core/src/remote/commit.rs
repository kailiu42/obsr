//! OBS source commit negotiation, shared by check-in and client-side package copy.

use std::collections::{BTreeMap, HashSet};
use std::io;
use std::path::PathBuf;

use bytes::Bytes;
use obsr_model::types::FileName;
use obsr_model::xml::directory::{DirectoryEntry, DirectoryItem};
use obsr_model::xml::{self, Directory};
use reqwest::Method;
use serde::Deserialize;
use thiserror::Error;

use super::Remote;
use crate::api::{ApiError, QueryValue, RequestBody};

#[derive(Debug, Error)]
pub(crate) enum FileListError {
    #[error("{0}")]
    Invalid(String),
    #[error("finalizing target file list: {0}")]
    FinalRequest(#[source] ApiError),
    #[error("target still reports missing files after upload: {files}")]
    StillMissing {
        files: String,
        manifest: Bytes,
        reply: Bytes,
    },
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum UploadRounds {
    Copy,
    CheckIn,
}

#[derive(Debug)]
pub(crate) struct FileList<'a, 'client> {
    pub remote: &'a Remote<'client>,
    pub project: &'a str,
    pub package: &'a str,
    pub user: Option<&'a str>,
    pub comment: &'a str,
    pub keep_link: bool,
    pub link_revision: Option<&'a str>,
    pub repair_link: bool,
}

impl FileList<'_, '_> {
    pub(crate) async fn submit(&self, body: &Bytes, validate: bool) -> Result<Reply, ApiError> {
        let mut query = Vec::with_capacity(7);
        if self.keep_link {
            query.push(("keeplink", QueryValue::Bool(true)));
        }
        if let Some(revision) = self.link_revision {
            query.push(("linkrev", QueryValue::Text(revision)));
        }
        if self.repair_link {
            query.push(("repairlink", QueryValue::Bool(true)));
        }
        if validate {
            query.push(("withvalidate", QueryValue::Bool(true)));
        }
        query.push(("cmd", QueryValue::Text("commitfilelist")));
        if let Some(user) = self.user {
            query.push(("user", QueryValue::Text(user)));
        }
        query.push(("comment", QueryValue::Text(self.comment)));
        Reply::receive(
            self.remote,
            Method::POST,
            &["source", self.project, self.package],
            &query,
            RequestBody::Bytes(body.clone()),
        )
        .await
    }

    pub(crate) async fn upload(&self, name: &str, path: PathBuf) -> Result<(), ApiError> {
        self.remote
            .send(
                Method::PUT,
                &["source", self.project, self.package, name],
                &[("rev", QueryValue::Text("repository"))],
                RequestBody::File(path),
            )
            .await?;
        Ok(())
    }

    pub(crate) async fn complete<T, E>(
        &self,
        mut reply: Reply,
        body: &Bytes,
        manifest: &BTreeMap<&str, T>,
        rounds: UploadRounds,
        mut upload: impl AsyncFnMut(&str, &T) -> Result<(), E>,
        mut before_submit: impl AsyncFnMut() -> Result<(), E>,
    ) -> Result<Reply, E>
    where
        E: From<FileListError>,
    {
        let mut remaining = match rounds {
            UploadRounds::Copy => 1,
            UploadRounds::CheckIn => 3,
        };
        loop {
            let Some(missing) = reply.missing(manifest)? else {
                return Ok(reply);
            };
            if remaining == 0 || missing.is_empty() {
                return Err(FileListError::StillMissing {
                    files: missing
                        .into_iter()
                        .map(|(name, _)| name)
                        .collect::<Vec<_>>()
                        .join(", "),
                    manifest: body.clone(),
                    reply: reply.raw,
                }
                .into());
            }
            for (name, entry) in missing {
                upload(name, entry).await?;
            }
            before_submit().await?;
            reply = self
                .submit(body, false)
                .await
                .map_err(FileListError::FinalRequest)?;
            remaining -= 1;
        }
    }
}

#[derive(Debug)]
pub(crate) struct Reply {
    pub directory: Directory,
    pub raw: Bytes,
}

#[derive(Deserialize)]
pub(crate) enum DirectoryDocument {
    #[serde(rename = "directory")]
    Directory(Directory),
}

impl Reply {
    pub(crate) async fn receive(
        remote: &Remote<'_>,
        method: Method,
        path: &[&str],
        query: &[(&str, QueryValue<'_>)],
        body: RequestBody,
    ) -> Result<Self, ApiError> {
        let raw = remote
            .send(method, path, query, body)
            .await?
            .bytes()
            .await?;
        let text = str::from_utf8(&raw)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        let DirectoryDocument::Directory(directory) = xml::from_str(text)?;
        Ok(Self { directory, raw })
    }

    fn missing<'reply, 'manifest, T>(
        &'reply self,
        manifest: &'manifest BTreeMap<&str, T>,
    ) -> Result<Option<Vec<(&'reply str, &'manifest T)>>, FileListError> {
        match self.directory.error.as_deref() {
            None => return Ok(None),
            Some("missing") => {}
            Some(error) => {
                return Err(FileListError::Invalid(format!(
                    "commit_get_missing_files: unexpected 'error' attr: '{error}'"
                )));
            }
        }
        // Validate the complete response before touching either host's blobs.
        let mut seen = HashSet::new();
        let mut missing = Vec::new();
        for entry in entries(&self.directory) {
            let name = entry_name(entry)?;
            if seen.insert(name) {
                let stored = manifest.get(name).ok_or_else(|| {
                    FileListError::Invalid(format!("server requested unlisted file '{name}'"))
                })?;
                missing.push((name, stored));
            }
        }
        Ok(Some(missing))
    }
}

pub(crate) fn entries(listing: &Directory) -> impl Iterator<Item = &DirectoryEntry> {
    listing.items.iter().filter_map(|item| match item {
        DirectoryItem::Entry(entry) => Some(entry),
        _ => None,
    })
}

pub(crate) fn entry_name(entry: &DirectoryEntry) -> Result<&str, FileListError> {
    let name = entry.name.as_deref().ok_or_else(|| {
        FileListError::Invalid("missing 'name' attribute in directory entry".into())
    })?;
    FileName::try_from(name).map_err(|error| FileListError::Invalid(error.to_string()))?;
    Ok(name)
}

pub(crate) fn manifest<'a>(
    files: impl IntoIterator<Item = (&'a str, &'a str, Option<&'a str>)>,
) -> Bytes {
    let mut files = files.into_iter().peekable();
    if files.peek().is_none() {
        return Bytes::from_static(b"<directory />");
    }
    let mut body = String::from("<directory>");
    for (name, md5, hash) in files {
        body.push_str("<entry name=\"");
        body.push_str(&quick_xml::escape::escape(name));
        body.push_str("\" md5=\"");
        body.push_str(md5);
        if let Some(hash) = hash {
            body.push_str("\" hash=\"sha256:");
            body.push_str(hash);
        }
        body.push_str("\" />");
    }
    body.push_str("</directory>");
    Bytes::from(body)
}
