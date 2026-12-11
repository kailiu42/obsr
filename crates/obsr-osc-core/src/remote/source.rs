//! Source directories, files and metadata on an OBS origin.

use obsr_model::xml::{Directory, ProjectMeta};
use reqwest::{Method, Response};

use super::Remote;
use crate::api::{ApiClient, ApiError, QueryValue, RequestBody};

/// Selection of a source tree.
#[derive(Debug, Clone, Copy, Default)]
pub struct FilesQuery<'a> {
    /// Source revision; defaults to `latest`.
    pub revision: Option<&'a str>,
    /// Explicit link revision such as `base`.
    pub link_revision: Option<&'a str>,
    /// Select metadata rather than package sources.
    pub meta: bool,
    /// Select a deleted package.
    pub deleted: bool,
    /// Expand source links.
    pub expand: bool,
    /// Allow expansion with an empty link base.
    pub empty_link: bool,
}

/// Selection of a file within a source tree.
#[derive(Debug, Clone, Copy, Default)]
pub struct FileQuery<'a> {
    /// Source revision; when absent the server selects it.
    pub revision: Option<&'a str>,
    /// Select metadata rather than package sources.
    pub meta: bool,
    /// Select a deleted package.
    pub deleted: bool,
    /// Follow source links to retrieve the requested file or its blame.
    pub expand: bool,
    /// Request blame annotation.
    pub blame: bool,
}

/// Metadata resources supported by the source and identity APIs.
#[derive(Debug, Clone, Copy)]
pub enum MetaTarget<'a> {
    /// Project metadata.
    Project(&'a str),
    /// Package metadata.
    Package(&'a str, &'a str),
    /// Project build configuration.
    Config(&'a str),
    /// User profile.
    User(&'a str),
    /// Group profile.
    Group(&'a str),
}

/// Parameters for a metadata read.
#[derive(Debug, Clone, Copy, Default)]
pub struct MetaRead<'a> {
    /// Project or project configuration revision.
    pub revision: Option<&'a str>,
    /// Request blame annotation.
    pub blame: bool,
}

/// Parameters for a metadata write.
#[derive(Debug, Clone, Copy, Default)]
pub struct MetaWrite<'a> {
    /// Ask OBS to ignore applicable consistency checks.
    pub force: bool,
    /// Remove repositories linking to the deleted repositories.
    pub remove_linking_repositories: bool,
    /// Log message for the metadata revision.
    pub message: Option<&'a str>,
}

impl Remote<'_> {
    /// List projects, optionally restricted to deleted projects.
    ///
    /// # Errors
    ///
    /// Returns request or directory decoding errors.
    pub async fn list_projects(&self, deleted: bool) -> Result<Directory, ApiError> {
        let mut query = Vec::new();
        if deleted {
            query.push(("deleted", QueryValue::Bool(true)));
        }
        self.directory(&["source"], &query).await
    }

    /// List a project's packages, including multibuild flavors when not deleted.
    ///
    /// # Errors
    ///
    /// Returns request or directory decoding errors.
    pub async fn list_packages(
        &self,
        project: &str,
        deleted: bool,
        expand: bool,
    ) -> Result<Directory, ApiError> {
        let mut query = vec![("deleted", QueryValue::Bool(deleted))];
        if expand {
            query.push(("expand", QueryValue::Bool(true)));
        }
        self.directory(&["source", project], &query).await
    }

    /// Retrieve a source tree with the revision and link selection provided.
    ///
    /// # Errors
    ///
    /// Returns request or directory decoding errors.
    pub async fn files_meta(
        &self,
        project: &str,
        package: &str,
        options: FilesQuery<'_>,
    ) -> Result<Directory, ApiError> {
        ApiClient::decode_xml(self.files_meta_raw(project, package, options).await?).await
    }

    /// Open a source directory response while preserving the original XML.
    ///
    /// # Errors
    ///
    /// Returns request errors.
    pub async fn files_meta_raw(
        &self,
        project: &str,
        package: &str,
        options: FilesQuery<'_>,
    ) -> Result<Response, ApiError> {
        let mut query = vec![("rev", QueryValue::Text(revision(options.revision)))];
        if let Some(link_revision) = nonempty(options.link_revision) {
            query.push(("linkrev", QueryValue::Text(link_revision)));
        }
        if options.meta {
            query.push(("meta", QueryValue::Bool(true)));
        }
        if options.deleted {
            query.push(("deleted", QueryValue::Bool(true)));
        }
        if options.expand {
            query.push(("expand", QueryValue::Bool(true)));
        }
        if options.empty_link {
            query.push(("emptylink", QueryValue::Bool(true)));
        }
        self.send(
            Method::GET,
            &["source", project, package],
            &query,
            RequestBody::Empty,
        )
        .await
    }

    /// Open a source file response without buffering its contents.
    ///
    /// # Errors
    ///
    /// Returns request errors.
    pub async fn get_file(
        &self,
        project: &str,
        package: &str,
        filename: &str,
        options: FileQuery<'_>,
    ) -> Result<Response, ApiError> {
        let mut query = Vec::new();
        if options.blame {
            query.push(("view", QueryValue::Text("blame")));
        }
        if options.meta {
            query.push(("meta", QueryValue::Bool(true)));
        }
        if options.deleted {
            query.push(("deleted", QueryValue::Bool(true)));
        }
        if let Some(revision) = nonempty(options.revision) {
            query.push(("rev", QueryValue::Text(revision)));
        }
        if options.expand {
            query.push(("expand", QueryValue::Bool(true)));
        }
        self.send(
            Method::GET,
            &["source", project, package, filename],
            &query,
            RequestBody::Empty,
        )
        .await
    }

    /// Fetch a project's current metadata as structured XML.
    ///
    /// # Errors
    ///
    /// Returns request or metadata decoding errors.
    pub async fn project_metadata(&self, project: &str) -> Result<ProjectMeta, ApiError> {
        let response = self
            .meta_get(MetaTarget::Project(project), MetaRead::default())
            .await?;
        ApiClient::decode_xml(response).await
    }

    /// Retrieve metadata, leaving response bytes and encoding untouched.
    ///
    /// # Errors
    ///
    /// Returns request errors.
    pub async fn meta_get(
        &self,
        target: MetaTarget<'_>,
        options: MetaRead<'_>,
    ) -> Result<Response, ApiError> {
        let revision = nonempty(options.revision);
        let mut query = Vec::new();
        let path = match target {
            MetaTarget::Project(project) if options.blame || revision.is_some() => {
                if options.blame {
                    query.push(("view", QueryValue::Text("blame")));
                }
                if let Some(revision) = revision {
                    query.push(("rev", QueryValue::Text(revision)));
                }
                ["source", project, "_project", "_meta"]
            }
            MetaTarget::Package(project, package) if options.blame => {
                query.push(("view", QueryValue::Text("blame")));
                query.push(("meta", QueryValue::Bool(true)));
                ["source", project, package, "_meta"]
            }
            MetaTarget::Config(project) => {
                if let Some(revision) = revision {
                    query.push(("rev", QueryValue::Text(revision)));
                }
                if options.blame {
                    query.push(("view", QueryValue::Text("blame")));
                    ["source", project, "_project", "_config"]
                } else {
                    target.path()
                }
            }
            _ => target.path(),
        };
        self.send(Method::GET, path_parts(&path), &query, RequestBody::Empty)
            .await
    }

    /// Write a metadata resource using a replayable body.
    ///
    /// # Errors
    ///
    /// Returns request errors.
    pub async fn meta_put(
        &self,
        target: MetaTarget<'_>,
        options: MetaWrite<'_>,
        body: RequestBody,
    ) -> Result<(), ApiError> {
        let mut query = Vec::new();
        if options.force {
            query.push(("force", QueryValue::Bool(true)));
        }
        if options.remove_linking_repositories {
            query.push(("remove_linking_repositories", QueryValue::Bool(true)));
        }
        if let Some(message) = nonempty(options.message) {
            query.push(("comment", QueryValue::Text(message)));
        }
        self.send(Method::PUT, path_parts(&target.path()), &query, body)
            .await?;
        Ok(())
    }

    async fn directory(
        &self,
        path: &[&str],
        query: &[(&str, QueryValue<'_>)],
    ) -> Result<Directory, ApiError> {
        let response = self
            .send(Method::GET, path, query, RequestBody::Empty)
            .await?;
        ApiClient::decode_xml(response).await
    }
}

impl<'a> MetaTarget<'a> {
    fn path(self) -> [&'a str; 4] {
        match self {
            Self::Project(project) => ["source", project, "_meta", ""],
            Self::Package(project, package) => ["source", project, package, "_meta"],
            Self::Config(project) => ["source", project, "_config", ""],
            Self::User(login) => ["person", login, "", ""],
            Self::Group(group) => ["group", group, "", ""],
        }
    }
}

fn path_parts<'a, 'b>(path: &'a [&'b str; 4]) -> &'a [&'b str] {
    match path[2..] {
        ["", ""] => &path[..2],
        [_, ""] => &path[..3],
        _ => path,
    }
}

fn revision(value: Option<&str>) -> &str {
    nonempty(value).unwrap_or("latest")
}

fn nonempty(value: Option<&str>) -> Option<&str> {
    value.filter(|value| !value.is_empty())
}
