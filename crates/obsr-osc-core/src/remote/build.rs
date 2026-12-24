//! Build isolation, result, artifact, log, and rebuild endpoints.

use std::borrow::Cow;
use std::io::{self, Write as _};
use std::path::Path;

use bytes::Bytes;
use obsr_model::types::{IsolationPolicy, MultibuildName};
use obsr_model::xml::{self, ApiStatus, BinaryList, Directory, ResultList};
use reqwest::header::{ACCEPT, HeaderMap, HeaderValue};
use reqwest::{Method, Response, StatusCode};
use serde::{Deserialize, Serialize};

use super::Remote;
use super::source::base_package;
use crate::api::{ApiClient, ApiError, QueryValue, RequestBody};

/// Filters shared by the package and project result endpoints.
#[derive(Debug, Default)]
#[non_exhaustive]
pub struct ResultsQuery<'a> {
    /// Package or flavor, or all packages when absent.
    pub package: Option<&'a str>,
    /// Fingerprint of the previous response for long polling.
    pub old_state: Option<&'a str>,
    /// Request last-build rather than current scheduler status.
    pub last_build: bool,
    /// Include multibuild flavors and local links.
    pub multibuild: bool,
    /// Package status code to filter on.
    pub code: Option<&'a str>,
    /// Repository filters in request order.
    pub repositories: &'a [&'a str],
    /// Architecture filters in request order.
    pub arches: &'a [&'a str],
}

/// A parsed result page and the unmodified response for XML output.
#[derive(Debug)]
pub struct ResultsPage {
    /// Repository and package statuses.
    pub results: ResultList,
    /// Original XML response bytes.
    pub xml: Bytes,
    /// Whether the server accepted multibuild and local-link expansion.
    pub multibuild: bool,
}

/// Coordinates of a single package build.
#[derive(Debug, Clone, Copy)]
pub struct LogTarget<'a> {
    /// Build project.
    pub project: &'a str,
    /// Repository where the package was built.
    pub repository: &'a str,
    /// Build architecture.
    pub arch: &'a str,
    /// Package or multibuild flavor.
    pub package: &'a str,
}

impl<'a> LogTarget<'a> {
    fn binaries_path(self) -> [&'a str; 5] {
        [
            "build",
            self.project,
            self.repository,
            self.arch,
            self.package,
        ]
    }

    fn path(self, file: &'a str) -> [&'a str; 6] {
        [
            "build",
            self.project,
            self.repository,
            self.arch,
            self.package,
            file,
        ]
    }
}

/// Historical log selectors, independent of the byte range or entry view.
#[derive(Debug, Default, Clone, Copy)]
pub struct LogSelection {
    /// Select the last finished build log.
    pub last: bool,
    /// Select the last successful build log.
    pub last_succeeded: bool,
}

impl LogSelection {
    fn append(self, suffix: &mut [(&str, QueryValue<'_>)]) -> usize {
        let mut len = 0;
        for (key, enabled) in [("last", self.last), ("lastsucceeded", self.last_succeeded)] {
            if enabled {
                suffix[len] = (key, QueryValue::Bool(true));
                len += 1;
            }
        }
        len
    }
}

/// Restrict a rebuild to packages with the selected coordinates and build status.
#[derive(Debug, Default, Clone, Copy)]
#[non_exhaustive]
pub struct RebuildQuery<'a> {
    /// Package or flavor, or all packages when absent.
    pub package: Option<&'a str>,
    /// Repository to rebuild, or all repositories when absent.
    pub repository: Option<&'a str>,
    /// Architecture to rebuild, or all architectures when absent.
    pub arch: Option<&'a str>,
    /// Rebuild only failed packages.
    pub failed: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BuildIsolation<'a> {
    #[serde(borrow)]
    isolation_policy: Cow<'a, str>,
}

#[derive(Deserialize)]
struct LogListing {
    entry: LogEntry,
}

#[derive(Deserialize)]
struct LogEntry {
    #[serde(rename = "@size")]
    size: i64,
}

#[derive(Deserialize, Serialize)]
#[serde(rename = "multibuild")]
struct Multibuild {
    #[serde(rename = "@buildemptyflavor", skip_serializing_if = "Option::is_none")]
    build_empty: Option<String>,
    #[serde(rename = "flavor", default)]
    flavors: Vec<String>,
    #[serde(rename = "package", default)]
    legacy_flavors: Vec<String>,
}

/// Check a server-supplied binary name before joining it to a local directory.
///
/// # Errors
///
/// Rejects paths, dot components and control characters.
pub fn validate_binary_name(name: &str) -> Result<(), ApiError> {
    if Path::new(name).file_name() != Some(name.as_ref())
        || name.contains(['/', '\\'])
        || name.chars().any(char::is_control)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid binary filename {name:?}"),
        )
        .into());
    }
    Ok(())
}

impl Remote<'_> {
    /// Fetch the current effective build isolation for a source package, not a build flavor.
    ///
    /// # Errors
    ///
    /// Returns request, authentication, or HTTP errors, or an error for an invalid policy response.
    pub async fn build_isolation(
        &self,
        project: &str,
        package: &str,
    ) -> Result<IsolationPolicy, ApiError> {
        let path = [
            "obsr",
            "v1",
            "projects",
            project,
            "packages",
            package,
            "build-isolation",
        ];
        let url = self.base.join(&path, &[])?;
        let mut headers = HeaderMap::new();
        headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
        let response = self
            .client
            .send(Method::GET, url, &headers, &RequestBody::Empty, self.ui)
            .await?;
        let body = response.bytes().await?;
        // A derived struct also accepts a positional array; the endpoint returns an object.
        if !body.trim_ascii_start().starts_with(b"{") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "expected a JSON object in the build isolation response",
            )
            .into());
        }
        let policy: BuildIsolation<'_> = serde_json::from_slice(&body)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        policy
            .isolation_policy
            .parse()
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error).into())
    }

    /// Fetch the repository's expanded configuration without decoding it.
    ///
    /// # Errors
    ///
    /// Returns request or response stream errors.
    pub async fn build_config(&self, project: &str, repository: &str) -> Result<Bytes, ApiError> {
        let path = ["build", project, repository, "_buildconfig"];
        let response = self
            .send(Method::GET, &path, &[], RequestBody::Empty)
            .await?;
        Ok(response.bytes().await?)
    }

    /// Request buildinfo for remote sources or for an uploaded local recipe.
    ///
    /// # Errors
    ///
    /// Returns request or response stream errors. Scheduler diagnostics in a
    /// successful XML response remain available to the caller.
    pub async fn build_info(
        &self,
        target: LogTarget<'_>,
        recipe: Option<Vec<u8>>,
    ) -> Result<Bytes, ApiError> {
        let (method, body) = match recipe {
            Some(data) => (Method::POST, RequestBody::bytes(data)),
            None => (Method::GET, RequestBody::Empty),
        };
        let response = self
            .send(method, &target.path("_buildinfo"), &[], body)
            .await?;
        Ok(response.bytes().await?)
    }

    /// Stream one binary into a sibling temporary file and publish it atomically.
    ///
    /// # Errors
    ///
    /// Invalid names, transport errors, size mismatches and local I/O failures
    /// leave any previous destination intact.
    pub async fn download_binary(
        &self,
        target: LogTarget<'_>,
        filename: &str,
        destination: &Path,
        size: Option<u64>,
    ) -> Result<(), ApiError> {
        validate_binary_name(filename)?;
        let response = self
            .send(Method::GET, &target.path(filename), &[], RequestBody::Empty)
            .await?;
        download(response, filename, destination, size, u64::MAX).await
    }

    pub(crate) async fn download_binary_archive(
        &self,
        target: LogTarget<'_>,
        binaries: &[&str],
        destination: &Path,
        max_size: u64,
    ) -> Result<(), ApiError> {
        for name in binaries {
            validate_binary_name(name)?;
        }
        let response = self
            .send(
                Method::GET,
                &target.binaries_path(),
                &[
                    ("view", QueryValue::Text("cpio")),
                    ("binary", QueryValue::Repeated(binaries)),
                ],
                RequestBody::Empty,
            )
            .await?;
        download(response, "cpio archive", destination, None, max_size).await
    }

    pub(crate) async fn dependency_binary_list(
        &self,
        target: LogTarget<'_>,
    ) -> Result<BinaryList, ApiError> {
        const MAX_SIZE: usize = 4 * 1024 * 1024;
        let mut response = self
            .send(
                Method::GET,
                &target.binaries_path(),
                &[],
                RequestBody::Empty,
            )
            .await?;
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            if chunk.len() > MAX_SIZE - bytes.len() {
                return Err(response_too_large(
                    "dependency binary listing",
                    MAX_SIZE as u64,
                ));
            }
            bytes.extend_from_slice(&chunk);
        }
        let text = str::from_utf8(&bytes)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        Ok(xml::from_str(text)?)
    }

    /// List build package names, including flavors, for one repository and architecture.
    ///
    /// # Errors
    ///
    /// Returns request or XML decoding errors.
    pub async fn build_packages(
        &self,
        project: &str,
        repository: &str,
        arch: &str,
    ) -> Result<Directory, ApiError> {
        let path = ["build", project, repository, arch];
        let response = self
            .send(Method::GET, &path, &[], RequestBody::Empty)
            .await?;
        ApiClient::decode_xml(response).await
    }

    /// List the built binaries for a package, or the repository itself.
    ///
    /// # Errors
    ///
    /// Returns transport or XML decoding errors.
    pub async fn binary_list(
        &self,
        project: &str,
        repository: &str,
        arch: &str,
        package: Option<&str>,
    ) -> Result<BinaryList, ApiError> {
        let target = LogTarget {
            project,
            repository,
            arch,
            package: package.unwrap_or("_repository"),
        };
        let response = self
            .send(
                Method::GET,
                &target.binaries_path(),
                &[],
                RequestBody::Empty,
            )
            .await?;
        ApiClient::decode_xml(response).await
    }

    /// Fetch the result page for a project or package.
    ///
    /// When `filters.old_state` is set, HTTP 502 and 504 responses that exhaust the
    /// request retry budget restart the long poll after backoff.
    ///
    /// # Errors
    ///
    /// Returns request or XML decoding errors. Without `filters.old_state`, exhausted
    /// gateway errors are returned like other request errors.
    pub async fn results(
        &self,
        project: &str,
        filters: &ResultsQuery<'_>,
    ) -> Result<ResultsPage, ApiError> {
        use QueryValue::{Bool, Repeated, Text};

        let mut multibuild = filters.multibuild;
        let mut restarts = 0_u32;
        let mut query = Vec::with_capacity(8);
        let xml = loop {
            query.clear();
            if let Some(package) = filters.package {
                query.push(("package", Text(package)));
            }
            if let Some(old_state) = filters.old_state {
                query.push(("oldstate", Text(old_state)));
            }
            if filters.last_build {
                query.push(("lastbuild", Bool(true)));
            }
            if multibuild {
                query.extend([("multibuild", Bool(true)), ("locallink", Bool(true))]);
            }
            if let Some(code) = filters.code {
                query.push(("code", Text(code)));
            }
            query.extend([
                ("repository", Repeated(filters.repositories)),
                ("arch", Repeated(filters.arches)),
            ]);

            match self
                .send(
                    Method::GET,
                    &["build", project, "_result"],
                    &query,
                    RequestBody::Empty,
                )
                .await
            {
                Ok(response) => break response.bytes().await?,
                Err(ApiError::Http {
                    code: code @ (StatusCode::BAD_GATEWAY | StatusCode::GATEWAY_TIMEOUT),
                    ..
                }) if filters.old_state.is_some() => {
                    restarts = restarts.saturating_add(1);
                    self.client
                        .retry_policy()
                        .backoff(restarts, None, Some(code))
                        .await;
                }
                Err(
                    error @ ApiError::Http {
                        code: StatusCode::BAD_REQUEST,
                        ..
                    },
                ) if multibuild
                    && error
                        .summary()
                        .is_some_and(|summary| summary.contains("multibuild")) =>
                {
                    multibuild = false;
                }
                Err(error) => return Err(error),
            }
        };
        let text = std::str::from_utf8(&xml)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        let results = xml::from_str(text)?;
        Ok(ResultsPage {
            results,
            xml,
            multibuild,
        })
    }

    /// Read distinct build flavors from the base package's expanded source manifest.
    ///
    /// An empty string denotes the base build, enabled by default or with
    /// `buildemptyflavor="true"`.
    ///
    /// # Errors
    ///
    /// Returns request or manifest validation errors, except absent configuration (HTTP 404).
    pub async fn multibuild_flavors(
        &self,
        project: &str,
        package: &str,
    ) -> Result<Vec<String>, ApiError> {
        let package = base_package(package);
        let response = self
            .send(
                Method::GET,
                &["source", project, package, "_multibuild"],
                &[("expand", QueryValue::Bool(true))],
                RequestBody::Empty,
            )
            .await;
        let response = match response {
            Ok(response) => response,
            Err(ApiError::Http {
                code: StatusCode::NOT_FOUND,
                ..
            }) => return Ok(vec![String::new()]),
            Err(error) => return Err(error),
        };
        let bytes = response.bytes().await?;
        if bytes.is_empty() {
            return Ok(vec![String::new()]);
        }
        let text = std::str::from_utf8(&bytes)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        let config: Multibuild = xml::from_str_strict(text)?;
        let invalid = |message| io::Error::new(io::ErrorKind::InvalidData, message);
        let build_empty = match config.build_empty.as_deref() {
            None | Some("true" | "1") => true,
            Some("false" | "0") => false,
            Some(_) => return Err(invalid("_multibuild buildemptyflavor must be a boolean").into()),
        };
        if !config.flavors.is_empty() && !config.legacy_flavors.is_empty() {
            return Err(
                invalid("_multibuild cannot contain both flavor and package elements").into(),
            );
        }
        let mut flavors = if config.flavors.is_empty() {
            config.legacy_flavors
        } else {
            config.flavors
        };
        for flavor in &flavors {
            MultibuildName::try_from(format!("{package}:{flavor}"))
                .map_err(|_| invalid("invalid _multibuild flavor name"))?;
        }
        flavors.sort_unstable();
        flavors.dedup();
        if build_empty {
            flavors.push(String::new());
        }
        Ok(flavors)
    }

    /// Fetch the size of a build log without requesting log content.
    ///
    /// # Errors
    ///
    /// Returns transport or XML decoding errors.
    pub async fn log_entry(
        &self,
        target: LogTarget<'_>,
        selection: LogSelection,
    ) -> Result<i64, ApiError> {
        let mut query = [("view", QueryValue::Text("entry")); 3];
        let len = 1 + selection.append(&mut query[1..]);
        let response = self
            .send(
                Method::GET,
                &target.path("_log"),
                &query[..len],
                RequestBody::Empty,
            )
            .await?;
        let listing: LogListing = ApiClient::decode_xml(response).await?;
        Ok(listing.entry.size)
    }

    /// Open the next nonblocking slice of a build log for streaming.
    ///
    /// # Errors
    ///
    /// Returns request errors before the start of the response body.
    pub async fn log_chunk(
        &self,
        target: LogTarget<'_>,
        offset: i64,
        selection: LogSelection,
    ) -> Result<Response, ApiError> {
        let mut query = [("nostream", QueryValue::Bool(true)); 4];
        query[1] = ("start", QueryValue::Number(offset));
        let len = 2 + selection.append(&mut query[2..]);
        self.send(
            Method::GET,
            &target.path("_log"),
            &query[..len],
            RequestBody::Empty,
        )
        .await
    }

    /// Trigger a rebuild and return the server operation status.
    ///
    /// # Errors
    ///
    /// Returns transport or XML decoding errors.
    pub async fn rebuild(
        &self,
        project: &str,
        filters: &RebuildQuery<'_>,
    ) -> Result<ApiStatus, ApiError> {
        use QueryValue::Text;

        let mut query = vec![("cmd", Text("rebuild"))];
        for (key, value) in [
            ("package", filters.package),
            ("repository", filters.repository),
            ("arch", filters.arch),
            ("code", filters.failed.then_some("failed")),
        ] {
            if let Some(value) = value.filter(|value| !value.is_empty()) {
                query.push((key, Text(value)));
            }
        }
        let response = self
            .send(
                Method::POST,
                &["build", project],
                &query,
                RequestBody::Empty,
            )
            .await?;
        ApiClient::decode_xml(response).await
    }
}

async fn download(
    mut response: Response,
    name: &str,
    destination: &Path,
    size: Option<u64>,
    max_size: u64,
) -> Result<(), ApiError> {
    let expected = size.or_else(|| response.content_length());
    if expected.is_some_and(|length| length > max_size) {
        return Err(response_too_large(name, max_size));
    }
    let dir = destination
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut temp = tempfile::NamedTempFile::new_in(dir)?;
    let mut received = 0;
    while let Some(chunk) = response.chunk().await? {
        let len = chunk.len() as u64;
        if len > max_size - received {
            return Err(response_too_large(name, max_size));
        }
        received += len;
        if expected.is_some_and(|length| received > length) {
            break;
        }
        temp.write_all(&chunk)?;
    }
    if let Some(length) = expected.filter(|length| received != *length) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("size mismatch for {name}: received {received} bytes, expected {length}"),
        )
        .into());
    }
    temp.persist(destination).map_err(|error| error.error)?;
    Ok(())
}

fn response_too_large(name: &str, max_size: u64) -> ApiError {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("{name} exceeds the {max_size}-byte download limit"),
    )
    .into()
}
