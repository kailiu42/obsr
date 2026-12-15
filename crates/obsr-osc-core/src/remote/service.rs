//! Source service definitions and XML command receipts.

use std::io;
use std::time::Duration;

use obsr_model::service::{MAX_SERVICE_BYTES, ServicePlan};
use obsr_model::types::Rev;
use obsr_model::xml::Services;
use quick_xml::events::Event;
use quick_xml::{Reader, XmlVersion};
use reqwest::{Method, StatusCode};
use thiserror::Error;

use super::Remote;
use crate::api::{ApiError, QueryValue, RequestBody};
use crate::wc::WcError;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
// waitservice is a long poll and can wait for a whole source service run.
const WAIT_TIMEOUT: Duration = Duration::from_secs(15 * 60);
const RECEIPT_LIMIT: usize = 64 * 1024;

/// An OBS XML source service command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceCommand {
    /// Enqueue a fresh server run.
    Run,
    /// Wait for the run selected by the server.
    Wait,
    /// Commit successful server output.
    Merge,
}

impl ServiceCommand {
    fn wire_name(self) -> &'static str {
        match self {
            Self::Run => "runservice",
            Self::Wait => "waitservice",
            Self::Merge => "mergeservice",
        }
    }
}

/// Failure to perform a remote source service command.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ServiceError {
    /// A request failed; the command identifies the failed phase of a merge.
    #[error("{source}")]
    Request {
        /// The phase that failed.
        command: ServiceCommand,
        /// The original transport or HTTP error.
        #[source]
        source: ApiError,
    },
    /// A successful HTTP response did not contain the expected XML receipt.
    #[error("expected a source service {0} receipt")]
    InvalidReceipt(&'static str),
    /// A well-formed status receipt did not report success.
    #[error("source service returned status {}", .0.as_deref().unwrap_or("None"))]
    UnexpectedStatus(Option<String>),
}

/// Receipt for committing generated files as a source revision.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ServiceMerge {
    /// The newly committed revision number.
    pub revision: Rev,
    /// Optional status code on the XML receipt.
    pub code: Option<String>,
}

impl Remote<'_> {
    /// Fetch the inherited part of a package's service plan, in server order.
    ///
    /// A missing package falls back to `_project`. Older servers that respond
    /// with 400 or 403 are treated as not supplying a project plan.
    ///
    /// # Errors
    ///
    /// Returns transport and other HTTP errors, including a missing project, or
    /// an error if the supplied XML does not define a bounded, supported plan.
    pub async fn project_services(
        &self,
        project: &str,
        package: &str,
    ) -> Result<ServicePlan, WcError> {
        let fetch = |package| {
            self.post_service(
                project,
                package,
                "getprojectservices",
                REQUEST_TIMEOUT,
                MAX_SERVICE_BYTES,
            )
        };
        let result = match fetch(package).await {
            Err(ApiError::Http {
                code: StatusCode::NOT_FOUND,
                ..
            }) if package != "_project" => fetch("_project").await,
            result => result,
        };
        match result {
            Ok(raw) => Services::parse(&raw)
                .map(Services::into_plan)
                .map_err(|error| WcError::Invalid(error.to_string())),
            Err(ApiError::Http {
                code: StatusCode::BAD_REQUEST | StatusCode::FORBIDDEN,
                ..
            }) => Ok(ServicePlan::default()),
            Err(error) => Err(error.into()),
        }
    }

    /// Ask the server to start a new run without waiting for it to finish.
    ///
    /// # Errors
    ///
    /// Returns a request or receipt error if acceptance cannot be confirmed.
    pub async fn run_service(&self, project: &str, package: &str) -> Result<(), ServiceError> {
        self.service_status(project, package, ServiceCommand::Run, REQUEST_TIMEOUT)
            .await
    }

    /// Wait for the server's selected run, if any, to finish successfully.
    ///
    /// # Errors
    ///
    /// Returns a request, timeout, or receipt error if success cannot be confirmed.
    pub async fn wait_service(&self, project: &str, package: &str) -> Result<(), ServiceError> {
        self.service_status(project, package, ServiceCommand::Wait, WAIT_TIMEOUT)
            .await
    }

    /// Wait for a successful service run before requesting a merge.
    ///
    /// # Errors
    ///
    /// Returns an error without requesting a merge if the wait fails. Once sent,
    /// the merge can fail independently (including a server-side conflict).
    pub async fn merge_service(
        &self,
        project: &str,
        package: &str,
    ) -> Result<ServiceMerge, ServiceError> {
        self.wait_service(project, package).await?;
        // The XML API returns no revision/mark from wait; merge owns the
        // revision and mark checks. Do not invent a client-side precondition.
        let command = ServiceCommand::Merge;
        let raw = self
            .post_service(
                project,
                package,
                command.wire_name(),
                REQUEST_TIMEOUT,
                RECEIPT_LIMIT,
            )
            .await
            .map_err(|source| ServiceError::Request { command, source })?;
        let receipt = receipt(&raw, "revision");
        if let Some(Receipt {
            code,
            revision: Some(revision),
        }) = receipt
        {
            Ok(ServiceMerge { revision, code })
        } else {
            Err(ServiceError::InvalidReceipt("<revision rev=\"…\">"))
        }
    }

    async fn service_status(
        &self,
        project: &str,
        package: &str,
        command: ServiceCommand,
        limit: Duration,
    ) -> Result<(), ServiceError> {
        let raw = self
            .post_service(project, package, command.wire_name(), limit, RECEIPT_LIMIT)
            .await
            .map_err(|source| ServiceError::Request { command, source })?;
        let receipt = receipt(&raw, "status").ok_or(ServiceError::InvalidReceipt("<status>"))?;
        if receipt.code.as_deref() == Some("ok") {
            Ok(())
        } else {
            Err(ServiceError::UnexpectedStatus(receipt.code))
        }
    }

    async fn post_service(
        &self,
        project: &str,
        package: &str,
        command: &str,
        deadline: Duration,
        max_bytes: usize,
    ) -> Result<Vec<u8>, ApiError> {
        tokio::time::timeout(deadline, async {
            let query = [("cmd", QueryValue::Text(command))];
            let mut response = self
                .send(
                    Method::POST,
                    &["source", project, package],
                    &query,
                    RequestBody::Empty,
                )
                .await?;
            let too_large = || {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "source service XML response exceeds the size limit",
                )
            };
            if response
                .content_length()
                .is_some_and(|len| len > max_bytes as u64)
            {
                return Err(too_large().into());
            }
            let mut raw = Vec::new();
            while let Some(chunk) = response.chunk().await? {
                if chunk.len() > max_bytes - raw.len() {
                    return Err(too_large().into());
                }
                raw.extend_from_slice(&chunk);
            }
            Ok(raw)
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "source service request timed out"))?
    }
}

#[derive(Default)]
struct Receipt {
    code: Option<String>,
    revision: Option<Rev>,
}

fn receipt(raw: &[u8], root_name: &str) -> Option<Receipt> {
    let text = str::from_utf8(raw).ok()?;
    if !text.chars().all(xml_character) {
        return None;
    }
    let mut reader = Reader::from_str(text);
    reader.config_mut().enable_all_checks(true);
    let mut receipt = Receipt::default();
    let mut seen = false;
    let mut depth = 0;
    loop {
        let offset = reader.buffer_position();
        match reader.read_event().ok()? {
            event @ (Event::Start(_) | Event::Empty(_)) => {
                let empty = matches!(event, Event::Empty(_));
                let (Event::Start(tag) | Event::Empty(tag)) = event else {
                    unreachable!("matched an opening tag");
                };
                if depth == 0 {
                    if seen || tag.name().as_ref() != root_name {
                        return None;
                    }
                    seen = true;
                }
                for attr in tag.attributes() {
                    let attr = attr.ok()?;
                    let value = attr.normalized_value(XmlVersion::Implicit1_0).ok()?;
                    if !value.chars().all(xml_character) {
                        return None;
                    }
                    if depth == 0 {
                        match attr.key.as_ref() {
                            "code" => receipt.code = Some(value.into_owned()),
                            "rev" if value.bytes().all(|b| b.is_ascii_digit()) => {
                                receipt.revision = value.parse().ok().map(Rev::new);
                            }
                            _ => {}
                        }
                    }
                }
                depth += usize::from(!empty);
            }
            Event::End(_) if depth > 0 => depth -= 1,
            Event::Text(text) if depth > 0 || text.trim().is_empty() => {}
            Event::CData(_) if depth > 0 => {}
            Event::GeneralRef(reference)
                if depth > 0
                    && (reference
                        .resolve_char_ref()
                        .ok()?
                        .is_some_and(xml_character)
                        || quick_xml::escape::resolve_xml_entity(&reference).is_some()) => {}
            Event::Decl(declaration) if offset == 0 => {
                declaration.version().ok()?;
            }
            Event::Comment(_) | Event::PI(_) => {}
            Event::Eof if seen && depth == 0 => return Some(receipt),
            _ => return None,
        }
    }
}

fn xml_character(ch: char) -> bool {
    matches!(ch, '\t' | '\n' | '\r' | ' '..='\u{d7ff}' | '\u{e000}'..='\u{fffd}' | '\u{10000}'..='\u{10ffff}')
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use url::Url;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::{RECEIPT_LIMIT, Remote};
    use crate::api::{ApiClient, ApiError};
    use crate::config::Config;

    #[tokio::test]
    async fn a_server_that_does_not_reply_is_timed_out() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/source/P/K"))
            .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(5)))
            .mount(&server)
            .await;
        let api = server.uri();
        let dir = tempfile::tempdir().expect("temporary directory");
        let config = dir.path().join("oscrc");
        std::fs::write(
            &config,
            format!("[general]\napiurl={api}\n[{api}]\nallow_http=1\noidc_token_store=file\n"),
        )
        .expect("write oscrc");
        let host = Config::load(Some(&config), Some(&api), &[], None)
            .expect("valid configuration")
            .active;
        let client = ApiClient::secondary(host, dir.path().join("tokens")).expect("API client");
        let remote = Remote::new(&client, &Url::parse(&api).expect("API URL")).expect("API remote");
        let result = remote
            .post_service(
                "P",
                "K",
                "waitservice",
                Duration::from_millis(100),
                RECEIPT_LIMIT,
            )
            .await;
        assert!(
            matches!(result, Err(ApiError::Io(error)) if error.kind() == std::io::ErrorKind::TimedOut),
            "waiting for the service must return a timeout"
        );
    }
}
