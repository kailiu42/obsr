//! Conditional project SCC policy reads and replacements.

use std::{fmt, marker::PhantomData};

use obsr_model::{
    scc::{EffectivePolicy, PolicyError, PolicyOptions, PolicyRevision, Scope},
    types::ProjectName,
};
use reqwest::{
    Method, StatusCode,
    header::{ACCEPT, CONTENT_TYPE, ETAG, HeaderMap, HeaderValue, IF_MATCH},
};
use serde::{
    Deserialize, Deserializer, Serialize,
    de::{MapAccess, Visitor, value::MapAccessDeserializer},
};

use super::Remote;
use crate::api::{ApiError, RequestBody};

/// A policy snapshot as reported by the server.
#[derive(Debug, Serialize)]
pub struct PolicyDocument {
    /// The exact strong validator, including quotes.
    pub etag: String,
    /// Revision of the stored overrides.
    pub revision: PolicyRevision,
    /// Revision of the effective policy.
    pub effective_revision: PolicyRevision,
    /// Stored overrides, including deliberately explicit defaults and empty lists.
    pub explicit: PolicyOptions,
    /// Policy with server defaults applied.
    pub effective: EffectivePolicy,
}

/// A project policy operation failed.
#[derive(Debug, thiserror::Error)]
#[error("cannot {operation} SCC policy for project {project:?}: {failure}")]
pub struct SccPolicyError {
    operation: &'static str,
    project: String,
    #[source]
    failure: Failure,
}

#[derive(Debug, thiserror::Error)]
enum Failure {
    #[error("invalid project name")]
    Project,
    #[error("specify at least one SCC policy setting")]
    EmptyEdit,
    #[error("invalid If-Match; supply the quoted strong ETag from `osc scc-policy show`")]
    IfMatch,
    #[error(
        "SCC policy changed or the server rejected its ETag; run `osc scc-policy show` before trying again"
    )]
    Conflict,
    #[error("response must include exactly one strong ETag")]
    Etag,
    #[error("invalid or unsupported SCC policy response")]
    Document(#[source] serde_json::Error),
    #[error("could not encode the SCC policy replacement")]
    Encode(#[source] serde_json::Error),
    #[error("invalid SCC policy: {0}")]
    Policy(#[from] PolicyError),
    #[error("{message}: {source}")]
    Request {
        message: &'static str,
        #[source]
        source: Box<ApiError>,
    },
    #[error("write outcome is uncertain; run `osc scc-policy show` to verify: {0}")]
    Uncertain(#[source] Box<Failure>),
}

impl Remote<'_> {
    /// Read the explicit and effective project policies.
    ///
    /// # Errors
    ///
    /// Fails on request errors or an invalid response document or validator.
    pub async fn scc_policy_show(&self, project: &str) -> Result<PolicyDocument, SccPolicyError> {
        self.scc_policy_request(project, None)
            .await
            .map_err(|failure| context("show", project, failure))
    }

    /// Replace only the supplied explicit settings by conditionally writing the merged policy.
    ///
    /// # Errors
    ///
    /// Fails without a write for an empty edit, an invalid merge or snapshot, or a mismatched
    /// validator. Request and response failures are reported without retrying the write.
    pub async fn scc_policy_set(
        &self,
        project: &str,
        options: PolicyOptions,
        if_match: Option<&str>,
    ) -> Result<PolicyDocument, SccPolicyError> {
        self.edit_scc_policy(project, Some(options), if_match)
            .await
            .map_err(|failure| context("set", project, failure))
    }

    /// Remove all explicit overrides by conditionally writing an empty policy.
    ///
    /// # Errors
    ///
    /// Fails on an invalid snapshot, a validator mismatch, or a request or response error.
    pub async fn scc_policy_reset(
        &self,
        project: &str,
        if_match: Option<&str>,
    ) -> Result<PolicyDocument, SccPolicyError> {
        self.edit_scc_policy(project, None, if_match)
            .await
            .map_err(|failure| context("reset", project, failure))
    }

    async fn edit_scc_policy(
        &self,
        project: &str,
        edit: Option<PolicyOptions>,
        if_match: Option<&str>,
    ) -> Result<PolicyDocument, Failure> {
        let project = project
            .parse::<ProjectName>()
            .map_err(|_| Failure::Project)?;
        if if_match.is_some_and(|tag| !strong_etag(tag)) {
            return Err(Failure::IfMatch);
        }
        if edit.as_ref() == Some(&PolicyOptions::default()) {
            return Err(Failure::EmptyEdit);
        }

        let snapshot = self.scc_policy_request(project.as_str(), None).await?;
        if if_match.is_some_and(|tag| tag != snapshot.etag) {
            return Err(Failure::Conflict);
        }
        let explicit = if let Some(edit) = edit {
            let explicit = merge(snapshot.explicit, edit);
            validate(&explicit, &project)?;
            explicit
        } else {
            PolicyOptions::default()
        };
        self.scc_policy_request(project.as_str(), Some((&explicit, &snapshot.etag)))
            .await
    }

    async fn scc_policy_request(
        &self,
        project: &str,
        replacement: Option<(&PolicyOptions, &str)>,
    ) -> Result<PolicyDocument, Failure> {
        let path = ["obsr", "v1", "projects", project, "scc-policy"];
        let url = self
            .base
            .join(&path, &[])
            .map_err(|error| request_failure(error, false))?;
        let mut headers = HeaderMap::new();
        headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
        let response = if let Some((explicit, etag)) = replacement {
            headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
            headers.insert(
                IF_MATCH,
                HeaderValue::from_str(etag).map_err(|_| Failure::Etag)?,
            );
            let body = RequestBody::bytes(serde_json::to_vec(explicit).map_err(Failure::Encode)?);
            self.client
                .send_once(Method::PUT, url, &headers, &body)
                .await
        } else {
            self.client
                .send(Method::GET, url, &headers, &RequestBody::Empty, self.ui)
                .await
        }
        .map_err(|error| request_failure(error, replacement.is_some()))?;

        let result = async {
            let etag = response_etag(response.headers())?.to_owned();
            let bytes = response
                .bytes()
                .await
                .map_err(|error| request_failure(error.into(), false))?;
            let mut decoder = serde_json::Deserializer::from_slice(&bytes);
            let body: PolicyBody = object(&mut decoder).map_err(Failure::Document)?;
            decoder.end().map_err(Failure::Document)?;
            Ok(PolicyDocument {
                etag,
                revision: body.revision,
                effective_revision: body.effective_revision,
                explicit: body.explicit,
                effective: body.effective,
            })
        }
        .await;
        if replacement.is_some() {
            result.map_err(uncertain)
        } else {
            result
        }
    }
}

#[derive(Deserialize)]
struct PolicyBody {
    revision: PolicyRevision,
    effective_revision: PolicyRevision,
    #[serde(deserialize_with = "object")]
    explicit: PolicyOptions,
    #[serde(deserialize_with = "object")]
    effective: EffectivePolicy,
}

// Derived structs also accept positional arrays. A policy snapshot uses objects.
fn object<'de, D: Deserializer<'de>, T: Deserialize<'de>>(decoder: D) -> Result<T, D::Error> {
    struct Object<T>(PhantomData<T>);

    impl<'de, T: Deserialize<'de>> Visitor<'de> for Object<T> {
        type Value = T;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a JSON object")
        }

        fn visit_map<M: MapAccess<'de>>(self, map: M) -> Result<T, M::Error> {
            T::deserialize(MapAccessDeserializer::new(map))
        }
    }

    decoder.deserialize_map(Object(PhantomData))
}

fn context(operation: &'static str, project: &str, failure: Failure) -> SccPolicyError {
    SccPolicyError {
        operation,
        project: project.to_owned(),
        failure,
    }
}

fn uncertain(failure: Failure) -> Failure {
    Failure::Uncertain(Box::new(failure))
}

fn request_failure(source: ApiError, write: bool) -> Failure {
    #[derive(Deserialize)]
    struct Problem<'a> {
        code: &'a str,
    }

    let problem = source
        .http_body()
        .and_then(|body| serde_json::from_slice::<Problem<'_>>(body).ok());
    let error_code = source.error_code().or(problem.map(|problem| problem.code));
    let (message, unknown) = match &source {
        ApiError::Http { code, .. } => match *code {
            StatusCode::BAD_REQUEST => ("invalid SCC policy or project", false),
            StatusCode::UNAUTHORIZED => ("authentication required", false),
            StatusCode::FORBIDDEN => ("permission denied", false),
            StatusCode::NOT_FOUND if error_code == Some("unknown_project") => {
                ("unknown_project: project not found or not visible", false)
            }
            StatusCode::NOT_FOUND => (
                "check project visibility and whether the server supports the SCC policy endpoint",
                false,
            ),
            StatusCode::METHOD_NOT_ALLOWED | StatusCode::NOT_IMPLEMENTED => (
                "the server does not support this SCC policy operation",
                false,
            ),
            StatusCode::CONFLICT if error_code == Some("scc_capability_unavailable") => (
                "scc_capability_unavailable: the server cannot activate the requested policy",
                false,
            ),
            StatusCode::PRECONDITION_FAILED | StatusCode::PRECONDITION_REQUIRED if write => {
                return Failure::Conflict;
            }
            code => (
                "policy request failed",
                code.is_server_error() || code.is_redirection(),
            ),
        },
        ApiError::Transport(_) | ApiError::Io(_) => ("policy request failed", true),
        _ => ("policy request failed", false),
    };
    let failure = Failure::Request {
        message,
        source: Box::new(source),
    };
    if write && unknown {
        uncertain(failure)
    } else {
        failure
    }
}

fn response_etag(headers: &HeaderMap) -> Result<&str, Failure> {
    let mut tags = headers.get_all(ETAG).into_iter();
    let tag = tags
        .next()
        .and_then(|tag| tag.to_str().ok())
        .filter(|tag| strong_etag(tag))
        .ok_or(Failure::Etag)?;
    if tags.next().is_some() {
        return Err(Failure::Etag);
    }
    Ok(tag)
}

fn strong_etag(tag: &str) -> bool {
    matches!(tag.as_bytes(), [b'"', opaque @ .., b'"']
        if opaque.iter().all(|byte| matches!(byte, 0x21 | 0x23..=0x7e)))
}

fn validate(options: &PolicyOptions, project: &ProjectName) -> Result<(), PolicyError> {
    options.validate(project)?;
    if options.scope.unwrap_or_default() == Scope::Internal
        && options
            .downstream_edges
            .as_ref()
            .is_some_and(|edges| !edges.is_empty())
    {
        return Err(PolicyError::DownstreamScope);
    }
    Ok(())
}

fn merge(current: PolicyOptions, edit: PolicyOptions) -> PolicyOptions {
    PolicyOptions {
        mode: edit.mode.or(current.mode),
        max_waves: edit.max_waves.or(current.max_waves),
        on_limit: edit.on_limit.or(current.on_limit),
        equivalence: edit.equivalence.or(current.equivalence),
        scope: edit.scope.or(current.scope),
        internal_edges: edit.internal_edges.or(current.internal_edges),
        downstream_edges: edit.downstream_edges.or(current.downstream_edges),
        required_local_producers: edit
            .required_local_producers
            .or(current.required_local_producers),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Map, Value, json};

    use super::*;

    #[test]
    fn merge_replaces_only_supplied_fields_and_is_idempotent() {
        let edge = json!({
            "target": "Factory/standard/x86_64", "producer": "a",
            "binary": "a-devel", "consumer": "b"
        });
        let baseline = json!({
            "mode": "bounded", "max_waves": 16, "on_limit": "discard",
            "equivalence": "rpm-interface-v1", "scope": "internal-and-downstream",
            "internal_edges": [edge], "downstream_edges": [edge],
            "required_local_producers": [{"target": "Factory/standard/x86_64", "producer": "a"}]
        });
        let changes = [
            ("mode", json!("legacy")),
            ("max_waves", json!(1)),
            ("on_limit", json!("held")),
            ("equivalence", json!("meta")),
            ("scope", json!("internal")),
            ("internal_edges", json!([])),
            ("downstream_edges", json!([])),
            ("required_local_producers", json!([])),
        ];
        for mask in 0..(1 << changes.len()) {
            let edit_json: Map<String, Value> = changes
                .iter()
                .enumerate()
                .filter(|(index, _)| mask & (1 << index) != 0)
                .map(|(_, (key, value))| ((*key).to_owned(), value.clone()))
                .collect();
            let mut expected = baseline.as_object().unwrap().clone();
            expected.extend(edit_json.clone());
            let edit: PolicyOptions = serde_json::from_value(Value::Object(edit_json)).unwrap();
            let current = serde_json::from_value(baseline.clone()).unwrap();
            let merged = merge(current, edit.clone());
            assert_eq!(serde_json::to_value(&merged).unwrap(), json!(expected));
            assert_eq!(merge(merged.clone(), edit), merged);
        }
    }

    #[test]
    fn explicit_defaults_and_empty_lists_do_not_infer_other_fields() {
        let supplied = json!({"mode": "legacy", "downstream_edges": []});
        let edit = serde_json::from_value(supplied.clone()).unwrap();
        let merged = merge(PolicyOptions::default(), edit);
        assert_eq!(serde_json::to_value(merged).unwrap(), supplied);
    }

    #[test]
    fn validates_server_scope_rule_and_exact_project_selectors() {
        let project = "Factory".parse().unwrap();
        for (target, scope, expected) in [
            (
                "Factory/standard/x86_64",
                "internal",
                Err(PolicyError::DownstreamScope),
            ),
            (
                "Other/standard/x86_64",
                "internal-and-downstream",
                Err(PolicyError::ForeignProject),
            ),
            (
                "Factory/*/x86_64",
                "internal-and-downstream",
                Err(PolicyError::InexactSelector),
            ),
            ("Factory/standard/x86_64", "internal-and-downstream", Ok(())),
        ] {
            let options = serde_json::from_value(json!({
                "scope": scope,
                "downstream_edges": [
                    {"target": target, "producer": "a", "binary": "a", "consumer": "b"}
                ]
            }))
            .unwrap();
            assert_eq!(validate(&options, &project), expected);
        }
    }

    #[test]
    fn rejects_snapshots_that_cannot_be_safely_replaced() {
        for explicit in [
            json!([]),
            json!({"new_override": true}),
            json!({"mode": "new-mode"}),
        ] {
            let body = json!({
                "revision": 1, "effective_revision": 1, "explicit": explicit,
                "effective": EffectivePolicy::default()
            })
            .to_string();
            assert!(
                object::<_, PolicyBody>(&mut serde_json::Deserializer::from_str(&body)).is_err()
            );
        }
    }

    #[test]
    fn requires_one_strong_validator_without_normalizing_it() {
        let mut headers = HeaderMap::new();
        assert!(response_etag(&headers).is_err());
        for tag in ["*", "42", "W/\"42\"", "\"a\", \"b\"", "\"a b\""] {
            headers.insert(ETAG, HeaderValue::from_static(tag));
            assert!(response_etag(&headers).is_err(), "{tag}");
        }
        headers.insert(ETAG, HeaderValue::from_static("\"arbitrary,opaque-tag\""));
        assert_eq!(response_etag(&headers).unwrap(), "\"arbitrary,opaque-tag\"");
        headers.append(ETAG, HeaderValue::from_static("\"second\""));
        assert!(response_etag(&headers).is_err());
    }
}
