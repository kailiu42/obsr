//! In-memory credentials and allowlisted evidence for operation-token scenarios.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::str;

use anyhow::{Context, Result, bail, ensure};
use md5::{Digest, Md5};
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderValue};
use reqwest::{Method, RequestBuilder, Url};
use roxmltree::{Document, Node};
use serde::{Deserialize, Serialize};

use crate::checksum::lowercase_hex;
use crate::http::Response;
use crate::scenario::{self, Body, Scenario};
use crate::schema::Validator;

pub(crate) const ERROR_CODE: &str = "x-opensuse-errorcode";
const ORACLE_OPT_IN: &str = "OBSR_COMPAT_TOKEN_ORACLE";
const CODES: &[&str] = &[
    "ok",
    "bad_request",
    "forbidden",
    "invalid_token",
    "invalid_token_type",
    "missing_parameter",
    "missing_parameter_error",
    "no_release_target_found",
    "non_existent_repository",
    "not_enabled_token",
    "not_found",
    "permission_denied",
    "release_source_not_built",
    "service_failed",
    "service_not_found",
    "token_type_mismatch",
    "unknown",
    "unknown_package",
    "unknown_project",
    "unknown_repository",
    "uncaught_exception",
];

/// An operation on a single disposable token owned by the scenario.
#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "action", rename_all = "kebab-case", deny_unknown_fields)]
pub(crate) enum Step {
    Cleanup,
    Create,
    List {
        state: ListState,
    },
    Update {
        enabled: bool,
    },
    Revoke,
    Trigger {
        #[serde(default)]
        header: TriggerHeader,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum ListState {
    Fresh,
    Triggered,
    Disabled,
    Absent,
}

impl ListState {
    fn evidence(self, oracle: bool) -> &'static str {
        match (self, oracle) {
            (Self::Fresh, true) => "<token-list state=\"fresh\" credential=\"plaintext\"/>",
            (Self::Triggered, true) => "<token-list state=\"triggered\" credential=\"plaintext\"/>",
            (Self::Disabled, true) => "<token-list state=\"disabled\" credential=\"plaintext\"/>",
            (Self::Fresh, false) => "<token-list state=\"fresh\" credential=\"masked\"/>",
            (Self::Triggered, false) => "<token-list state=\"triggered\" credential=\"masked\"/>",
            (Self::Disabled, false) => "<token-list state=\"disabled\" credential=\"masked\"/>",
            (Self::Absent, _) => "<token-list state=\"absent\"/>",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum TriggerHeader {
    #[default]
    Authorization,
    Gitlab,
}

struct Credential {
    id: u64,
    secret: String,
    kind: &'static str,
    binding: Option<(String, String)>,
}

/// Private per-run state; neither credentials nor IDs are template variables.
pub(crate) struct Session<'a> {
    scope: Option<&'a str>,
    oracle: bool,
    validator: &'a Validator,
    credential: Option<Credential>,
}

impl<'a> Session<'a> {
    pub(crate) fn new(scope: Option<&'a str>, oracle: bool, validator: &'a Validator) -> Self {
        Self {
            scope,
            oracle,
            validator,
            credential: None,
        }
    }

    pub(crate) fn check_disposable_target(&self, loopback: bool) -> Result<()> {
        ensure!(
            env::var(ORACLE_OPT_IN).as_deref() == Ok("1"),
            "token steps require isolated targets with logging disabled ({ORACLE_OPT_IN}=1)"
        );
        ensure!(
            !self.oracle || loopback,
            "upstream token steps require a loopback oracle target"
        );
        Ok(())
    }

    pub(crate) fn created_id(&self) -> Option<u64> {
        self.credential.as_ref().map(|credential| credential.id)
    }

    pub(crate) fn clear(&mut self) {
        self.credential = None;
    }

    pub(crate) fn request_url(&self, operation: &Step, mut url: Url) -> Result<Url> {
        match operation {
            Step::Create => {
                url.query_pairs_mut().append_pair(
                    "description",
                    self.scope.context("token step has no cleanup scope")?,
                );
                Ok(url)
            }
            Step::Update { .. } | Step::Revoke => {
                id_url(url, self.created_id().context("token was not created")?)
            }
            _ => Ok(url),
        }
    }

    pub(crate) fn authenticate_trigger(
        &self,
        request: RequestBuilder,
        header: TriggerHeader,
    ) -> Result<RequestBuilder> {
        let credential = self.credential.as_ref().context("token was not created")?;
        let (name, value) = match header {
            TriggerHeader::Authorization => (
                AUTHORIZATION,
                HeaderValue::from_str(&format!("Token {}", credential.secret)),
            ),
            TriggerHeader::Gitlab => (
                reqwest::header::HeaderName::from_static("x-gitlab-token"),
                HeaderValue::from_str(&credential.secret),
            ),
        };
        let mut value = value.map_err(|_| anyhow::anyhow!("invalid trigger credential header"))?;
        value.set_sensitive(true);
        Ok(request.header(name, value))
    }

    pub(crate) fn assert_response(
        &mut self,
        operation: &Step,
        request: &Url,
        wire: Wire,
    ) -> Result<Response> {
        if let Step::List { state } = operation
            && wire.status == 200
        {
            self.assert_list(&wire, *state)?;
            return Ok(evidence(
                200,
                wire.media,
                None,
                state.evidence(self.oracle).as_bytes(),
            ));
        }
        let creating = matches!(operation, Step::Create) && wire.status == 200;
        let schema = if creating {
            "compat/token-create.rng"
        } else {
            "status.rng"
        };
        self.validator.validate_sensitive(schema, &wire.body)?;
        let doc = parse(&wire.body)?;
        let code = wire.status_code(doc.root_element())?;
        if creating {
            let (id, secret) = create_values(doc.root_element())?;
            let mut kind = "runservice";
            let mut project = None;
            let mut package = None;
            for (key, value) in request.query_pairs() {
                match key.as_ref() {
                    "operation" => {
                        kind = match value.as_ref() {
                            "rebuild" => "rebuild",
                            "release" => "release",
                            "runservice" => "runservice",
                            _ => bail!("unrecognized token operation succeeded"),
                        };
                    }
                    "project" => project = Some(value.into_owned()),
                    "package" => package = Some(value.into_owned()),
                    _ => {}
                }
            }
            self.credential = Some(Credential {
                id,
                secret: secret.to_owned(),
                kind,
                binding: project.zip(package),
            });
        }
        Ok(status_evidence(wire.status, wire.media, code))
    }

    fn list<'doc>(&self, wire: &'doc Wire) -> Result<Document<'doc>> {
        ensure!(
            wire.status == 200 && wire.error.is_none(),
            "could not read token directory"
        );
        self.validator
            .validate_sensitive("tokenlist.rng", &wire.body)?;
        let doc = parse(&wire.body)?;
        let root = doc.root_element();
        let count = root
            .attribute("count")
            .and_then(|v| v.parse::<usize>().ok());
        let mut ids = BTreeSet::new();
        for entry in root.children().filter(Node::is_element) {
            if !self.oracle {
                ensure!(
                    entry.attribute("string") == Some("********"),
                    "candidate token directory did not mask the credential"
                );
            }
            ensure!(
                ids.insert(token_id(entry.attribute("id"))?),
                "token directory contains duplicate IDs"
            );
        }
        ensure!(count == Some(ids.len()), "token directory count mismatch");
        Ok(doc)
    }

    fn scoped<'doc, 'input>(
        &self,
        document: &'doc Document<'input>,
    ) -> Result<impl Iterator<Item = Node<'doc, 'input>> + use<'a, 'doc, 'input>> {
        let scope = self.scope.context("token step has no cleanup scope")?;
        Ok(document
            .root_element()
            .children()
            .filter(move |entry| entry.attribute("description") == Some(scope)))
    }

    pub(crate) fn cleanup_deleted(&self, wire: Wire) -> bool {
        self.validator
            .validate_sensitive("status.rng", &wire.body)
            .and_then(|()| parse(&wire.body))
            .and_then(|doc| wire.status_code(doc.root_element()))
            .is_ok_and(|code| {
                matches!((wire.status, code), (200, "ok") | (404, "not_found"))
                    || (!self.oracle && (wire.status, code) == (403, "invalid_token"))
            })
    }

    pub(crate) fn cleanup_ids(&self, wire: Wire) -> Result<BTreeSet<u64>> {
        let list = self.list(&wire)?;
        self.scoped(&list)?
            .map(|entry| token_id(entry.attribute("id")))
            .collect()
    }

    fn assert_list(&self, wire: &Wire, state: ListState) -> Result<()> {
        let doc = self.list(wire)?;
        let mut entries = self.scoped(&doc)?;
        if state == ListState::Absent {
            ensure!(
                entries.next().is_none(),
                "revoked token still appears in list"
            );
            return Ok(());
        }
        let credential = self.credential.as_ref().context("token was not created")?;
        let entry = entries.next().context("created token is not in the list")?;
        ensure!(
            entries.next().is_none() && token_id(entry.attribute("id"))? == credential.id,
            "token directory did not uniquely identify the created token"
        );
        if self.oracle {
            ensure!(
                entry.attribute("string") == Some(credential.secret.as_str()),
                "oracle list did not return the created credential"
            );
        }
        ensure!(
            entry.attribute("kind") == Some(credential.kind),
            "token kind did not match create request"
        );
        let binding = entry.attribute("project").zip(entry.attribute("package"));
        ensure!(
            binding
                == credential
                    .binding
                    .as_ref()
                    .map(|(p, k)| (p.as_str(), k.as_str())),
            "token binding did not match create request"
        );
        let enabled = match entry.attribute("enabled") {
            Some("true" | "1") => true,
            Some("false" | "0") => false,
            _ => bail!("invalid token enabled state"),
        };
        ensure!(
            enabled == (state != ListState::Disabled),
            "unexpected token enabled state"
        );
        let triggered = entry
            .attribute("triggered_at")
            .is_some_and(|v| !v.trim().is_empty());
        ensure!(
            triggered == (state != ListState::Fresh),
            "unexpected token trigger timestamp presence"
        );
        Ok(())
    }
}

/// Raw token network data. No serialization, debug formatting or raw response digest.
pub(crate) struct Wire {
    status: u16,
    media: &'static str,
    error: Option<&'static str>,
    body: Vec<u8>,
}

impl Wire {
    pub(crate) fn new(status: u16, headers: &HeaderMap, body: Vec<u8>) -> Result<Self> {
        let mut types = headers.get_all(CONTENT_TYPE).iter();
        let media = types.next().and_then(|header| {
            let raw = header.to_str().ok()?.split(';').next()?.trim();
            ["application/xml", "text/xml"]
                .into_iter()
                .find(|allowed| raw.eq_ignore_ascii_case(allowed))
        });
        let media = media.context("token response is not XML")?;
        ensure!(
            types.next().is_none(),
            "duplicated token response media type"
        );
        let mut errors = headers.get_all(ERROR_CODE).iter();
        let error = errors
            .next()
            .map(|v| known_code(v.as_bytes()).context("unrecognized token response error header"))
            .transpose()?;
        ensure!(
            errors.next().is_none(),
            "duplicated token response error header"
        );
        Ok(Self {
            status,
            media,
            error,
            body,
        })
    }

    fn status_code(&self, root: Node<'_, '_>) -> Result<&'static str> {
        ensure!(root.has_tag_name("status"), "expected token XML status");
        let code = root
            .attribute("code")
            .and_then(|code| known_code(code.as_bytes()))
            .context("unrecognized token XML status code")?;
        ensure!(
            (self.status == 200 && code == "ok" && self.error.is_none())
                || (self.status >= 400 && code != "ok" && self.error == Some(code)),
            "token HTTP status, XML code and error header disagree"
        );
        Ok(code)
    }
}

fn known_code(value: &[u8]) -> Option<&'static str> {
    CODES.iter().copied().find(|code| code.as_bytes() == value)
}

fn parse(body: &[u8]) -> Result<Document<'_>> {
    let text = str::from_utf8(body).map_err(|_| anyhow::anyhow!("token response is not UTF-8"))?;
    Document::parse(text).map_err(|_| anyhow::anyhow!("invalid token response XML"))
}

fn create_values<'a>(status: Node<'a, '_>) -> Result<(u64, &'a str)> {
    let mut id = None;
    let mut secret = None;
    for data in status.children().filter(Node::is_element) {
        if !data.has_tag_name("data") {
            ensure!(data.has_tag_name("summary"), "invalid token creation data");
            continue;
        }
        ensure!(
            !data.children().any(|n| !n.is_text()),
            "invalid token creation data"
        );
        match data.attribute("name") {
            Some("id") if id.is_none() => id = Some(token_id(data.text())?),
            Some("token") if secret.is_none() => secret = data.text(),
            _ => bail!("invalid token creation data"),
        }
    }
    let secret = secret.context("creation response omitted token credential")?;
    ensure!(
        (16..=255).contains(&secret.len())
            && secret
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'-' | b'_')),
        "invalid created token credential"
    );
    Ok((id.context("creation response omitted token ID")?, secret))
}

fn token_id(value: Option<&str>) -> Result<u64> {
    value
        .and_then(|value| value.parse().ok())
        .filter(|id| *id != 0)
        .context("invalid token ID")
}

pub(crate) fn id_url(mut url: Url, id: u64) -> Result<Url> {
    url.path_segments_mut()
        .map_err(|()| anyhow::anyhow!("invalid token management URL"))?
        .push(&id.to_string());
    Ok(url)
}

pub(crate) fn cleanup_response() -> Response {
    status_evidence(200, "text/xml", "ok")
}

fn status_evidence(status: u16, media: &'static str, code: &'static str) -> Response {
    let xml = format!("<status code=\"{code}\"/>");
    evidence(
        status,
        media,
        (status >= 400).then_some(code),
        xml.as_bytes(),
    )
}

fn evidence(
    status: u16,
    media: &'static str,
    error: Option<&'static str>,
    body: &[u8],
) -> Response {
    let headers = error.map_or_else(BTreeMap::new, |code| {
        BTreeMap::from([(ERROR_CODE.to_owned(), vec![code.to_owned()])])
    });
    Response {
        status,
        media_type: Some(media.to_owned()),
        headers,
        md5: lowercase_hex(&Md5::digest(body)),
        size: body.len() as u64,
        body: Some(body.to_vec()),
    }
}

/// Rejects any recorded token body or metadata that could not be emitted by the assertions.
pub(crate) fn validate_recording(step: &scenario::Step, response: &Response) -> Result<()> {
    let Some(operation) = &step.token else {
        return Ok(());
    };
    let media = ["text/xml", "application/xml"]
        .into_iter()
        .find(|allowed| response.media_type.as_deref() == Some(*allowed))
        .context("token evidence has invalid media type")?;
    let body = response
        .body
        .as_deref()
        .context("token evidence has no body")?;
    let expected = if let Step::List { state } = operation
        && response.status == 200
    {
        let oracle = response.body.as_deref() == Some(state.evidence(true).as_bytes());
        evidence(200, media, None, state.evidence(oracle).as_bytes())
    } else {
        let doc = parse(body)?;
        let root = doc.root_element();
        let code = root
            .attribute("code")
            .and_then(|v| known_code(v.as_bytes()));
        let code = code.context("token evidence has invalid XML status code")?;
        ensure!(
            (response.status == 200 && code == "ok") || (response.status >= 400 && code != "ok"),
            "token evidence has inconsistent HTTP and XML status"
        );
        status_evidence(response.status, media, code)
    };
    ensure!(
        response.body == expected.body
            && response.headers == expected.headers
            && response.md5 == expected.md5
            && response.size == expected.size,
        "token evidence contains data outside its assertions"
    );
    Ok(())
}

/// The masking difference is permissible only after both wire responses passed their own checks.
pub(crate) fn masking_difference(step: &scenario::Step, left: &Response, right: &Response) -> bool {
    let Some(Step::List { state }) = step.token else {
        return false;
    };
    state != ListState::Absent
        && left.status == 200
        && right.status == 200
        && left.media_type == right.media_type
        && left.body.as_deref() == Some(state.evidence(true).as_bytes())
        && right.body.as_deref() == Some(state.evidence(false).as_bytes())
}

/// RFC v1 4A/5A observations for the API-only token fixtures.
///
/// The release fixture deliberately has no build outputs; `e2e run --p2-source` checks
/// successful release separately. Do not accept empty success or an unexpected 4xx.
pub(crate) fn candidate_error(
    scenario: &Scenario,
    step: &scenario::Step,
) -> Option<(u16, &'static str)> {
    match (scenario.id.as_str(), step.name.as_str()) {
        (
            "p2-source/token-lifecycle",
            "wrong-type-dedicated-route"
            | "different-project-parameter-ignored"
            | "revoked-token-rejected",
        ) => Some((403, "invalid_token")),
        ("p2-source/token-release", "missing-release-package-empty-success") => {
            Some((400, "missing_parameter"))
        }
        (
            "p2-source/token-release",
            "matching-manual-repository-empty-success"
            | "release-to-configured-manual-target"
            | "explicit-configured-target",
        ) => Some((409, "release_source_not_built")),
        ("p2-source/token-release", "explicit-unconfigured-target") => {
            Some((404, "no_release_target_found"))
        }
        (
            "p2-source/token-release",
            "configured-target-first-source"
            | "unconfigured-target-received-source"
            | "unselected-configured-target-unchanged"
            | "configured-target-received-second-source",
        ) => Some((404, "unknown_package")),
        _ => None,
    }
}

/// Recognizes protected routes even when their names are percent-encoded.
pub(crate) fn is_endpoint(path: &str) -> bool {
    fn digit(b: u8) -> Option<u8> {
        char::from(b).to_digit(16).map(|n| n as u8)
    }
    let raw = path.split('?').next().unwrap_or_default().as_bytes();
    let decoded;
    let mut path = raw;
    if raw.contains(&b'%') {
        let mut bytes = Vec::with_capacity(raw.len());
        let mut pos = 0;
        while pos < raw.len() {
            if let [b'%', hi, lo, ..] = &raw[pos..]
                && let Some((hi, lo)) = digit(*hi).zip(digit(*lo))
            {
                bytes.push(hi * 16 + lo);
                pos += 3;
            } else {
                bytes.push(raw[pos]);
                pos += 1;
            }
        }
        decoded = bytes;
        path = &decoded;
    }
    let mut names = path
        .split(|&byte| matches!(byte, b'/' | b'\\'))
        .filter(|part| !part.is_empty())
        .map(|part| part.split(|&byte| byte == b'.').next().unwrap_or_default());
    match names.next() {
        Some(b"trigger") => true,
        Some(b"person") => names.nth(1) == Some(b"token"),
        _ => false,
    }
}

pub(crate) fn lint_step(step: &scenario::Step, method: &Method) -> Result<()> {
    let request = &step.request;
    let Some(operation) = &step.token else {
        ensure!(
            !is_endpoint(&request.path),
            "token endpoints require an in-memory token step"
        );
        return Ok(());
    };
    ensure!(
        request.body.is_none()
            && request.body_file.is_none()
            && request.headers.is_empty()
            && !request.path.contains("{{")
            && step.capture.is_empty()
            && step.headers.is_empty()
            && step.poll().is_none()
            && step.pending.is_none()
            && !step.expect.allow_not_found
            && matches!(&step.body, Body::Xml(options) if options.mask.is_empty() && options.unordered.is_empty()),
        "token steps require literal requests and unmasked assertion bodies without capture or polling"
    );
    let (path, query) = request.path.split_once('?').unwrap_or((&request.path, ""));
    let management = path
        .strip_prefix("/person/")
        .and_then(|rest| rest.strip_suffix("/token"))
        .is_some_and(scenario::valid_component);
    let valid = match operation {
        Step::Cleanup | Step::List { .. } => {
            management && method == Method::GET && query.is_empty()
        }
        Step::Create => {
            management
                && method == Method::POST
                && !query.split('&').any(|pair| {
                    !pair.is_empty()
                        && !matches!(
                            pair.split_once('='),
                            Some(("operation" | "project" | "package", value))
                                if !value.is_empty()
                        )
                })
        }
        Step::Update { .. } => management && method == Method::PUT && query.is_empty(),
        Step::Revoke => management && method == Method::DELETE && query.is_empty(),
        Step::Trigger { .. } => {
            method == Method::POST
                && step.identity == "anonymous"
                && matches!(
                    path,
                    "/trigger" | "/trigger/rebuild" | "/trigger/runservice" | "/trigger/release"
                )
        }
    };
    ensure!(valid, "invalid request for token operation");
    Ok(())
}

pub(crate) fn lint_scenario(scenario: &Scenario) -> Result<()> {
    let all = || {
        scenario
            .setup
            .iter()
            .chain(&scenario.steps)
            .chain(&scenario.teardown)
    };
    let Some(scope) = &scenario.token_scope else {
        ensure!(
            all().all(|step| step.token.is_none()),
            "token scenario must specify token_scope"
        );
        return Ok(());
    };
    ensure!(
        scope == &scenario.id.replace('/', "-")
            && scope.starts_with("p2-source-token-")
            && scope.len() <= 64
            && scenario.pending.is_none()
            && scenario.unrecorded.is_none(),
        "token cleanup scope must be unique to the recorded scenario"
    );
    let pre = scenario
        .setup
        .first()
        .context("token scenario needs initial cleanup")?;
    let post = scenario
        .teardown
        .first()
        .context("token scenario needs final cleanup")?;
    ensure!(
        matches!(pre.token, Some(Step::Cleanup)) && matches!(post.token, Some(Step::Cleanup)),
        "token cleanup must run before project setup and teardown"
    );
    let mut creates = 0;
    for step in all() {
        let Some(operation) = &step.token else {
            continue;
        };
        if !matches!(operation, Step::Trigger { .. }) {
            let base = step.request.path.split('?').next();
            ensure!(
                base == Some(pre.request.path.as_str()) && step.identity == pre.identity,
                "all token management steps must use the cleanup owner"
            );
        }
        if matches!(operation, Step::Create) {
            creates += 1;
        }
    }
    ensure!(creates == 1, "token scenario must create exactly one token");
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    const SECRET: &str = "SentinelCredential3Y4X5Q6";
    const SCOPE: &str = "p2-source-token-test";

    fn validator() -> Result<Validator> {
        Validator::load(Path::new(env!("CARGO_MANIFEST_DIR")))
    }

    fn xml(body: String) -> Result<Wire> {
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/xml"));
        Wire::new(200, &headers, body.into_bytes())
    }

    fn create(session: &mut Session<'_>) -> Result<Response> {
        let url = Url::parse(
            "http://localhost/person/alice/token?operation=rebuild&project=Test&package=pkg",
        )?;
        let wire = xml(format!(
            "<status code=\"ok\"><summary>Ok</summary><data name=\"token\">{SECRET}</data>\
             <data name=\"id\">17</data></status>"
        ))?;
        session.assert_response(&Step::Create, &url, wire)
    }

    fn list(entry: &str) -> String {
        format!(
            "<directory count=\"1\"><entry id=\"17\" string=\"{SECRET}\" kind=\"rebuild\" \
             description=\"{SCOPE}\" project=\"Test\" package=\"pkg\" triggered_at=\"\" \
             enabled=\"true\" {entry}/></directory>"
        )
    }

    #[test]
    fn successful_create_and_list_return_only_assertions() -> Result<()> {
        let validator = validator()?;
        let mut session = Session::new(Some(SCOPE), true, &validator);
        let created = create(&mut session)?;
        assert_eq!(
            created.body.as_deref(),
            Some(b"<status code=\"ok\"/>".as_slice())
        );
        let url = Url::parse("http://localhost/person/alice/token")?;
        let listed = session.assert_response(
            &Step::List {
                state: ListState::Fresh,
            },
            &url,
            xml(list(""))?,
        )?;
        assert_eq!(
            listed.body.as_deref(),
            Some(ListState::Fresh.evidence(true).as_bytes())
        );
        assert_eq!(
            listed.md5,
            lowercase_hex(&Md5::digest(ListState::Fresh.evidence(true)))
        );
        assert!(!serde_json::to_string(&listed)?.contains(SECRET));
        assert_eq!(session.created_id(), Some(17));
        Ok(())
    }

    #[test]
    fn candidate_list_asserts_the_mask_without_disclosing_plaintext_on_failure() -> Result<()> {
        let validator = validator()?;
        let url = Url::parse("http://localhost/person/alice/token")?;
        let mut candidate = Session::new(Some(SCOPE), false, &validator);
        create(&mut candidate)?;
        let operation = Step::List {
            state: ListState::Fresh,
        };
        let rejected = candidate
            .assert_response(&operation, &url, xml(list(""))?)
            .err()
            .context("candidate accepted plaintext list")?;
        assert!(!format!("{rejected:#}").contains(SECRET));

        let accepted = candidate.assert_response(
            &operation,
            &url,
            xml(list("").replace(SECRET, "********"))?,
        )?;
        assert_eq!(
            accepted.body.as_deref(),
            Some(ListState::Fresh.evidence(false).as_bytes())
        );
        assert!(!serde_json::to_string(&accepted)?.contains(SECRET));
        Ok(())
    }

    #[test]
    fn malformed_xml_or_schema_invalid_list_does_not_disclose_credentials() -> Result<()> {
        let validator = validator()?;
        let mut session = Session::new(Some(SCOPE), true, &validator);
        let url = Url::parse("http://localhost/person/alice/token")?;
        for body in [
            format!("<status code=\"ok\">{SECRET}<"),
            format!("<!DOCTYPE directory [<!ENTITY secret \"{SECRET}\">]><directory/>"),
            list(&format!("unexpected=\"{SECRET}\"")),
        ] {
            let error = session
                .assert_response(
                    &Step::List {
                        state: ListState::Fresh,
                    },
                    &url,
                    xml(body)?,
                )
                .err()
                .context("bad token list was accepted")?;
            assert!(!format!("{error:#}").contains(SECRET));
        }
        Ok(())
    }

    #[test]
    fn cleanup_selects_only_its_scope_even_without_creation_state() -> Result<()> {
        let validator = validator()?;
        let session = Session::new(Some(SCOPE), true, &validator);
        let list = format!(
            "<directory count=\"2\">\
             <entry id=\"26\" string=\"{SECRET}\" kind=\"runservice\" enabled=\"true\" triggered_at=\"\" description=\"unrelated\"/>\
             <entry id=\"17\" string=\"{SECRET}\" kind=\"rebuild\" enabled=\"true\" triggered_at=\"\" description=\"{SCOPE}\"/>\
             </directory>"
        );
        assert_eq!(session.cleanup_ids(xml(list)?)?, BTreeSet::from([17]));
        Ok(())
    }

    #[test]
    fn recomputing_recorded_digest_cannot_hide_a_secret_or_same_status_wrong_header() -> Result<()>
    {
        let step: scenario::Step = toml::from_str(
            r#"
            kind = "http"
            name = "revoke"
            identity = "alice"
            request = { method = "DELETE", path = "/person/alice/token" }
            body = { kind = "xml" }
            token = { action = "revoke" }
            "#,
        )?;
        let body = format!("<status code=\"ok\"><summary>{SECRET}</summary></status>");
        let contaminated = evidence(200, "text/xml", None, body.as_bytes());
        let error = validate_recording(&step, &contaminated)
            .err()
            .context("recorded credentials were accepted")?;
        assert!(!format!("{error:#}").contains(SECRET));

        let mut mismatched = status_evidence(403, "text/xml", "not_enabled_token");
        mismatched
            .headers
            .insert(ERROR_CODE.to_owned(), vec!["invalid_token".to_owned()]);
        assert!(validate_recording(&step, &mismatched).is_err());
        Ok(())
    }

    #[test]
    fn ordinary_endpoints_cannot_alias_token_routes() {
        for path in [
            "/%74rigger/runservice",
            "/person/alice/%74oken.xml",
            "/person%2falice/token/17",
        ] {
            assert!(is_endpoint(path), "{path}");
        }
        assert!(!is_endpoint("/source/sandbox/trigger"));
        assert!(!is_endpoint("/person/trigger"));
    }
}
