//! Ordinary OBS API endpoints for Yocto.

use std::collections::HashSet;

use obsr_model::xml::ApiStatus;
use obsr_model::xml::status::StatusItem;
use quick_xml::{Reader, events::Event};
use reqwest::{Method, Response, StatusCode, header};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::api::{ApiError, QueryValue, RequestBody};

use super::Remote;

/// A request or response failure safe to display on a terminal.
#[derive(Debug, thiserror::Error)]
pub enum YoctoError {
    #[error("{0}")]
    Api(String),
    #[error("invalid Yocto API response (expected {0})")]
    InvalidResponse(&'static str),
}

impl From<ApiError> for YoctoError {
    fn from(error: ApiError) -> Self {
        let mut message = error.to_string();
        clean(&mut message, false);
        for detail in [error.error_code(), error.summary()].into_iter().flatten() {
            let mut detail = detail.to_owned();
            clean(&mut detail, false);
            if !detail.is_empty() {
                message.push_str(": ");
                message.push_str(&detail);
            }
        }
        Self::Api(message)
    }
}

/// Remove terminal controls, including C1 controls and carriage returns.
/// Keep line feeds and tabs only in explicitly multiline output.
pub fn clean(text: &mut String, multiline: bool) {
    text.retain(|c| {
        (multiline && matches!(c, '\n' | '\t'))
            || (!c.is_control() && !matches!(c, '\u{fffe}' | '\u{ffff}'))
    });
}

fn clean_optional(value: &mut Option<String>) {
    if let Some(value) = value {
        clean(value, false);
    }
}

/// A configuration snapshot. Keep the unmodified body for editing and comparison.
#[derive(PartialEq, Eq)]
pub struct Config {
    pub body: Vec<u8>,
    pub etag: Option<header::HeaderValue>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename = "history")]
pub struct History {
    #[serde(rename = "@next_before", skip_serializing_if = "Option::is_none")]
    pub next_before: Option<i64>,
    #[serde(rename = "revision", default)]
    pub revisions: Vec<Revision>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct Revision {
    #[serde(rename = "@rev")]
    pub rev: i64,
    #[serde(rename = "@sha256")]
    pub sha256: String,
    pub time: i64,
    pub user: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
}

/// Optional filters for both triggering and observing a plan.
#[derive(Clone, Copy, Default)]
pub struct Selection<'a> {
    pub repository: Option<&'a str>,
    pub arch: Option<&'a str>,
}

impl<'a> Selection<'a> {
    fn query(self) -> impl Iterator<Item = Parameter<'a>> {
        [("repository", self.repository), ("arch", self.arch)]
            .into_iter()
            .filter_map(|(key, value)| value.map(|value| (key, QueryValue::Text(value))))
    }
}

type Parameter<'a> = (&'static str, QueryValue<'a>);

/// A target generation returned by the trigger, not the moving requested generation.
#[derive(Debug, Serialize)]
pub struct RequestedPlan {
    #[serde(rename = "@repository")]
    pub repository: String,
    #[serde(rename = "@arch")]
    pub arch: String,
    #[serde(rename = "@generation")]
    pub generation: i64,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PlanPhase {
    Idle,
    Resolving,
    Planning,
    Failed,
}

#[derive(Debug, Deserialize)]
pub struct PlanTarget {
    #[serde(rename = "@repository")]
    pub repository: String,
    #[serde(rename = "@arch")]
    pub arch: String,
    #[serde(rename = "@installed")]
    pub installed: Option<i64>,
    #[serde(rename = "@phase")]
    pub phase: PlanPhase,
}

#[derive(Deserialize)]
struct PlanStatus {
    #[serde(rename = "target", default)]
    targets: Vec<PlanTarget>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum SyncStatus {
    Pending,
    Running,
    Idle,
    Failed { code: Option<String> },
}

#[derive(Deserialize)]
struct SyncReply {
    #[serde(rename = "@state")]
    state: String,
    #[serde(rename = "@code")]
    code: Option<String>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename = "why")]
pub struct Why {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub direct: Vec<DirectCause>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub root: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
    pub appends: Appends,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct DirectCause {
    #[serde(rename = "@kind")]
    pub kind: String,
    #[serde(rename = "@name", skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(rename = "@layer", skip_serializing_if = "Option::is_none")]
    pub layer: Option<String>,
    #[serde(rename = "@path", skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(rename = "@unit", skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct Appends {
    #[serde(rename = "append", default, skip_serializing_if = "Vec::is_empty")]
    pub items: Vec<Append>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct Append {
    #[serde(rename = "@layer")]
    pub layer: String,
    #[serde(rename = "@path")]
    pub path: String,
    #[serde(rename = "@commit")]
    pub commit: String,
}

impl Remote<'_> {
    /// A missing latest configuration is distinct from an absent or hidden project.
    pub async fn yocto_config(
        &self,
        project: &str,
        rev: Option<i64>,
    ) -> Result<Option<Config>, YoctoError> {
        let query = rev.map(|rev| [("rev", QueryValue::Number(rev))]);
        let response = self
            .send(
                Method::GET,
                &["source", project, "_yocto"],
                query.as_ref().map_or(&[], |query| &query[..]),
                RequestBody::Empty,
            )
            .await;
        let response = match response {
            Err(ApiError::Http {
                code: StatusCode::NOT_FOUND,
                error_code,
                status,
                ..
            }) if rev.is_none()
                && error_code
                    .as_deref()
                    .or_else(|| status.as_ref().map(|xml| xml.code.as_str()))
                    == Some("unknown_yocto_config") =>
            {
                return Ok(None);
            }
            response => response?,
        };
        let etag = response.headers().get(header::ETAG).cloned();
        let body = response.bytes().await.map_err(ApiError::from)?.to_vec();
        Ok(Some(Config { body, etag }))
    }

    pub async fn yocto_put(
        &self,
        project: &str,
        comment: Option<&str>,
        body: Vec<u8>,
    ) -> Result<(), YoctoError> {
        let query = comment.map(|comment| [("comment", QueryValue::Text(comment))]);
        let response = self
            .send(
                Method::PUT,
                &["source", project, "_yocto"],
                query.as_ref().map_or(&[], |query| &query[..]),
                RequestBody::bytes(body),
            )
            .await?;
        receipt(response).await?;
        Ok(())
    }

    pub async fn yocto_history(
        &self,
        project: &str,
        before: Option<i64>,
        limit: Option<u16>,
    ) -> Result<History, YoctoError> {
        let query: Vec<_> = [("before", before), ("limit", limit.map(i64::from))]
            .into_iter()
            .filter_map(|(key, number)| number.map(|n| (key, QueryValue::Number(n))))
            .collect();
        let response = self
            .send(
                Method::GET,
                &["source", project, "_yocto", "history"],
                &query,
                RequestBody::Empty,
            )
            .await?;
        let mut history: History = document(response, "history").await?;
        for revision in &mut history.revisions {
            clean(&mut revision.sha256, false);
            clean(&mut revision.user, false);
            clean_optional(&mut revision.comment);
        }
        Ok(history)
    }

    pub async fn yocto_sync(&self, project: &str) -> Result<(), YoctoError> {
        receipt(
            self.yocto_trigger(project, "sync", Selection::default())
                .await?,
        )
        .await?;
        Ok(())
    }

    pub async fn yocto_sync_status(&self, project: &str) -> Result<SyncStatus, YoctoError> {
        let response = self
            .send(
                Method::GET,
                &["source", project, "_yocto", "sync"],
                &[],
                RequestBody::Empty,
            )
            .await?;
        if response.status() != StatusCode::OK {
            return Err(YoctoError::InvalidResponse("HTTP 200 sync status"));
        }
        let mut reply: SyncReply = document(response, "sync").await?;
        match reply.state.as_str() {
            "pending" => Ok(SyncStatus::Pending),
            "running" => Ok(SyncStatus::Running),
            "idle" => Ok(SyncStatus::Idle),
            "failed" => {
                clean_optional(&mut reply.code);
                Ok(SyncStatus::Failed { code: reply.code })
            }
            _ => Err(YoctoError::InvalidResponse("known sync state")),
        }
    }

    pub async fn yocto_plan(
        &self,
        project: &str,
        selection: Selection<'_>,
    ) -> Result<Vec<RequestedPlan>, YoctoError> {
        let status = receipt(self.yocto_trigger(project, "plan", selection).await?).await?;
        parse_plan_receipt(status, selection)
    }

    pub async fn yocto_plan_status(
        &self,
        project: &str,
        selection: Selection<'_>,
    ) -> Result<Vec<PlanTarget>, YoctoError> {
        let query: Vec<_> = selection.query().collect();
        let response = self
            .send(
                Method::GET,
                &["source", project, "_yocto", "plan"],
                &query,
                RequestBody::Empty,
            )
            .await?;
        let status: PlanStatus = document(response, "yoctoplans").await?;
        unique_targets(
            status
                .targets
                .iter()
                .map(|row| (row.repository.as_str(), row.arch.as_str())),
        )?;
        Ok(status.targets)
    }

    async fn yocto_trigger(
        &self,
        project: &str,
        command: &str,
        selection: Selection<'_>,
    ) -> Result<Response, YoctoError> {
        let query: Vec<_> = std::iter::once(("cmd", QueryValue::Text(command)))
            .chain(selection.query())
            .collect();
        Ok(self
            .send(
                Method::POST,
                &["source", project, "_yocto"],
                &query,
                RequestBody::Empty,
            )
            .await?)
    }

    pub async fn yocto_why(
        &self,
        project: &str,
        repository: &str,
        arch: &str,
        package: &str,
    ) -> Result<Why, YoctoError> {
        let response = self
            .yocto_attribution(project, repository, arch, package, None)
            .await?;
        let mut why: Why = document(response, "why").await?;
        clean_optional(&mut why.root);
        clean_optional(&mut why.origin);
        for cause in &mut why.direct {
            clean(&mut cause.kind, false);
            for field in [
                &mut cause.name,
                &mut cause.layer,
                &mut cause.path,
                &mut cause.unit,
            ] {
                clean_optional(field);
            }
        }
        for append in &mut why.appends.items {
            clean(&mut append.layer, false);
            clean(&mut append.path, false);
            clean(&mut append.commit, false);
        }
        Ok(why)
    }

    pub async fn yocto_sigdiff(
        &self,
        project: &str,
        repository: &str,
        arch: &str,
        package: &str,
        task: &str,
    ) -> Result<String, YoctoError> {
        let response = self
            .yocto_attribution(project, repository, arch, package, Some(task))
            .await?;
        let mut diff = utf8_body(response).await?;
        clean(&mut diff, true);
        Ok(diff)
    }

    async fn yocto_attribution(
        &self,
        project: &str,
        repository: &str,
        arch: &str,
        package: &str,
        task: Option<&str>,
    ) -> Result<Response, YoctoError> {
        let query = [
            ("repository", QueryValue::Text(repository)),
            ("arch", QueryValue::Text(arch)),
            ("package", QueryValue::Text(package)),
            ("task", QueryValue::Text(task.unwrap_or_default())),
        ];
        let len = if task.is_some() { 4 } else { 3 };
        Ok(self
            .send(
                Method::GET,
                &["source", project, "_yocto", "why"],
                &query[..len],
                RequestBody::Empty,
            )
            .await?)
    }
}

fn parse_plan_receipt(
    status: ApiStatus,
    selection: Selection<'_>,
) -> Result<Vec<RequestedPlan>, YoctoError> {
    let invalid = || YoctoError::InvalidResponse("plan generations");
    let mut targets = Vec::new();
    for item in status.items {
        let StatusItem::Data(data) = item else {
            continue;
        };
        let (repository, arch) = data.name.split_once('/').ok_or_else(invalid)?;
        if arch.contains('/')
            || selection
                .repository
                .is_some_and(|value| value != repository)
            || selection.arch.is_some_and(|value| value != arch)
        {
            return Err(invalid());
        }
        let generation = data
            .value
            .parse::<i64>()
            .ok()
            .filter(|n| *n > 0)
            .ok_or_else(invalid)?;
        targets.push(RequestedPlan {
            repository: repository.into(),
            arch: arch.into(),
            generation,
        });
    }
    if targets.is_empty() {
        return Err(invalid());
    }
    unique_targets(
        targets
            .iter()
            .map(|row| (row.repository.as_str(), row.arch.as_str())),
    )?;
    Ok(targets)
}

fn unique_targets<'a>(targets: impl Iterator<Item = (&'a str, &'a str)>) -> Result<(), YoctoError> {
    let mut seen = HashSet::new();
    for (repository, arch) in targets {
        if [repository, arch].iter().any(|value| {
            value.is_empty()
                || value
                    .chars()
                    .any(|c| c.is_control() || matches!(c, '\u{fffe}' | '\u{ffff}'))
        }) || !seen.insert((repository, arch))
        {
            return Err(YoctoError::InvalidResponse(
                "distinct repository/architecture targets",
            ));
        }
    }
    Ok(())
}

async fn receipt(response: Response) -> Result<ApiStatus, YoctoError> {
    let status: ApiStatus = document(response, "status").await?;
    if status.code != "ok" {
        let mut code = status.code;
        clean(&mut code, false);
        return Err(YoctoError::Api(format!("Yocto request rejected: {code}")));
    }
    Ok(status)
}

async fn utf8_body(response: Response) -> Result<String, YoctoError> {
    let bytes = response.bytes().await.map_err(ApiError::from)?;
    let text = str::from_utf8(&bytes).map_err(|_| YoctoError::InvalidResponse("UTF-8"))?;
    Ok(text.to_owned())
}

async fn document<T: DeserializeOwned>(
    response: Response,
    root: &'static str,
) -> Result<T, YoctoError> {
    let bytes = response.bytes().await.map_err(ApiError::from)?;
    let invalid = || YoctoError::InvalidResponse(root);
    let text = str::from_utf8(&bytes).map_err(|_| invalid())?;
    decode(text, root).ok_or_else(invalid)
}

fn decode<T: DeserializeOwned>(text: &str, root: &str) -> Option<T> {
    // Serde alone accepts an unexpected root or a second document.
    let mut reader = Reader::from_str(text);
    let mut started = false;
    let mut depth = 0usize;
    loop {
        let event = reader.read_event().ok()?;
        let opens = matches!(event, Event::Start(_));
        match event {
            Event::Start(tag) | Event::Empty(tag) => {
                if depth == 0 {
                    if started || tag.name().as_ref() != root {
                        return None;
                    }
                    started = true;
                }
                depth += usize::from(opens);
            }
            Event::End(_) => depth = depth.checked_sub(1)?,
            Event::Eof if depth == 0 && started => break,
            Event::Eof | Event::DocType(_) => return None,
            Event::Text(text) if depth == 0 && !text.trim().is_empty() => return None,
            Event::CData(_) | Event::GeneralRef(_) if depth == 0 => return None,
            _ => {}
        }
    }
    obsr_model::xml::from_str(text).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn yocto_rejects_wrong_root_trailing_document_and_unknown_phase() {
        for text in [
            "<wrong/>",
            "<yoctoplans/><yoctoplans/>",
            "<yoctoplans><target repository=\"r\" arch=\"a\" phase=\"unknown\"/></yoctoplans>",
            "<yoctoplans>",
        ] {
            assert!(decode::<PlanStatus>(text, "yoctoplans").is_none(), "{text}");
        }
    }

    #[test]
    fn yocto_receipt_requires_unique_positive_generations() {
        for data in [
            "",
            "<data name=\"r/a\">0</data>",
            "<data name=\"r/a/b\">1</data>",
            "<data name=\"r/a\">1</data><data name=\"r/a\">2</data>",
            "<data name=\"r/&#x9;\">1</data>",
        ] {
            let status = decode(&format!("<status code=\"ok\">{data}</status>"), "status")
                .expect("status document");
            assert!(
                parse_plan_receipt(status, Selection::default()).is_err(),
                "{data}"
            );
        }
    }
}
