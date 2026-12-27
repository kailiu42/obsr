use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{BufRead, BufReader},
    path::Path,
};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

#[derive(Deserialize, Serialize)]
pub(super) struct Trace {
    pub(super) id: Uuid,
    // None for a local MCP method (discovery and catalog only fetch principal).
    pub(super) read: Option<String>,
}

pub(super) fn verify(report: &Path, phase: &str, logs: &Path) -> Result<()> {
    let traces: Vec<Trace> =
        serde_json::from_reader(File::open(report.join(format!("egress-{phase}.json")))?)?;
    let file = File::open(logs).context("open sanitized API trace JSONL")?;
    let observed = evaluate(&traces, BufReader::new(file))?;
    super::report::write(report, &format!("egress-{phase}-verified.json"), &observed)
}

fn evaluate(traces: &[Trace], logs: impl BufRead) -> Result<BTreeMap<Uuid, usize>> {
    const PRINCIPAL: &str = "/internal/mcp/v1/ro/principal";
    ensure!(!traces.is_empty(), "no read-only trace IDs were captured");
    let mut expected = BTreeMap::new();
    for trace in traces {
        ensure!(
            expected.insert(trace.id, trace.read.as_deref()).is_none(),
            "duplicate MCP trace"
        );
    }
    let mut seen = BTreeMap::<Uuid, BTreeSet<String>>::new();
    for line in logs.lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let event: Value = serde_json::from_str(&line).context("invalid trace JSONL")?;
        let fields = &event["fields"];
        let span = &event["span"];
        let Some(id) = span["request_id"]
            .as_str()
            .or_else(|| fields["request_id"].as_str())
            .or_else(|| fields["trace_id"].as_str())
            .and_then(|id| id.parse().ok())
        else {
            continue;
        };
        let Some(path) = expected.get(&id) else {
            continue;
        };
        if fields["message"] == "MCP internal write"
            || fields["mode"] == "Rw"
            || fields["mode"] == "rw"
        {
            anyhow::bail!("read-only trace {id} reached a write-capable upstream");
        }
        let inbound = if span["name"] == "api.request" {
            span
        } else if fields["method"].is_string() || fields["route"].is_string() {
            fields
        } else {
            // Compatibility audit events may accompany request evidence but cannot replace it.
            continue;
        };
        let method = inbound["method"].as_str().context("trace has no method")?;
        let route = inbound["route"].as_str().context("trace has no route")?;
        ensure!(
            matches!(method, "GET" | "HEAD"),
            "read-only trace {id} used a non-read method"
        );
        ensure!(
            route == PRINCIPAL || Some(route) == *path,
            "read-only trace {id} reached a route outside the expected read allowlist"
        );
        seen.entry(id).or_default().insert(route.to_owned());
    }
    expected
        .into_iter()
        .map(|(id, read)| {
            let routes = seen.remove(&id).with_context(|| {
                format!("no actual API request evidence for read-only trace {id}")
            })?;
            ensure!(
                routes.contains(PRINCIPAL),
                "read-only trace {id} missed the principal request"
            );
            ensure!(
                read.is_none_or(|route| routes.contains(route)),
                "read-only trace {id} missed the expected business read"
            );
            Ok((id, routes.len()))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn requires_independent_request_evidence_and_rejects_extra_routes() -> Result<()> {
        let id = Uuid::nil();
        let read = "/internal/mcp/v1/ro/instance/about";
        let cases = [Trace {
            id,
            read: Some(read.to_owned()),
        }];
        let event = |method: &str, route: &str| {
            json!({
                "fields": {"message":"MCP internal request","request_id":id,"method":method,"route":route}
            })
        };
        let audit = json!({"fields":{"trace_id":id,"mode":"Ro","action":"about"}});
        let principal = event("GET", "/internal/mcp/v1/ro/principal");
        let valid = format!("{audit}\n{principal}\n{}\n", event("GET", read));
        assert_eq!(evaluate(&cases, valid.as_bytes())?.get(&id), Some(&2));
        assert!(evaluate(&cases, audit.to_string().as_bytes()).is_err());
        assert!(evaluate(&cases, principal.to_string().as_bytes()).is_err());
        for extra in [
            event("POST", read),
            event("GET", "/internal/mcp/v1/rw/principal"),
        ] {
            assert!(evaluate(&cases, format!("{valid}{extra}\n").as_bytes()).is_err());
        }
        Ok(())
    }
}
