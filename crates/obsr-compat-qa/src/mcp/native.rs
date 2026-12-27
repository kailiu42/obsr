//! Join successful native fixture checks with requests recorded by the API listener.

use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{self, BufRead, BufReader},
    path::Path,
};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use super::report;

const REQUIRED: [(&str, &[&str]); 2] = [
    (
        "faults-baseline",
        &[
            "obsr_diag_read.daemons",
            "obsr_diag_read.dispatcher_queue",
            "obsr_diag_read.failures",
            "obsr_diag_read.metrics",
            "obsr_diag_read.scheduler_explain",
            "obsr_diag_read.scheduler_queues",
            "obsr_diag_read.storage",
            "obsr_diag_read.workers",
        ],
    ),
    (
        "dev-admin",
        &[
            "obsr_diag_dev_read.container_log",
            "obsr_diag_dev_read.events",
            "obsr_diag_dev_read.pg_activity",
            "obsr_diag_dev_read.pg_backlog",
            "obsr_diag_dev_read.pg_locks",
            "obsr_diag_dev_read.pods",
        ],
    ),
];

pub(super) fn is_required(action: &str) -> bool {
    REQUIRED
        .iter()
        .any(|(_, actions)| actions.contains(&action))
}

/// A successful fixture assertion. Keep queries, results, and runner details out
/// of the evidence; only the canonical action, trace correlation, and mode cross
/// the boundary.
#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Proof {
    action: Cow<'static, str>,
    trace: Uuid,
    readonly: bool,
    #[serde(default)]
    unavailable: bool,
}

impl Proof {
    pub(super) fn new(action: &'static str, trace: Uuid, readonly: bool) -> Result<Self> {
        ensure!(is_required(action), "unknown native diagnostic action");
        Ok(Self {
            action: Cow::Borrowed(action),
            trace,
            readonly,
            unavailable: false,
        })
    }

    pub(super) fn metrics_unavailable(trace: Uuid) -> Self {
        Self {
            action: Cow::Borrowed("obsr_diag_read.metrics"),
            trace,
            readonly: true,
            unavailable: true,
        }
    }
}

fn required(phase: &str) -> Result<&'static [&'static str]> {
    REQUIRED
        .iter()
        .find(|(name, _)| *name == phase)
        .map(|(_, actions)| *actions)
        .context("invalid native diagnostics phase")
}

fn check(proofs: &[Proof], actions: &[&str]) -> Result<()> {
    let mut seen_actions = BTreeSet::new();
    let mut seen_traces = BTreeSet::new();
    for proof in proofs {
        let action = proof.action.as_ref();
        ensure!(
            actions.contains(&action),
            "unexpected native diagnostic action"
        );
        ensure!(
            !proof.unavailable || action == "obsr_diag_read.metrics",
            "only the unconfigured metrics fixture may prove unavailability"
        );
        ensure!(
            seen_actions.insert(action),
            "repeated native action {action}"
        );
        ensure!(
            seen_traces.insert(proof.trace),
            "repeated trace ID for native action {action}"
        );
    }
    Ok(())
}

fn manifest(phase: &str) -> String {
    format!("native-{phase}.json")
}

fn verified_file(phase: &str) -> String {
    format!("native-{phase}-verified.json")
}

fn clear_verified(directory: &Path, phase: &str) -> Result<()> {
    match fs::remove_file(directory.join(verified_file(phase))) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).context("remove stale native diagnostic verification"),
    }
}

pub(super) fn write(directory: &Path, phase: &str, proofs: &[Proof]) -> Result<()> {
    let actions = required(phase)?;
    clear_verified(directory, phase)?;
    check(proofs, actions)?;
    report::write(directory, &manifest(phase), &proofs)
}

pub(super) fn verify(directory: &Path, phase: &str, logs: &Path) -> Result<()> {
    let actions = required(phase)?;
    clear_verified(directory, phase)?;
    let proofs: Vec<Proof> = report::read(directory, &manifest(phase))?;
    let logs = File::open(logs).context("open sanitized API trace JSONL")?;
    let verified = evaluate(&proofs, actions, BufReader::new(logs))?;
    report::write(directory, &verified_file(phase), &verified)?;
    ensure!(
        verified.len() == actions.len(),
        "native diagnostics {phase}: verified {} of {} required actions",
        verified.len(),
        actions.len()
    );
    Ok(())
}

struct Requests {
    principal: &'static str,
    business: String,
    business_status: u64,
    saw_principal: bool,
    saw_business: bool,
    violation: Option<&'static str>,
}

impl Requests {
    fn new(proof: &Proof) -> Result<Self> {
        let (tool, action) = proof
            .action
            .split_once('.')
            .context("invalid canonical native diagnostic action")?;
        let (mode, principal) = if proof.readonly {
            ("ro", "/internal/mcp/v1/ro/principal")
        } else {
            ("rw", "/internal/mcp/v1/rw/principal")
        };
        Ok(Self {
            principal,
            business: format!("/internal/mcp/v1/{mode}/read/{tool}/{action}"),
            business_status: if proof.unavailable { 503 } else { 200 },
            saw_principal: false,
            saw_business: false,
            violation: None,
        })
    }

    fn observe(&mut self, fields: &Value) -> Result<(), &'static str> {
        if !matches!(fields["method"].as_str(), Some("GET" | "HEAD")) {
            return Err("non-read method");
        }
        if fields["outcome"] != "completed" {
            return Err("request did not complete");
        }
        match (fields["route"].as_str(), fields["status"].as_u64()) {
            (Some(route), Some(200)) if route == self.principal => self.saw_principal = true,
            (Some(route), Some(status))
                if route == self.business && status == self.business_status =>
            {
                self.saw_business = true
            }
            _ => return Err("unexpected API route or status"),
        }
        Ok(())
    }
}

fn evaluate<'a>(
    proofs: &'a [Proof],
    actions: &[&str],
    logs: impl BufRead,
) -> Result<Vec<&'a Proof>> {
    check(proofs, actions)?;
    let mut requests = proofs
        .iter()
        .map(|proof| Ok((proof.trace, Requests::new(proof)?)))
        .collect::<Result<BTreeMap<_, _>>>()?;
    for line in logs.lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let event: Value = serde_json::from_str(&line).context("invalid trace JSONL")?;
        let fields = &event["fields"];
        // Business audit/intent events cannot substitute for API listener requests.
        if fields["message"] != "MCP internal request" {
            continue;
        }
        let id = |key: &str| fields[key].as_str().and_then(|id| Uuid::try_parse(id).ok());
        let request_id = id("request_id");
        let trace_id = id("trace_id");
        if !fields["trace_id"].is_null() && trace_id != request_id {
            // A record must not associate two different IDs with one request.
            for id in [request_id, trace_id].into_iter().flatten() {
                if let Some(observed) = requests.get_mut(&id) {
                    observed.violation = Some("trace ID mismatch");
                }
            }
        } else if let Some(observed) = request_id.and_then(|id| requests.get_mut(&id))
            && let Err(reason) = observed.observe(fields)
        {
            observed.violation = Some(reason);
        }
    }
    let mut verified = Vec::new();
    for proof in proofs {
        let observed = &requests[&proof.trace];
        if let Some(reason) = observed.violation {
            eprintln!("native diagnostics {}: {reason}", proof.action);
        } else if !observed.saw_principal || !observed.saw_business {
            eprintln!(
                "native diagnostics {}: missing API principal or business request",
                proof.action
            );
        } else {
            verified.push(proof);
        }
    }
    Ok(verified)
}

#[derive(Serialize)]
pub(super) struct Summary {
    pub(super) phase: &'static str,
    pub(super) verified: Vec<&'static str>,
    pub(super) missing: Vec<&'static str>,
}

pub(super) fn summarize(directory: &Path) -> [Summary; REQUIRED.len()] {
    REQUIRED.map(|(phase, required)| {
        let verified = verified_actions(directory, phase, required).unwrap_or_default();
        let (verified, missing) = required
            .iter()
            .copied()
            .partition(|action| verified.iter().any(|proof| proof.action == *action));
        Summary {
            phase,
            verified,
            missing,
        }
    })
}

fn verified_actions(directory: &Path, phase: &str, required: &[&str]) -> Result<Vec<Proof>> {
    let proofs: Vec<Proof> = report::read(directory, &manifest(phase))?;
    let verified: Vec<Proof> = report::read(directory, &verified_file(phase))?;
    check(&proofs, required)?;
    check(&verified, required)?;
    ensure!(
        verified.iter().all(|proof| proofs.contains(proof)),
        "native verification does not match the fixture manifest"
    );
    Ok(verified)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const ACTION: &str = "obsr_diag_read.scheduler_explain";
    const PRINCIPAL: &str = "/internal/mcp/v1/rw/principal";
    const BUSINESS: &str = "/internal/mcp/v1/rw/read/obsr_diag_read/scheduler_explain";

    fn request(id: Uuid, method: &str, route: &str) -> Value {
        json!({"fields": {
            "message": "MCP internal request",
            "request_id": id,
            "method": method,
            "route": route,
            "status": 200,
            "outcome": "completed"
        }})
    }

    fn jsonl(events: &[Value]) -> String {
        events
            .iter()
            .map(|event| format!("{event}\n"))
            .collect::<Vec<_>>()
            .concat()
    }

    #[test]
    fn metrics_negative_proof_needs_authenticated_read_and_exact_503() -> Result<()> {
        let trace = Uuid::from_u128(10);
        let proof = [Proof::metrics_unavailable(trace)];
        let principal = request(trace, "GET", "/internal/mcp/v1/ro/principal");
        let mut business = request(
            trace,
            "GET",
            "/internal/mcp/v1/ro/read/obsr_diag_read/metrics",
        );
        let required = required("faults-baseline")?;
        assert!(
            evaluate(
                &proof,
                required,
                jsonl(&[principal.clone(), business.clone()]).as_bytes()
            )?
            .is_empty()
        );
        business["fields"]["status"] = json!(503);
        assert_eq!(
            evaluate(&proof, required, jsonl(&[principal, business]).as_bytes())?.len(),
            1
        );
        Ok(())
    }

    #[test]
    fn only_actual_requests_on_exact_action_and_mode_routes_count() -> Result<()> {
        let id = Uuid::from_u128(1);
        let proofs = [Proof::new(ACTION, id, false)?];
        let actions = required("faults-baseline")?;
        let principal = request(id, "GET", PRINCIPAL);
        let business = request(id, "HEAD", BUSINESS);
        let run = |events: &[Value]| evaluate(&proofs, actions, jsonl(events).as_bytes());
        let matched = [principal.clone(), business.clone()];
        assert_eq!(
            run(&matched)?.first().map(|row| row.action.as_ref()),
            Some(ACTION)
        );
        let unrelated = request(Uuid::from_u128(2), "GET", BUSINESS);
        let mut audit = business.clone();
        audit["fields"]["message"] = json!("MCP internal read");
        for invalid in [audit, unrelated] {
            assert!(run(&[principal.clone(), invalid])?.is_empty());
        }
        for extra in [
            request(id, "POST", BUSINESS),
            request(id, "GET", "/internal/mcp/v1/ro/principal"),
            request(id, "GET", "/internal/mcp/v1/rw/read/obsr_diag_read/workers"),
        ] {
            assert!(run(&[principal.clone(), business.clone(), extra])?.is_empty());
        }
        let mut wrong_trace = business.clone();
        wrong_trace["fields"]["trace_id"] = json!(Uuid::from_u128(2));
        assert!(run(&[principal, business, wrong_trace])?.is_empty());
        Ok(())
    }

    #[test]
    fn action_keys_and_trace_ids_cannot_be_reused() -> Result<()> {
        let id = Uuid::from_u128(1);
        assert!(Proof::new("obsr_diag_read.unknown", id, false).is_err());
        let required = required("faults-baseline")?;
        let repeated_action = [
            Proof::new(ACTION, id, false)?,
            Proof::new(ACTION, Uuid::from_u128(2), true)?,
        ];
        assert!(check(&repeated_action, required).is_err());
        let reused_trace = [
            Proof::new(ACTION, id, false)?,
            Proof::new("obsr_diag_read.metrics", id, false)?,
        ];
        assert!(check(&reused_trace, required).is_err());
        let wrong_phase = [Proof::new("obsr_diag_dev_read.pods", id, false)?];
        assert!(check(&wrong_phase, required).is_err());
        Ok(())
    }

    #[test]
    fn partial_verification_keeps_missing_actions_and_failed_reruns_clear_results() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let directory = directory.path();
        let id = Uuid::from_u128(1);
        let phase = "faults-baseline";
        write(directory, phase, &[Proof::new(ACTION, id, false)?])?;
        let logs = directory.join("requests.jsonl");
        fs::write(
            &logs,
            jsonl(&[request(id, "GET", PRINCIPAL), request(id, "GET", BUSINESS)]),
        )?;
        assert!(verify(directory, phase, &logs).is_err());
        let [regular, dev] = summarize(directory);
        assert_eq!(regular.verified, [ACTION]);
        assert_eq!(regular.missing.len(), 7);
        assert_eq!(dev.missing.len(), 6);

        fs::write(&logs, "not JSONL")?;
        assert!(verify(directory, phase, &logs).is_err());
        assert!(summarize(directory)[0].verified.is_empty());
        Ok(())
    }

    #[test]
    fn complete_verification_uses_both_native_classes_and_matches_fixture_traces() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let directory = directory.path();
        let logs = directory.join("requests.jsonl");
        for (phase, actions) in REQUIRED {
            let readonly = phase == "dev-admin";
            let mode = if readonly { "ro" } else { "rw" };
            let mut proofs = Vec::new();
            let mut events = Vec::new();
            for (index, action) in actions.iter().enumerate() {
                let id = Uuid::from_u128((index + 1) as u128);
                proofs.push(Proof::new(action, id, readonly)?);
                let route = action.replace('.', "/");
                events.push(request(
                    id,
                    "GET",
                    &format!("/internal/mcp/v1/{mode}/principal"),
                ));
                events.push(request(
                    id,
                    "GET",
                    &format!("/internal/mcp/v1/{mode}/read/{route}"),
                ));
            }
            write(directory, phase, &proofs)?;
            fs::write(&logs, jsonl(&events))?;
            verify(directory, phase, &logs)?;
        }
        let [regular, dev] = summarize(directory);
        assert!(regular.missing.is_empty() && dev.missing.is_empty());
        assert_eq!(regular.verified.len(), 8);
        assert_eq!(dev.verified.len(), 6);

        // A verification file from an earlier run cannot attest to new traces.
        let phase = "faults-baseline";
        let mut proofs: Vec<Proof> = report::read(directory, &manifest(phase))?;
        proofs[0].trace = Uuid::from_u128(100);
        report::write(directory, &manifest(phase), &proofs)?;
        let [regular, dev] = summarize(directory);
        assert!(regular.verified.is_empty());
        assert!(dev.missing.is_empty());
        Ok(())
    }
}
