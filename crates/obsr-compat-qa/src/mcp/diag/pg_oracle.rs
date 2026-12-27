use anyhow::{Context as _, Result, bail, ensure};
use serde::Deserialize;
use serde_json::Value;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Evidence {
    activity_hidden: u64,
    activity_active_recent: u64,
    locks_held: u64,
    backlog_cancelled_jobs: u64,
    backlog_drained_consumers: u64,
}

pub(super) fn check(action: &str, data: &Value) -> Result<()> {
    let raw = super::super::private_read("dev-pg.json")?;
    let evidence = serde_json::from_str::<Evidence>(&raw)
        .map_err(|_| anyhow::anyhow!("invalid PG evidence"))?;
    check_sample(action, data, &evidence)
}

fn check_sample(action: &str, data: &Value, evidence: &Evidence) -> Result<()> {
    ensure!(
        data["sources"].as_array().is_some_and(|sources| {
            matches!(sources.as_slice(), [source] if source["name"] == "postgresql_dev" && source["state"] == "fresh")
        }),
        "PG diagnostic lacks fresh PostgreSQL provenance"
    );
    let result = &data["result"];
    let fields = result.as_object().context("PG result is not an object")?;
    match action {
        "pg_activity" => {
            ensure!(
                evidence.activity_hidden == 1 && evidence.activity_active_recent == 1,
                "PG activity fixture was not independently observed"
            );
            ensure!(
                fields.len() == 1 && data["partial"] == true,
                "PG activity did not honor limited visibility"
            );
            activity(result, evidence)
        }
        "pg_locks" => {
            ensure!(
                evidence.locks_held == 2,
                "PG lock fixture was not independently observed"
            );
            ensure!(
                fields.len() == 1 && data["partial"] == true,
                "PG locks did not report database-only visibility"
            );
            locks(result, evidence)
        }
        "pg_backlog" => {
            ensure!(
                evidence.backlog_cancelled_jobs == 3 && evidence.backlog_drained_consumers == 5,
                "PG backlog fixture was not independently observed"
            );
            ensure!(
                fields.len() == 2 && data["partial"] == false,
                "PG backlog did not report a complete snapshot"
            );
            backlog(result, evidence)
        }
        _ => bail!("unknown PG oracle action"),
    }
}

fn positive(value: &Value) -> Option<u64> {
    value.as_u64().filter(|&count| count > 0)
}

fn buckets<'a>(result: &'a Value, key: &str) -> Result<&'a [Value]> {
    result[key]
        .as_array()
        .map(Vec::as_slice)
        .filter(|items| !items.is_empty())
        .context("PG result lacks expected aggregate buckets")
}

fn unique(earlier: &[Value], row: &Value, dimensions: &[&str]) -> bool {
    !earlier
        .iter()
        .any(|other| dimensions.iter().all(|&key| other[key] == row[key]))
}

fn activity(result: &Value, evidence: &Evidence) -> Result<()> {
    let rows = buckets(result, "items")?;
    let mut hidden = 0;
    let mut active_recent = 0;
    for (index, row) in rows.iter().enumerate() {
        let state = row["state"].as_str();
        let wait = row["wait_type"].as_str();
        let duration = row["duration_bucket"].as_str();
        let count = positive(&row["session_count"]).context("invalid PG session count")?;
        ensure!(
            row.as_object().is_some_and(|fields| fields.len() == 4)
                && matches!(
                    state,
                    Some(
                        "active"
                            | "idle"
                            | "idle in transaction"
                            | "idle in transaction (aborted)"
                            | "fastpath function call"
                            | "disabled"
                            | "unknown"
                    )
                )
                && matches!(
                    wait,
                    Some(
                        "Activity"
                            | "BufferPin"
                            | "Client"
                            | "Extension"
                            | "InjectionPoint"
                            | "IO"
                            | "IPC"
                            | "Lock"
                            | "LWLock"
                            | "Timeout"
                            | "none"
                            | "other"
                            | "unknown"
                    )
                )
                && matches!(
                    duration,
                    Some("<1s" | "1-10s" | "10-60s" | ">=60s" | "unknown")
                )
                && unique(
                    &rows[..index],
                    row,
                    &["state", "wait_type", "duration_bucket"]
                ),
            "invalid or repeated PG activity category"
        );
        if matches!(state, Some("unknown" | "disabled")) {
            ensure!(
                wait == Some("unknown") && duration == Some("unknown"),
                "PG activity disclosed unavailable session details"
            );
        }
        match (state, wait, duration) {
            (Some("unknown"), Some("unknown"), Some("unknown")) => hidden = count,
            (Some("active"), Some("none"), Some("<1s")) => active_recent = count,
            _ => {}
        }
    }
    ensure!(
        hidden >= evidence.activity_hidden && active_recent >= evidence.activity_active_recent,
        "PG activity lacks the hidden fixture or its visible active sampler"
    );
    Ok(())
}

fn locks(result: &Value, evidence: &Evidence) -> Result<()> {
    let rows = buckets(result, "items")?;
    let mut held = 0;
    for (index, row) in rows.iter().enumerate() {
        let mode = row["mode"].as_str();
        let granted = row["granted"].as_bool().context("invalid PG lock grant")?;
        let count = positive(&row["lock_count"]).context("invalid PG lock count")?;
        ensure!(
            row.as_object().is_some_and(|fields| fields.len() == 3)
                && matches!(
                    mode,
                    Some(
                        "AccessShareLock"
                            | "RowShareLock"
                            | "RowExclusiveLock"
                            | "ShareUpdateExclusiveLock"
                            | "ShareLock"
                            | "ShareRowExclusiveLock"
                            | "ExclusiveLock"
                            | "AccessExclusiveLock"
                            | "SIReadLock"
                    )
                )
                && unique(&rows[..index], row, &["mode", "granted"]),
            "invalid or repeated PG lock category"
        );
        if mode == Some("ShareRowExclusiveLock") && granted {
            held = count;
        }
    }
    ensure!(held >= evidence.locks_held, "PG locks omit fixture locks");
    Ok(())
}

fn backlog(result: &Value, evidence: &Evidence) -> Result<()> {
    let jobs = buckets(result, "jobs")?;
    let mut cancelled = 0;
    let events = buckets(result, "events")?;
    let mut drained = 0;
    for (index, row) in jobs.iter().enumerate() {
        let state = row["state"].as_str();
        let count = positive(&row["job_count"]).context("invalid PG job count")?;
        ensure!(
            row.as_object().is_some_and(|fields| fields.len() == 2)
                && matches!(
                    state,
                    Some(
                        "scheduled"
                            | "dispatched"
                            | "building"
                            | "signing"
                            | "finished"
                            | "done"
                            | "cancelled"
                            | "failed"
                    )
                )
                && unique(&jobs[..index], row, &["state"]),
            "invalid or repeated PG job category"
        );
        if state == Some("cancelled") {
            cancelled = count;
        }
    }
    for (index, row) in events.iter().enumerate() {
        let pending = row["pending_events"]
            .as_u64()
            .context("invalid PG pending event count")?;
        let count = positive(&row["consumer_count"]).context("invalid PG consumer count")?;
        ensure!(
            row.as_object().is_some_and(|fields| fields.len() == 2)
                && unique(&events[..index], row, &["pending_events"]),
            "invalid or repeated PG event category"
        );
        if pending == 0 {
            drained = count;
        }
    }
    ensure!(
        cancelled >= evidence.backlog_cancelled_jobs
            && drained >= evidence.backlog_drained_consumers,
        "PG backlog omits fixture jobs or consumers"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{Evidence, check_sample};

    #[test]
    fn shape_valid_aggregates_do_not_cover_missing_fixture_witnesses() {
        let evidence = Evidence {
            activity_hidden: 1,
            activity_active_recent: 1,
            locks_held: 2,
            backlog_cancelled_jobs: 3,
            backlog_drained_consumers: 5,
        };
        let activity = |state, wait_type, duration_bucket, session_count| {
            json!({ "state": state, "wait_type": wait_type, "duration_bucket": duration_bucket,
                "session_count": session_count })
        };
        let locks = |lock_count| {
            json!({"items": [{
                "mode": "ShareRowExclusiveLock", "granted": true, "lock_count": lock_count,
            }]})
        };
        let backlog = |job_count, consumer_count| {
            json!({
                "jobs": [{"state": "cancelled", "job_count": job_count}],
                "events": [{"pending_events": 0, "consumer_count": consumer_count}],
            })
        };
        let hidden = activity("unknown", "unknown", "unknown", 7);
        for (action, partial, good, bad) in [
            (
                "pg_activity",
                true,
                json!({"items": [hidden, activity("active", "none", "<1s", 1)]}),
                json!({"items": [hidden]}),
            ),
            ("pg_locks", true, locks(2), locks(1)),
            ("pg_backlog", false, backlog(3, 8), backlog(2, 8)),
            ("pg_backlog", false, backlog(4, 5), backlog(4, 4)),
        ] {
            let make_data = |result| {
                json!({
                    "sources": [{"name": "postgresql_dev", "state": "fresh"}],
                    "partial": partial,
                    "result": result,
                })
            };
            assert!(check_sample(action, &make_data(good), &evidence).is_ok());
            assert!(check_sample(action, &make_data(bad), &evidence).is_err());
        }
    }
}
