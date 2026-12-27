use std::{num::NonZeroU32, path::Path, process::Stdio, time::Duration};

use anyhow::{Context as _, Result, ensure};
use serde::Serialize;
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt as _, BufReader},
    process::Command,
    time::{sleep, timeout},
};
use uuid::Uuid;

use super::{
    super::{
        auth::{Audience, Role},
        report,
    },
    Authority, Client, Events, open_stream, trace_header,
};

const TOOL: &str = "obsr_meta_read";
const ACTION: &str = "get_project_meta";
const POLL: Duration = Duration::from_millis(150);
const FIXTURE_TIMEOUT: Duration = Duration::from_secs(5);
const IN_FLIGHT_TIMEOUT: Duration = Duration::from_secs(8);
const AUDIT_TIMEOUT: Duration = Duration::from_secs(10);
// The product's read budget. A timeout may release an API request too, but
// must not pass the disconnect probe.
const READ_BUDGET_MS: u64 = 15_000;

pub(super) async fn run(client: &Client, auth: &Authority, report: &Path) -> Result<()> {
    let helper = std::env::var_os("OBSR_MCP_CANCELLATION_FIXTURE")
        .context("missing owned Kind cancellation fixture")?;
    let project =
        std::env::var("OBSR_MCP_PROJECT").context("missing cancellation fixture project")?;
    let fixture = Fixture(Path::new(&helper));
    let mut phase = report::Phase::new("cancel-stream".to_owned());
    for (path, mode, audience) in [
        ("/", "rw", Audience::ReadWrite),
        ("/readonly", "ro", Audience::ReadOnly),
    ] {
        let result = async {
            let identity = auth.human(Role::Admin, audience).await?;
            let evidence = fixture
                .probe(client, path, mode, identity.token(), &project)
                .await?;
            report::write(report, &format!("cancel-stream-{mode}.json"), &evidence)
        }
        .await;
        phase.observe(mode, result);
    }
    phase.finish(report)
}

struct Fixture<'a>(&'a Path);

impl Fixture<'_> {
    fn command(&self, operation: &str) -> Command {
        let mut command = Command::new("bash");
        command
            .arg(self.0)
            .arg(operation)
            .stderr(Stdio::null())
            .kill_on_drop(true);
        command
    }

    async fn blocked(&self, holder: NonZeroU32) -> Result<Option<NonZeroU32>> {
        let result = timeout(
            FIXTURE_TIMEOUT,
            self.command("blocked")
                .arg(holder.to_string())
                .stdin(Stdio::null())
                .output(),
        )
        .await
        .context("timed out querying the owned Kind lock waiter")??;
        ensure!(result.status.success(), "could not query Kind lock waiter");
        let value = std::str::from_utf8(&result.stdout)?.trim();
        if value.is_empty() {
            Ok(None)
        } else {
            Ok(Some(
                value.parse().context("expected one Kind lock waiter PID")?,
            ))
        }
    }

    async fn probe<'a>(
        &self,
        client: &Client,
        path: &'a str,
        mode: &str,
        token: &str,
        project: &str,
    ) -> Result<Evidence<'a>> {
        let mut lock = self
            .command("hold")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .context("start owned Kind lock holder")?;
        let mut stdout = BufReader::new(lock.stdout.take().context("missing lock holder stdout")?);
        let mut line = String::new();
        timeout(FIXTURE_TIMEOUT, stdout.read_line(&mut line))
            .await
            .context("timed out acquiring the owned Kind project lock")??;
        let holder = line
            .trim()
            .parse()
            .context("missing Kind lock holder PID")?;

        let result = self
            .disconnect(client, path, mode, token, project, holder)
            .await;
        // wait() closes the piped stdin, letting psql roll the fixture back.
        let exit = timeout(FIXTURE_TIMEOUT, lock.wait())
            .await
            .context("timed out releasing the owned Kind project lock")??;
        ensure!(
            exit.success(),
            "owned Kind lock holder did not exit cleanly"
        );
        result
    }

    async fn disconnect<'a>(
        &self,
        client: &Client,
        path: &'a str,
        mode: &str,
        token: &str,
        project: &str,
        holder: NonZeroU32,
    ) -> Result<Evidence<'a>> {
        ensure!(
            self.blocked(holder).await?.is_none(),
            "project metadata query was already blocked before opening SSE"
        );
        let (trace, waiter) = timeout(IN_FLIGHT_TIMEOUT, async {
            let progress = Uuid::new_v4().to_string();
            let mut response = open_stream(
                client,
                path,
                token,
                TOOL,
                json!({"name": TOOL, "arguments": {"action": ACTION, "project": project}}),
                &progress,
            )
            .await?;
            let trace = trace_header(response.headers())?
                .parse::<Uuid>()
                .context("invalid cancellation trace UUID")?;
            let mut events = Events::default();
            let event = events
                .next(&mut response)
                .await?
                .context("SSE closed before cancellation progress")?;
            ensure!(
                event["jsonrpc"] == "2.0"
                    && event["method"] == "notifications/progress"
                    && event.get("id").is_none()
                    && event["params"]["progressToken"] == progress
                    && event["params"]["progress"].as_f64() == Some(0.0),
                "SSE progress did not match the cancellation request"
            );
            let waiter = loop {
                let blocked = tokio::select! {
                    biased;
                    event = events.next(&mut response) => {
                        let _ = event.context("read SSE while waiting for blocked upstream")?;
                        anyhow::bail!("SSE produced another event or closed before upstream blocked");
                    }
                    blocked = self.blocked(holder) => blocked?,
                };
                if let Some(waiter) = blocked {
                    break waiter;
                }
                sleep(POLL).await;
            };
            drop(response);
            Ok::<_, anyhow::Error>((trace, waiter))
        })
        .await
        .context("no in-flight project metadata read before SSE disconnect deadline")??;

        // Leave the blocker in place while waiting for both services to report
        // cancellation; completing the request by releasing the lock isn't proof.
        let elapsed = timeout(AUDIT_TIMEOUT, async {
            loop {
                let result = self.command("logs").stdin(Stdio::null()).output().await?;
                ensure!(
                    result.status.success(),
                    "could not read Kind cancellation audit"
                );
                let logs = std::str::from_utf8(&result.stdout)?;
                if let Some(elapsed) = cancellation_evidence(trace, mode, logs)? {
                    break Ok::<_, anyhow::Error>(elapsed);
                }
                sleep(POLL).await;
            }
        })
        .await
        .with_context(|| {
            format!("missing MCP or upstream cancellation audit for trace {trace}")
        })??;

        Ok(Evidence {
            trace_id: trace,
            endpoint: path,
            lock_holder_pid: holder,
            blocked_backend_pid: waiter,
            elapsed,
        })
    }
}

#[derive(Serialize)]
struct Evidence<'a> {
    trace_id: Uuid,
    endpoint: &'a str,
    lock_holder_pid: NonZeroU32,
    blocked_backend_pid: NonZeroU32,
    #[serde(flatten)]
    elapsed: CancellationElapsed,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
struct CancellationElapsed {
    mcp_elapsed_ms: u64,
    api_elapsed_ms: u64,
}

fn cancellation_evidence(
    trace: Uuid,
    mode: &str,
    logs: &str,
) -> Result<Option<CancellationElapsed>> {
    let trace = trace.to_string();
    let api_route = format!("/internal/mcp/v1/{mode}/read/{TOOL}/{ACTION}");
    let principal_route = format!("/internal/mcp/v1/{mode}/principal");
    let (mut mcp, mut api) = (None, None);
    for line in logs.lines().filter(|line| !line.trim().is_empty()) {
        let event: Value = serde_json::from_str(line).context("invalid Kind audit JSONL")?;
        let fields = &event["fields"];
        let elapsed = |value: Option<u64>| {
            value
                .filter(|&ms| ms < READ_BUDGET_MS)
                .with_context(|| format!("trace {trace} did not cancel within the MCP read budget"))
        };
        if fields["message"] == "MCP request" && fields["trace_id"] == trace {
            ensure!(
                mcp.is_none()
                    && fields["mode"] == mode
                    && fields["rpc"] == "tools/call"
                    && fields["tool"] == TOOL
                    && fields["action"] == ACTION
                    && fields["authorization"] == "allowed"
                    && fields["http_status"] == 200
                    && fields["upstream_status"].is_null()
                    && fields["cancelled"] == true,
                "trace {trace}: invalid or duplicate MCP cancellation record"
            );
            // The MCP audit logs Duration::as_millis() (u128), which tracing's
            // JSON formatter records as a decimal string.
            mcp = Some(elapsed(
                fields["elapsed_ms"].as_str().and_then(|s| s.parse().ok()),
            )?);
        } else if fields["message"] == "MCP internal request" && fields["request_id"] == trace {
            if fields["route"] == principal_route {
                continue;
            }
            ensure!(
                api.is_none()
                    && fields["method"] == "GET"
                    && fields["route"] == api_route
                    && fields["status"].is_null()
                    && fields["outcome"] == "cancelled",
                "trace {trace}: invalid or duplicate API cancellation record"
            );
            api = Some(elapsed(fields["elapsed_ms"].as_u64())?);
        }
    }
    Ok(mcp
        .zip(api)
        .map(|(mcp_elapsed_ms, api_elapsed_ms)| CancellationElapsed {
            mcp_elapsed_ms,
            api_elapsed_ms,
        }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn records(trace: Uuid) -> [Value; 2] {
        [
            json!({"fields": {
                "message": "MCP request", "trace_id": trace, "mode": "ro",
                "rpc": "tools/call", "tool": TOOL, "action": ACTION,
                "authorization": "allowed", "http_status": 200, "cancelled": true, "elapsed_ms": "125"
            }}),
            json!({"fields": {
                "message": "MCP internal request", "request_id": trace,
                "route": "/internal/mcp/v1/ro/read/obsr_meta_read/get_project_meta",
                "method": "GET", "outcome": "cancelled", "elapsed_ms": 110
            }}),
        ]
    }

    #[test]
    fn requires_both_cancellation_records_for_the_exact_request() -> Result<()> {
        let trace = Uuid::from_u128(1);
        let [mcp, api] = records(trace);
        let mut principal = api.clone();
        principal["fields"]["route"] = json!("/internal/mcp/v1/ro/principal");
        principal["fields"]["status"] = json!(200);
        principal["fields"]["outcome"] = json!("completed");
        assert_eq!(
            cancellation_evidence(trace, "ro", &format!("{principal}\n{api}\n{mcp}"))?,
            Some(CancellationElapsed {
                mcp_elapsed_ms: 125,
                api_elapsed_ms: 110,
            })
        );
        let [other_mcp, other_api] = records(Uuid::from_u128(2));
        for logs in [
            String::new(),
            mcp.to_string(),
            api.to_string(),
            format!("{mcp}\n{principal}"),
            format!("{mcp}\n{other_api}"),
            format!("{other_mcp}\n{api}"),
        ] {
            assert_eq!(cancellation_evidence(trace, "ro", &logs)?, None);
        }
        Ok(())
    }

    #[test]
    fn rejects_completed_late_wrong_route_and_duplicate_records() {
        let trace = Uuid::from_u128(1);
        let [mcp, api] = records(trace);
        for (key, value) in [
            ("outcome", json!("completed")),
            ("status", json!(200)),
            ("method", json!("HEAD")),
            (
                "route",
                json!("/internal/mcp/v1/rw/read/obsr_meta_read/get_project_meta"),
            ),
            ("elapsed_ms", json!(READ_BUDGET_MS)),
        ] {
            let mut invalid = api.clone();
            invalid["fields"][key] = value;
            assert!(cancellation_evidence(trace, "ro", &format!("{mcp}\n{invalid}")).is_err());
        }
        for (key, value) in [
            ("cancelled", json!(false)),
            ("upstream_status", json!(504)),
            ("elapsed_ms", json!(READ_BUDGET_MS.to_string())),
        ] {
            let mut invalid = mcp.clone();
            invalid["fields"][key] = value;
            assert!(cancellation_evidence(trace, "ro", &format!("{invalid}\n{api}")).is_err());
        }
        assert!(cancellation_evidence(trace, "rw", &format!("{mcp}\n{api}")).is_err());
        assert!(cancellation_evidence(trace, "ro", &format!("{mcp}\n{api}\n{api}")).is_err());
        assert!(cancellation_evidence(trace, "ro", &format!("{mcp}\n{mcp}\n{api}")).is_err());
    }
}
