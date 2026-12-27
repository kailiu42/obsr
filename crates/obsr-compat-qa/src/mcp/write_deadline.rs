use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    process::{Output, Stdio},
    time::Duration,
};

use anyhow::{Context as _, Result, bail, ensure};
use reqwest::{StatusCode, Url, header::CONTENT_TYPE};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader},
    process::{Child, Command},
    time::{Instant, sleep, timeout, timeout_at},
};
use uuid::Uuid;

use super::{
    auth::{Audience, Authority, Role},
    client::{Client, Reply},
    report, required,
};

const TOOL: &str = "obsr_meta_write";
const ACTION: &str = "put_project_meta";
const BEFORE: &str = "MCP deadline fixture before write";
const AFTER: &str = "MCP deadline fixture after write";
const WINDOW: Duration = Duration::from_secs(15);

#[derive(Deserialize, Serialize)]
struct ApiRecord {
    trace_id: Uuid,
    status: u16,
    outcome: String,
}

#[derive(Serialize)]
struct Evidence<'a> {
    project: &'a str,
    edge_trace: Uuid,
    edge_http: u16,
    edge_data: Value,
    edge_elapsed_ms: u128,
    api_waiters_before_deadline: u64,
    title_before_write: &'static str,
    title_read_after_timeout_while_blocked: &'static str,
    title_read_after_release: &'static str,
    api_records: Vec<ApiRecord>,
    metadata_revisions_before: u64,
    metadata_revisions_after: u64,
    replay_observation_ms: u128,
}

#[derive(Serialize)]
struct Completed<'a> {
    #[serde(flatten)]
    write: Evidence<'a>,
    cleanup_public_http: u16,
}

pub(super) async fn run(report_dir: &Path) -> Result<()> {
    let mut phase = report::Phase::new("write-deadline".to_owned());
    phase.observe(
        "admitted-write-timeout-readback-no-replay",
        observe(report_dir).await,
    );
    phase.finish(report_dir)
}

async fn observe(report_dir: &Path) -> Result<()> {
    ensure!(
        std::env::var("OBSR_MCP_WRITE_DEADLINE_KIND").as_deref() == Ok("1"),
        "write deadline control requires the verified owned Kind runner"
    );
    let ca = std::env::var_os("OBSR_MCP_CA").map(PathBuf::from);
    let client = Client::new(&required("OBSR_MCP_URL")?, ca.as_deref())?;
    let authority = Authority::from_env()?;
    let api = authority.human(Role::Admin, Audience::Api).await?;
    let write = authority.human(Role::Admin, Audience::ReadWrite).await?;
    let readonly = authority.human(Role::Admin, Audience::ReadOnly).await?;
    let project = format!("obsr-mcp-deadline-{}", Uuid::new_v4().simple());
    let meta = authority.api_url(&format!("/source/{project}/_meta"))?;
    let delete = authority.api_url(&format!("/source/{project}?force=1"))?;
    let pg = Postgres::primary().await?;
    let observation = exercise(
        &client,
        api.token(),
        write.token(),
        readonly.token(),
        &project,
        &meta,
        &pg,
    )
    .await;
    let cleanup = cleanup_project(&client, api.token(), &meta, delete, observation.is_ok()).await;
    match (observation, cleanup) {
        (Ok(write), Ok(status)) => report::write(
            report_dir,
            "write-deadline.json",
            &Completed {
                write,
                cleanup_public_http: status.as_u16(),
            },
        ),
        (Err(error), Err(cleanup)) => {
            Err(error.context(format!("deadline fixture cleanup also failed: {cleanup:#}")))
        }
        (Err(error), _) | (_, Err(error)) => Err(error),
    }
}

async fn exercise<'a>(
    client: &Client,
    api_token: &str,
    write_token: &str,
    readonly_token: &str,
    project: &'a str,
    meta: &Url,
    pg: &Postgres,
) -> Result<Evidence<'a>> {
    let setup = format!(
        r#"<project name="{project}"><title>{BEFORE}</title><description>Disposable write deadline control</description></project>"#
    );
    let status = client
        .http()
        .put(meta.clone())
        .bearer_auth(api_token)
        .header(CONTENT_TYPE, "application/xml")
        .timeout(Duration::from_secs(5))
        .body(setup)
        .send()
        .await
        .map_err(reqwest::Error::without_url)?
        .status();
    ensure!(
        status.is_success(),
        "fixture project setup returned {status}"
    );
    let original = public_meta(client, api_token, meta).await?;
    ensure!(
        matches_title(&original, project, BEFORE)?,
        "fixture setup metadata is not the known baseline"
    );
    let revisions_before = pg.revisions(project).await?;
    ensure!(
        revisions_before == 1,
        "fixture must start at one metadata revision"
    );

    let revision = client
        .rpc(
            "/readonly",
            Some(readonly_token),
            "tools/call",
            json!({"name": "obsr_meta_read", "arguments": {
                "action": "get_project_meta", "project": project,
            }}),
        )
        .await?;
    revision.data()?;
    let revision = revision.body["result"]["structuredContent"]["revision"]
        .as_str()
        .filter(|revision| !revision.is_empty())
        .context("missing project metadata validator")?;
    let replacement = original.replacen(BEFORE, AFTER, 1);
    ensure!(
        matches_title(&replacement, project, AFTER)?,
        "invalid fixture edit"
    );
    let mut baseline = BTreeMap::new();
    for record in api_records().await? {
        *baseline.entry(record.trace_id).or_insert(0_usize) += 1;
    }

    // Block the real API's storage transaction on only this synthetic row.
    // Readers still get the last committed version, and no proxy can synthesize
    // either the public timeout or the eventual upstream success.
    let (mut lock, lock_pid) = pg.lock(project).await?;
    let start = Instant::now();
    let call = client.rpc(
        "/",
        Some(write_token),
        "tools/call",
        json!({"name": TOOL, "arguments": {
            "action": ACTION, "project": project, "if_match": revision, "body": &replacement,
        }}),
    );
    tokio::pin!(call);
    let waiters = tokio::select! {
        biased;
        reply = &mut call => bail!(
            "MCP answered before PostgreSQL witnessed the admitted write (HTTP {})",
            reply?.status
        ),
        observed = timeout(Duration::from_secs(10), pg.await_waiter(lock_pid)) => {
            observed.context("product API did not block on the fixture row")??
        }
    };
    let reply = timeout_at(start + WINDOW + Duration::from_secs(5), &mut call)
        .await
        .context("MCP did not answer by its write deadline")??;
    let elapsed = start.elapsed();
    let trace = check_unknown(&reply, elapsed)?;

    // First action after the ambiguous result is an independent read, not
    // another write. The API task must still be blocked at that point.
    ensure!(
        public_meta(client, api_token, meta).await? == original,
        "business read after timeout did not return the unchanged project"
    );
    ensure!(
        pg.waiters(lock_pid).await? == 1,
        "admitted write did not remain blocked after the MCP response"
    );
    lock.stdin
        .take()
        .context("missing fixture lock input")?
        .write_all(b"ROLLBACK;\n\\q\n")
        .await?;
    let released = timeout(Duration::from_secs(5), lock.wait())
        .await
        .context("fixture row lock did not release")??;
    ensure!(released.success(), "fixture row-lock transaction failed");

    let replay_window = Instant::now() + WINDOW;
    timeout(Duration::from_secs(10), async {
        loop {
            let xml = public_meta(client, api_token, meta).await?;
            if xml == replacement {
                return Ok(());
            }
            ensure!(
                xml == original,
                "post-release metadata read an unexpected state"
            );
            sleep(Duration::from_millis(200)).await;
        }
    })
    .await
    .context("original write did not become visible through the public API")??;
    // Observe another entire MCP budget for delayed replay. Count API attempts
    // even when a replay is rejected by the now-stale validator.
    tokio::time::sleep_until(replay_window).await;
    let fresh_records = api_records()
        .await?
        .into_iter()
        .filter(|record| match baseline.get_mut(&record.trace_id) {
            Some(count) if *count > 0 => {
                *count -= 1;
                false
            }
            _ => true,
        })
        .collect::<Vec<_>>();
    require_single_commit(&fresh_records, trace)?;
    let revisions_after = pg.revisions(project).await?;
    ensure!(
        revisions_after == revisions_before + 1,
        "fixture must gain exactly one independent metadata history revision"
    );
    Ok(Evidence {
        project,
        edge_trace: trace,
        edge_http: reply.status.as_u16(),
        edge_data: reply.body["result"]["structuredContent"]["data"].clone(),
        edge_elapsed_ms: elapsed.as_millis(),
        api_waiters_before_deadline: waiters,
        title_before_write: BEFORE,
        title_read_after_timeout_while_blocked: BEFORE,
        title_read_after_release: AFTER,
        api_records: fresh_records,
        metadata_revisions_before: revisions_before,
        metadata_revisions_after: revisions_after,
        replay_observation_ms: WINDOW.as_millis(),
    })
}

async fn cleanup_project(
    client: &Client,
    token: &str,
    meta: &Url,
    delete: Url,
    must_exist: bool,
) -> Result<StatusCode> {
    // A failing exercise can still have changed the project. Always read the
    // business state before attempting cleanup, including on the error path.
    let initial = public_meta_response(client, token, meta).await?.status();
    if initial == StatusCode::NOT_FOUND && !must_exist {
        return Ok(initial);
    }
    ensure!(
        initial == StatusCode::OK,
        "pre-cleanup public project read returned HTTP {initial}"
    );
    let deletion = client
        .http()
        .delete(delete)
        .bearer_auth(token)
        .timeout(Duration::from_secs(45))
        .send()
        .await
        .map_err(reqwest::Error::without_url)
        .map(|response| response.status());
    let after = public_meta_response(client, token, meta).await?.status();
    ensure!(
        after == StatusCode::NOT_FOUND,
        "post-cleanup public project read returned HTTP {after}, expected 404"
    );
    let deletion = deletion?;
    ensure!(
        deletion.is_success(),
        "fixture deletion returned HTTP {deletion}"
    );
    Ok(after)
}

fn require_single_commit(records: &[ApiRecord], trace: Uuid) -> Result<()> {
    ensure!(
        matches!(records, [record]
            if record.trace_id == trace && record.status == 200 && record.outcome == "succeeded"),
        "expected one successful API execution matching the timed-out MCP trace; found {} candidate records",
        records.len()
    );
    Ok(())
}

fn check_unknown(reply: &Reply, elapsed: Duration) -> Result<Uuid> {
    let trace = reply.trace()?;
    let result = &reply.body["result"];
    ensure!(
        elapsed >= WINDOW - Duration::from_secs(1)
            && reply.status == StatusCode::OK
            && reply.body.get("error").is_none()
            && result["isError"] == true
            && result["structuredContent"]
                == json!({
                    "data": {"code": "timeout", "outcome": "unknown"},
                    "truncated": false,
                    "trace_id": trace,
                })
            && result["content"]
                == json!([{
                    "type": "text",
                    "text": "OBSR write outcome is unknown. Check the target state before retrying."
                }]),
        "expected the exact MCP unknown-write deadline response (HTTP {}, elapsed {} ms)",
        reply.status,
        elapsed.as_millis()
    );
    Ok(trace)
}

async fn public_meta(client: &Client, token: &str, url: &Url) -> Result<String> {
    let response = public_meta_response(client, token, url).await?;
    ensure!(
        response.status() == StatusCode::OK,
        "public project read failed: HTTP {}",
        response.status()
    );
    Ok(response.text().await.map_err(reqwest::Error::without_url)?)
}

async fn public_meta_response(
    client: &Client,
    token: &str,
    url: &Url,
) -> Result<reqwest::Response> {
    Ok(client
        .http()
        .get(url.clone())
        .bearer_auth(token)
        .timeout(Duration::from_secs(3))
        .send()
        .await
        .map_err(reqwest::Error::without_url)?)
}

fn matches_title(xml: &str, project: &str, expected: &str) -> Result<bool> {
    let doc = roxmltree::Document::parse(xml).context("parse public project metadata")?;
    let root = doc.root_element();
    ensure!(
        root.has_tag_name("project") && root.attribute("name") == Some(project),
        "public metadata identifies the wrong project"
    );
    let title = root
        .children()
        .find(|node| node.has_tag_name("title"))
        .and_then(|node| node.text())
        .context("public project metadata title missing")?;
    Ok(title == expected)
}

fn kubectl(namespace: &str) -> Command {
    let mut command = Command::new("kubectl");
    command
        .args(["--context", "kind-obsr-dev", "--namespace", namespace])
        .kill_on_drop(true);
    command
}

async fn output(command: &mut Command, operation: &str) -> Result<Output> {
    let output = timeout(Duration::from_secs(5), command.output())
        .await
        .with_context(|| format!("{operation} timed out"))?
        .with_context(|| format!("run {operation}"))?;
    ensure!(output.status.success(), "{operation} failed");
    Ok(output)
}

async fn api_records() -> Result<Vec<ApiRecord>> {
    let logs = output(
        kubectl("obsr").args([
            "logs",
            "--selector=app.kubernetes.io/instance=obsr,app.kubernetes.io/component=api",
            "--container=api",
            "--since=3m",
            "--tail=-1",
        ]),
        "read write-deadline API audit",
    )
    .await?;
    let mut records = Vec::new();
    for line in std::str::from_utf8(&logs.stdout)?.lines() {
        if !line.contains("MCP internal write") {
            continue;
        }
        let entry: Value =
            serde_json::from_str(line).context("invalid MCP internal write audit line")?;
        let fields = &entry["fields"];
        if fields["message"] == "MCP internal write"
            && fields["tool"] == TOOL
            && fields["action"] == ACTION
        {
            records.push(ApiRecord::deserialize(fields).context("invalid write audit fields")?);
        }
    }
    Ok(records)
}

struct Postgres {
    primary: String,
}

impl Postgres {
    async fn primary() -> Result<Self> {
        let pods = output(
            kubectl("obsr-deps").args([
                "get",
                "pods",
                "--selector=cnpg.io/cluster=obsr-pg,cnpg.io/instanceRole=primary",
                "-o",
                "json",
            ]),
            "locate owned PostgreSQL primary",
        )
        .await?;
        let pods: Value = serde_json::from_slice(&pods.stdout)?;
        let Some([pod]) = pods["items"].as_array().map(Vec::as_slice) else {
            bail!("expected one owned PostgreSQL primary");
        };
        ensure!(
            pod["metadata"]["deletionTimestamp"].is_null(),
            "owned PostgreSQL primary is terminating"
        );
        let primary = pod["metadata"]["name"]
            .as_str()
            .context("owned PostgreSQL primary has no name")?
            .to_owned();
        Ok(Self { primary })
    }

    fn psql(&self, interactive: bool) -> Command {
        let mut command = kubectl("obsr-deps");
        command.arg("exec");
        if interactive {
            command.arg("-i");
        }
        command.args([
            &self.primary,
            "-c",
            "postgres",
            "--",
            "psql",
            "--no-psqlrc",
            "-qAtw",
            "-h",
            "/controller/run",
            "-U",
            "postgres",
            "-d",
            "obsr",
            "-v",
            "ON_ERROR_STOP=1",
        ]);
        command
    }

    async fn scalar(&self, sql: &str) -> Result<u64> {
        let result = output(
            self.psql(false)
                .args(["-c", "SET statement_timeout = '3s'", "-c", sql]),
            "read PostgreSQL write-deadline witness",
        )
        .await?;
        std::str::from_utf8(&result.stdout)?
            .trim()
            .parse()
            .context("expected one count from the owned PostgreSQL witness")
    }

    async fn revisions(&self, project: &str) -> Result<u64> {
        // `project` is generated above from a UUID; no external data enters SQL.
        self.scalar(&format!(
            "SELECT count(*) FROM public.meta_revisions r JOIN public.projects p
             ON p.id = r.project_id
             WHERE p.name = '{project}' AND p.deleted_at IS NULL AND r.package_id IS NULL"
        ))
        .await
    }

    async fn lock(&self, project: &str) -> Result<(Child, u64)> {
        let mut child = self
            .psql(true)
            .args(["-v", &format!("project={project}")])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .context("start fixture row-lock transaction")?;
        child
            .stdin
            .as_mut()
            .context("missing fixture lock input")?
            .write_all(
                b"BEGIN;
SET LOCAL statement_timeout = '3s';
SET LOCAL idle_in_transaction_session_timeout = '35s';
SELECT pg_backend_pid() FROM public.projects
WHERE name = :'project' AND deleted_at IS NULL FOR NO KEY UPDATE;\n",
            )
            .await?;
        let mut stdout =
            BufReader::new(child.stdout.take().context("missing fixture lock output")?);
        let mut line = String::new();
        timeout(Duration::from_secs(5), stdout.read_line(&mut line))
            .await
            .context("fixture row-lock readiness timed out")??;
        let pid = line
            .trim()
            .parse()
            .context("fixture row lock was not acquired")?;
        Ok((child, pid))
    }

    async fn await_waiter(&self, lock_pid: u64) -> Result<u64> {
        loop {
            let waiters = self.waiters(lock_pid).await?;
            ensure!(
                waiters <= 1,
                "more than one API backend reached the fixture row"
            );
            if waiters == 1 {
                return Ok(waiters);
            }
            sleep(Duration::from_millis(200)).await;
        }
    }

    async fn waiters(&self, lock_pid: u64) -> Result<u64> {
        self.scalar(&format!(
            "SELECT count(*) FROM pg_stat_activity
             WHERE datname = current_database() AND application_name = 'obsr-api'
               AND wait_event_type = 'Lock' AND {lock_pid} = ANY(pg_blocking_pids(pid))"
        ))
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ApiRecord, Reply, StatusCode, Uuid, WINDOW, check_unknown, json, require_single_commit,
    };

    #[test]
    fn unknown_requires_mcp_tool_deadline_and_matching_trace() {
        let trace = Uuid::from_u128(1);
        let mut reply = Reply {
            status: StatusCode::OK,
            headers: reqwest::header::HeaderMap::new(),
            body: json!({"jsonrpc": "2.0", "id": 1, "result": {
                "isError": true,
                "structuredContent": {
                    "data": {"code": "timeout", "outcome": "unknown"},
                    "truncated": false,
                    "trace_id": trace,
                },
                "content": [{
                    "type": "text",
                    "text": "OBSR write outcome is unknown. Check the target state before retrying.",
                }],
            }}),
        };
        reply
            .headers
            .insert("x-request-id", trace.to_string().parse().unwrap());
        assert_eq!(check_unknown(&reply, WINDOW).unwrap(), trace);

        reply.status = StatusCode::GATEWAY_TIMEOUT;
        assert!(check_unknown(&reply, WINDOW).is_err());
        reply.status = StatusCode::OK;
        reply.body["result"]["structuredContent"]["data"] = json!({"code": "timeout"});
        assert!(check_unknown(&reply, WINDOW).is_err());
        reply.body["result"]["structuredContent"]["data"]["outcome"] = json!("unknown");
        reply.body["result"]["structuredContent"]["trace_id"] = json!(Uuid::from_u128(2));
        assert!(check_unknown(&reply, WINDOW).is_err());
    }

    #[test]
    fn detects_replay_even_if_the_second_attempt_cannot_commit() {
        let trace = Uuid::from_u128(1);
        let other = Uuid::from_u128(2);
        let mut attempts = vec![ApiRecord {
            trace_id: trace,
            status: 200,
            outcome: "succeeded".to_owned(),
        }];
        assert!(require_single_commit(&attempts, trace).is_ok());
        assert!(require_single_commit(&attempts, other).is_err());

        for trace_id in [trace, other] {
            attempts.push(ApiRecord {
                trace_id,
                status: 412,
                outcome: "failed".to_owned(),
            });
            assert!(require_single_commit(&attempts, trace).is_err());
            let _ = attempts.pop();
        }
    }
}
