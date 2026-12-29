use std::{env, path::PathBuf};

use anyhow::{Context as _, Result, bail, ensure};
use serde_json::{Value, json};
use uuid::Uuid;

use super::{
    auth::{Audience, Authority, Role},
    client::Client,
    lifecycle::{
        ARCH, REPO, Tools, commit, create_package, create_project, delete_project, required_env,
        string, submit, target, wait_result,
    },
    native::Proof,
};

mod pg_oracle;
mod queue;

const SPEC: &str = include_str!("../../e2e/fixtures/mcp/probe.spec");
const CANARY_SCRIPT: &[u8] = include_bytes!("../../e2e/fixtures/mcp/canary.sh");
const CANARIES: [&str; 4] = [
    "obsr-mcp-canary-token-33d6eeaf6c01776beb36",
    concat!("-----", "BEGIN", " PRIVATE KEY-----"),
    "b2Jzci1tY3AtY2FuYXJ5LXBlbS1ub3QtYS1rZXk=",
    "THIS_IS_NOT_C",
];
const DEV_PUBLIC_LOG: &str = "OBSR dev fixture ready";
const MISSING: &str = "obsr-mcp-fixture-nonexistent-provider";
const UNRESOLVABLE: &str = "obsr-mcp-unresolvable";
const BACKLOG: &str = "obsr-mcp-backlog";
const UNSTAFFED_POOL: &str = "qa-mcp-no-match";
const FAILING: &str = "obsr-mcp-failing";
// The test compiler emits its errors immediately before the RPM failure
// summary. Two Valkey pages covered only 4.6 KiB in the Kind fixture, even
// when the byte cap was higher. Seek to the last 4 KiB, not the install log.
const FAILURE_TAIL_BYTES: u64 = 4 * 1024;
// The other baseline cases use eight of the ten diagnosis calls.
const FAILURE_PAGES: usize = 2;

fn contains_text(value: &Value, patterns: &[&str]) -> bool {
    let matches = |text: &str| patterns.iter().any(|pattern| text.contains(pattern));
    match value {
        Value::String(text) => matches(text),
        Value::Array(items) => items.iter().any(|item| contains_text(item, patterns)),
        Value::Object(items) => items
            .iter()
            .any(|(key, value)| matches(key) || contains_text(value, patterns)),
        _ => false,
    }
}

fn check_clean(response: &Value) -> Result<()> {
    ensure!(
        !contains_text(response, &CANARIES),
        "diagnostic MCP response disclosed a fixture canary"
    );
    Ok(())
}

async fn probe(tools: &Tools<'_>, args: Value) -> Result<Value> {
    let action = args["action"].as_str().unwrap_or_default().to_owned();
    let response = tools.request("obsr_diag_read", args).await?;
    check_clean(response.body()).with_context(|| format!("obsr_diag_read.{action}"))?;
    response.trace()?;
    response
        .into_success()
        .with_context(|| format!("obsr_diag_read.{action}"))
}

fn proof(result: &Value, action: &'static str, readonly: bool) -> Result<Proof> {
    let trace = string(result, "/structuredContent/trace_id")?.parse()?;
    Proof::new(action, trace, readonly)
}

fn data(reply: &Value) -> &Value {
    &reply["structuredContent"]["data"]
}

struct PublicOracle {
    client: Client,
    identity: super::auth::Identity,
}

impl PublicOracle {
    async fn new() -> Result<Self> {
        let authority = Authority::from_env()?;
        let origin = authority.api_url("/")?;
        let ca = env::var_os("OBSR_MCP_CA").map(PathBuf::from);
        let client = Client::new(origin.as_str(), ca.as_deref())?;
        let identity = authority.human(Role::Admin, Audience::Api).await?;
        Ok(Self { client, identity })
    }

    async fn read(&self, path: &str) -> Result<Vec<u8>> {
        let mut reply = self
            .client
            .http()
            .get(self.client.url(path)?)
            .bearer_auth(self.identity.token())
            .send()
            .await
            .map_err(|error| error.without_url())?;
        ensure!(
            reply.status().is_success(),
            "public fixture read returned {}",
            reply.status()
        );
        let mut bytes = Vec::new();
        while let Some(chunk) = reply.chunk().await.map_err(|error| error.without_url())? {
            ensure!(
                chunk.len() <= (2 * 1024 * 1024) - bytes.len(),
                "diagnostic fixture exceeded read bound"
            );
            bytes.extend_from_slice(&chunk);
        }
        Ok(bytes)
    }

    async fn assert_build(&self, project: &str, package: &str, code: &str) -> Result<()> {
        let path =
            format!("/build/{project}/_result?repository={REPO}&arch={ARCH}&package={package}");
        let bytes = self.read(&path).await?;
        let result = roxmltree::Document::parse(std::str::from_utf8(&bytes)?)?;
        ensure!(
            result.descendants().any(|node| node.has_tag_name("status")
                && node.attribute("package") == Some(package)
                && node.attribute("code") == Some(code)
                && node
                    .parent_element()
                    .is_some_and(|parent| parent.attribute("project") == Some(project)
                        && parent.attribute("repository") == Some(REPO)
                        && parent.attribute("arch") == Some(ARCH))),
            "public build result did not confirm {code} for the diagnostic fixture"
        );
        Ok(())
    }
}

fn sources(data: &Value) -> Result<&[Value]> {
    data["sources"]
        .as_array()
        .map(Vec::as_slice)
        .filter(|items| !items.is_empty())
        .context("diagnostic reply lacks source provenance")
}

fn record(errors: &mut Vec<String>, case: &str, result: Result<()>) {
    if let Err(error) = result {
        errors.push(format!("{case}: {error:#}"));
    }
}

fn finish(errors: &[String]) -> Result<()> {
    ensure!(errors.is_empty(), "{}", errors.join("; "));
    Ok(())
}

async fn prepare(tools: &Tools<'_>, project: &str) -> Result<()> {
    create_project(
        tools,
        project,
        &required_env("OBSR_MCP_RPM_BASE")?,
        "kvm",
        "qa-kvm",
        None,
    )
    .await?;
    let mut errors = Vec::new();
    for (name, dependency, build, constrained) in [
        (
            UNRESOLVABLE,
            format!("BuildRequires:  {MISSING}"),
            ":",
            false,
        ),
        (BACKLOG, String::new(), ":", true),
        (
            FAILING,
            "BuildRequires:  gcc".to_owned(),
            "printf 'int main(void) { return ; THIS_IS_NOT_C }\\n' > broken.c\nLC_ALL=C gcc -fdiagnostics-color=never -c broken.c",
            false,
        ),
    ] {
        let spec = SPEC
            .replace("@NAME@", name)
            .replace("@DEPENDENCY@", &dependency)
            .replace("@BUILD@", build);
        let filename = format!("{name}.spec");
        let files = [
            (filename.as_str(), spec.as_bytes()),
            ("canary.sh", CANARY_SCRIPT),
        ];
        let result = if constrained {
            prepare_backlog(tools, project, name, &files).await
        } else {
            submit(tools, project, name, &files).await
        };
        record(&mut errors, name, result);
    }
    finish(&errors)
}

async fn prepare_backlog(
    tools: &Tools<'_>,
    project: &str,
    package: &str,
    files: &[(&str, &[u8])],
) -> Result<()> {
    create_package(tools, project, package).await?;
    let policy = tools
        .call(
            "obsr_resource_read",
            json!({
                "action": "get_package_resource_policy", "project": project, "package": package
            }),
        )
        .await?;
    // KVM is staffed; the explicit unstaffed pool is the only matcher veto.
    let restricted = tools
        .call(
            "obsr_resource_write",
            json!({
                "action": "put_package_resource_policy", "project": project, "package": package,
                "if_match": string(&policy, "/structuredContent/revision")?,
                "body": json!({"isolation_policy": "kvm", "worker_pool": UNSTAFFED_POOL}).to_string()
            }),
        )
        .await?;
    ensure!(
        restricted
            .pointer("/structuredContent/data/effective/isolation_policy")
            .and_then(Value::as_str)
            == Some("kvm")
            && restricted
                .pointer("/structuredContent/data/effective/worker_pool")
                .and_then(Value::as_str)
                == Some(UNSTAFFED_POOL),
        "MCP backlog policy did not select the unstaffed KVM pool"
    );
    commit(tools, project, package, files).await
}

async fn revision(oracle: &PublicOracle, project: &str, package: &str) -> Result<u64> {
    let response = oracle.read(&format!("/source/{project}/{package}")).await?;
    let doc = roxmltree::Document::parse(std::str::from_utf8(&response)?)?;
    doc.root_element()
        .attribute("rev")
        .and_then(|rev| rev.parse().ok())
        .filter(|rev| *rev > 0)
        .context("fixture has no committed revision")
}

fn stale_explanation(reply: &Value) -> Result<()> {
    let evidence = data(reply);
    ensure!(
        evidence["result"]["result_code"].is_null()
            && evidence["result"]["reasons"]
                .as_array()
                .is_some_and(Vec::is_empty)
            && string(reply, "/content/0/text")?.contains("无法判断"),
        "stale scheduler evidence was presented as decisive"
    );
    Ok(())
}

async fn unresolvable(tools: &Tools<'_>, project: &str, proofs: &mut Vec<Proof>) -> Result<()> {
    wait_result(tools, project, UNRESOLVABLE, &["unresolvable"]).await?;
    let oracle = PublicOracle::new().await?;
    oracle
        .assert_build(project, UNRESOLVABLE, "unresolvable")
        .await?;
    let rev = revision(&oracle, project, UNRESOLVABLE).await?;
    let mut explain = target(project, UNRESOLVABLE, "scheduler_explain");
    explain["rev"] = json!(rev.to_string());
    let reply = probe(tools, explain.clone()).await?;
    let explanation = data(&reply);
    if scheduler_stale(explanation)? {
        stale_explanation(&reply)?;
        bail!("scheduler evidence was stale; cannot verify the missing provider");
    }
    let result = &explanation["result"];
    ensure!(
        result["rev"].as_u64() == Some(rev) && result["result_code"] == "unresolvable",
        "scheduler evidence was not bound to the unresolvable fixture revision"
    );
    let reasons = result["reasons"].as_array().context("no solver reasons")?;
    // A scheduler checkpoint for the current source version must not explain
    // a different source revision. Ask for the immediately preceding revision
    // (zero is the empty pre-commit version for this new package).
    explain["rev"] = json!((rev - 1).to_string());
    let stale = probe(tools, explain).await?;
    ensure!(
        scheduler_stale(data(&stale))?,
        "scheduler treated another revision as current"
    );
    stale_explanation(&stale)?;
    ensure!(
        reasons.iter().any(|reason| {
            reason["kind"] == "missing_provider" && reason["capability"] == MISSING
        }),
        "scheduler evidence did not identify the known missing BuildRequires provider"
    );
    proofs.push(proof(&reply, "obsr_diag_read.scheduler_explain", true)?);
    Ok(())
}

fn scheduler_stale(evidence: &Value) -> Result<bool> {
    Ok(sources(evidence)?
        .iter()
        .any(|source| source["name"] == "scheduler_decision" && source["state"] == "stale"))
}

async fn metric(tools: &Tools<'_>, component: &str) -> Result<Option<Proof>> {
    let response = tools
        .request(
            "obsr_diag_read",
            json!({"action": "metrics", "component": component, "window": "5m"}),
        )
        .await?;
    check_clean(response.body())?;
    if required_env("OBSR_MCP_METRICS_SOURCE")? == "unconfigured" {
        let result = &response.body()["result"];
        let structured = &result["structuredContent"];
        ensure!(
            response.upstream_status() == Some(503)
                && result["isError"] == true
                && structured["code"] == "unavailable"
                && structured.get("data").is_none(),
            "metrics without a configured source must report unavailable, not a numerical zero"
        );
        return Ok(Some(Proof::metrics_unavailable(response.trace()?)));
    }
    if response.upstream_status() == Some(503) {
        return Ok(None);
    }
    let response = response.into_success()?;
    let result = &data(&response)["result"];
    ensure!(
        result["component"] == component
            && result["window"] == "5m"
            && result["value"].as_f64().is_some(),
        "metric response did not contain a scoped numerical observation"
    );
    // A configured metrics source requires an independent sample.
    Ok(None)
}

async fn backlog(tools: &Tools<'_>, project: &str, proofs: &mut Vec<Proof>) -> Result<()> {
    wait_result(tools, project, BACKLOG, &["scheduled"]).await?;
    PublicOracle::new()
        .await?
        .assert_build(project, BACKLOG, "scheduled")
        .await?;
    let census = queue::worker_status_xml().await?;
    let census = roxmltree::Document::parse(&census)?;
    ensure!(
        census.root_element().has_tag_name("workerstatus"),
        "public API did not return a worker census"
    );
    let queue_reply = probe(
        tools,
        json!({"action": "dispatcher_queue", "arch": ARCH, "page_limit": 100}),
    )
    .await?;
    let queue = &data(&queue_reply)["result"];
    ensure!(
        queue["waiting"].as_u64().is_some_and(|count| count > 0)
            && queue["oldest_wait_seconds"]
                .as_i64()
                .is_some_and(|seconds| seconds >= 0),
        "dispatcher did not report a nonempty wait queue and its age"
    );
    let job = queue["jobs"]
        .as_array()
        .and_then(|jobs| {
            jobs.iter().find(|job| {
                job["project"] == project && job["package"] == BACKLOG && job["arch"] == ARCH
            })
        })
        .context("dispatcher queue does not contain the unsatisfiable backlog fixture")?;
    ensure!(
        job["state"] == "scheduled" && job["worker_id"].is_null(),
        "unstaffed pool fixture was unexpectedly assigned to a worker"
    );
    proofs.push(proof(
        &queue_reply,
        "obsr_diag_read.dispatcher_queue",
        true,
    )?);
    ensure!(
        census.descendants().any(|node| {
            matches!(node.tag_name().name(), "idle" | "building")
                && node.attribute("hostarch") == Some(ARCH)
                && node.attribute("workerid").is_some()
        }),
        "public worker census lacks a worker on the fixture architecture"
    );
    let workers = probe(tools, json!({"action": "workers", "arch": ARCH})).await?;
    ensure!(
        data(&workers)["result"].as_array().is_some_and(|items| {
            items
                .iter()
                .any(|worker| worker["reachability"] == "online")
        }),
        "healthy baseline lacks a reachable worker on the backlog architecture"
    );
    proofs.push(proof(&workers, "obsr_diag_read.workers", true)?);
    let daemons = probe(tools, json!({"action": "daemons", "role": "dispatcher"})).await?;
    ensure!(
        data(&daemons)["result"]
            .as_array()
            .is_some_and(|items| { items.iter().any(|daemon| daemon["role"] == "dispatcher") }),
        "daemon snapshot lacks the dispatcher"
    );
    if census.descendants().any(|node| {
        node.has_tag_name("daemon")
            && node.attribute("type") == Some("dispatcher")
            && node.attribute("state") == Some("running")
    }) {
        proofs.push(proof(&daemons, "obsr_diag_read.daemons", true)?);
    }
    let _ = metric(tools, "match_skips").await?;
    Ok(())
}

async fn failed_build(tools: &Tools<'_>, project: &str, proofs: &mut Vec<Proof>) -> Result<()> {
    wait_result(tools, project, FAILING, &["failed"]).await?;
    let oracle = PublicOracle::new().await?;
    oracle.assert_build(project, FAILING, "failed").await?;
    let history = oracle
        .read(&format!(
            "/build/{project}/{REPO}/{ARCH}/_jobhistory?package={FAILING}&code=failed&limit=1"
        ))
        .await?;
    let text = std::str::from_utf8(&history)?;
    let document = roxmltree::Document::parse(text)?;
    let job = document
        .descendants()
        .find(|node| {
            node.has_tag_name("jobhist")
                && node.attribute("package") == Some(FAILING)
                && node.attribute("code") == Some("failed")
        })
        .context("failed attempt absent from job history")?;
    // XML job history carries the source checksum rather than the job ID.
    // Resolve the saved build info against that exact checksum before asking for markers.
    let srcmd5 = job
        .attribute("srcmd5")
        .context("failed job lacks source checksum")?;
    let mut request = target(project, FAILING, "buildinfo_get");
    request["rev"] = json!(srcmd5);
    let buildinfo = tools.call("obsr_build_read", request).await?;
    let saved = &buildinfo["structuredContent"]["data"];
    ensure!(
        saved["srcmd5"] == srcmd5,
        "failed job history and build info disagree on source"
    );
    let job_id = saved["job_id"].as_i64().context("buildinfo lacks job ID")?;
    let attempt = saved["attempt"]
        .as_u64()
        .context("buildinfo lacks attempt")?;
    let log = oracle
        .read(&format!(
            "/build/{project}/{REPO}/{ARCH}/{FAILING}/_log?last=1&nostream=1"
        ))
        .await?;
    let trace = failure_marker(tools, job_id, attempt, &log).await?;
    proofs.push(Proof::new("obsr_diag_read.failures", trace, true)?);
    let storage = probe(tools, json!({"action": "storage", "kind": "repository"})).await?;
    let expected: usize = required_env("OBSR_MCP_REPOSTORE_SHARDS")?.parse()?;
    let shards = data(&storage)["result"]
        .as_array()
        .context("no repository storage observations")?;
    ensure!(
        expected > 0
            && shards.len() == expected
            && shards.iter().all(|row| row["role"] == "repostore")
            && shards
                .iter()
                .filter(|row| row["is_default"] == true)
                .count()
                == 1,
        "repository storage projection differs from the disposable deployment"
    );
    proofs.push(proof(&storage, "obsr_diag_read.storage", true)?);
    proofs.extend(metric(tools, "space").await?);
    Ok(())
}

fn compiler_marker(result: &Value, offset: u64, stop: u64) -> Result<Option<(u64, u64)>> {
    let markers = result["markers"]
        .as_array()
        .context("failure diagnostic omitted the marker list")?;
    let mut first = None;
    for marker in markers {
        ensure!(
            marker["kind"] == "compiler_error",
            "failure diagnostic returned a marker outside the requested category"
        );
        let (start, end) = marker["offset"]
            .as_u64()
            .zip(marker["end_offset"].as_u64())
            .filter(|&(start, end)| offset <= start && start < end && end <= stop)
            .context("failure diagnostic returned a marker outside the scanned log bytes")?;
        first.get_or_insert((start, end));
    }
    Ok(first)
}

async fn failure_marker(tools: &Tools<'_>, job_id: i64, attempt: u64, log: &[u8]) -> Result<Uuid> {
    // Dependency installation can consume several pages before %build starts.
    // The archive size only locates the fixture's tail; diagnostics still have
    // to find the marker in the exact job attempt, not the package's last log.
    let archive_size = log.len() as u64;
    let mut offset = archive_size.saturating_sub(FAILURE_TAIL_BYTES);
    let mut request = json!({
        "action": "failures", "job_id": job_id.to_string(), "attempt": attempt.to_string(),
        "q": "compiler_error", "offset": offset.to_string()
    });
    for _ in 0..FAILURE_PAGES {
        let failures = probe(tools, request.clone()).await?;
        let result = &data(&failures)["result"];
        let stop = result["scanned_to"]
            .as_u64()
            .context("failure result lacks scanned offset")?;
        ensure!(
            result["outcome"] == "failed",
            "failure diagnostic returned a different job outcome"
        );
        ensure!(
            result["offset"].as_u64() == Some(offset) && stop >= offset,
            "failure diagnostic did not continue at the expected log offset"
        );
        let marker = compiler_marker(result, offset, stop)?;
        let state = ["more", "live_tail", "eof", "gap", "expired", "unavailable"]
            .into_iter()
            .find(|state| result["state"] == *state)
            .context("failure diagnostic returned an unknown scan state")?;
        let source = ["valkey", "repostore"]
            .into_iter()
            .find(|source| result["log_source"] == *source);
        let end = result["log_end"].as_u64();
        println!(
            "MCP failure scan: job={job_id}/{attempt} archive_bytes={archive_size} \
             source={source:?} state={state} scanned={offset}..{stop} log_end={end:?} \
             compiler_marker={marker:?}"
        );
        if let Some((start, end)) = marker {
            let line = log
                .get(usize::try_from(start)?..usize::try_from(end)?)
                .and_then(|line| std::str::from_utf8(line).ok())
                .context("diagnostic marker exceeded public log bounds")?;
            ensure!(
                line.contains("broken.c:") && line.contains(": error:"),
                "diagnostic byte range did not point to a compiler error in the independent log"
            );
            return string(&failures, "/structuredContent/trace_id")?
                .parse()
                .context("invalid failed attempt trace");
        }
        let Some(cursor) = failures["structuredContent"]["next_cursor"].as_str() else {
            bail!("failure diagnostic reached {state} without a compiler marker");
        };
        ensure!(stop > offset, "failure cursor did not advance");
        request["cursor"] = json!(cursor);
        offset = stop;
    }
    bail!(
        "failure diagnostic exhausted the {FAILURE_PAGES}-page tail scan without a compiler marker"
    )
}

async fn degraded(tools: &Tools<'_>) -> Result<()> {
    let response = tools
        .request("obsr_diag_read", json!({"action": "workers", "arch": ARCH}))
        .await?;
    check_clean(response.body())?;
    if response.upstream_status() == Some(503) {
        return Ok(());
    }
    let reply = response.into_success()?;
    let observed = data(&reply);
    ensure!(
        observed["partial"] == true
            && sources(observed)?.iter().any(|source| {
                source["name"] == "worker_heartbeats" && source["state"] == "unavailable"
            }),
        "Valkey outage was not reported as unavailable worker heartbeat evidence"
    );
    ensure!(
        observed["result"].as_array().is_some_and(|workers| {
            !workers.is_empty()
                && workers
                    .iter()
                    .all(|worker| worker["reachability"] == "unknown")
        }),
        "Valkey outage was presented as known worker reachability"
    );
    Ok(())
}

pub(super) async fn run(
    client: &Client,
    token: &str,
    project: &str,
    proofs: &mut Vec<Proof>,
) -> Result<()> {
    let project = format!("{project}:diag");
    let stage = env::var("OBSR_MCP_DIAG_STAGE").unwrap_or_else(|_| "prepare".to_owned());
    let tools = Tools::new(
        client,
        token,
        if stage == "normal" { "/readonly" } else { "/" },
    );
    match stage.as_str() {
        "prepare" => prepare(&tools, &project).await,
        "normal" => {
            let mut errors = Vec::new();
            record(
                &mut errors,
                "missing BuildRequires",
                unresolvable(&tools, &project, proofs).await,
            );
            record(
                &mut errors,
                "dispatcher backlog",
                backlog(&tools, &project, proofs).await,
            );
            record(
                &mut errors,
                "failed compilation",
                failed_build(&tools, &project, proofs).await,
            );
            record(
                &mut errors,
                "scheduler queues",
                async {
                    proofs.push(Proof::new(
                        "obsr_diag_read.scheduler_queues",
                        queue::check(&tools).await?,
                        true,
                    )?);
                    Ok(())
                }
                .await,
            );
            finish(&errors)
        }
        "valkey-down" => degraded(&tools).await,
        "cleanup" => delete_project(&tools, &project).await,
        stage => bail!("unknown MCP diagnosis stage {stage}"),
    }
}

type Field = (&'static str, fn(&Value) -> bool);

fn aggregates(result: &Value, collection: &str, fields: &[Field]) -> Result<()> {
    let rows = result[collection]
        .as_array()
        .context("developer PG response lacks a bucket collection")?;
    ensure!(
        rows.len() <= 25,
        "developer PG aggregation exceeded the requested page size"
    );
    for row in rows {
        let object = row
            .as_object()
            .context("developer PG row is not an aggregate")?;
        ensure!(
            object.len() == fields.len()
                && fields
                    .iter()
                    .all(|(key, valid)| { object.get(*key).is_some_and(valid) }),
            "developer PG row contains unexpected or unredacted fields"
        );
    }
    Ok(())
}

fn count(value: &Value) -> bool {
    value.as_u64().is_some()
}

fn label(value: &Value) -> bool {
    value.as_str().is_some_and(|label| {
        !label.is_empty()
            && label.len() <= 40
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"_ -".contains(&byte))
    })
}

fn pg_result(reply: &Value, action: &str) -> Result<()> {
    let observed = data(reply);
    sources(observed)?;
    let result = &observed["result"];
    let fields = result
        .as_object()
        .context("developer PG result was not aggregated")?;
    match action {
        "pg_activity" => {
            ensure!(fields.len() == 1, "unexpected developer activity data");
            aggregates(
                result,
                "items",
                &[
                    ("state", label),
                    ("wait_type", label),
                    ("duration_bucket", |value| {
                        value.as_str().is_some_and(|value| {
                            ["<1s", "1-10s", "10-60s", ">=60s", "unknown"].contains(&value)
                        })
                    }),
                    ("session_count", count),
                ],
            )
        }
        "pg_locks" => {
            ensure!(
                fields.len() == 1 && observed["partial"] == true,
                "unexpected developer lock data"
            );
            aggregates(
                result,
                "items",
                &[
                    ("mode", label),
                    ("granted", Value::is_boolean),
                    ("lock_count", count),
                ],
            )
        }
        "pg_backlog" => {
            ensure!(fields.len() == 2, "unexpected developer backlog data");
            aggregates(result, "jobs", &[("state", label), ("job_count", count)])?;
            aggregates(
                result,
                "events",
                &[("pending_events", count), ("consumer_count", count)],
            )
        }
        _ => bail!("unknown PG diagnostic action"),
    }
}

pub(super) async fn dev(client: &Client, token: &str, proofs: &mut Vec<Proof>) -> Result<()> {
    let tools = Tools::new(client, token, "/readonly");
    // The adjacent grant matrix calls pg_activity once for this principal and
    // endpoint. The time window may have elapsed since then, so both states
    // (four calls left or five calls left) are valid.
    for (accepted, action) in [
        "pg_activity",
        "pg_locks",
        "pg_backlog",
        "pg_activity",
        "pg_activity",
        "pg_activity",
    ]
    .into_iter()
    .enumerate()
    {
        let reply = tools
            .request(
                "obsr_diag_dev_read",
                json!({"action": action, "page_limit": 100}),
            )
            .await?;
        check_clean(reply.body())?;
        if reply.admission_retry_after().is_some() {
            ensure!(
                (4..=5).contains(&accepted),
                "developer diagnostic quota rejected call at {accepted} observed successes"
            );
            return Ok(());
        }
        let trace = reply.trace()?;
        let reply = reply
            .into_success()
            .with_context(|| format!("developer PG probe {action}"))?;
        pg_result(&reply, action)?;
        if accepted < 3 {
            pg_oracle::check(action, data(&reply))?;
            let key = [
                "obsr_diag_dev_read.pg_activity",
                "obsr_diag_dev_read.pg_locks",
                "obsr_diag_dev_read.pg_backlog",
            ][accepted];
            proofs.push(Proof::new(key, trace, true)?);
        }
    }
    bail!("developer diagnostic quota admitted six calls without an HTTP 429 and Retry-After")
}

pub(super) async fn dev_kube(client: &Client, token: &str, proofs: &mut Vec<Proof>) -> Result<()> {
    let oracle = super::private_read("dev-kube.json")?;
    let fixture: Value = serde_json::from_str(&oracle).context("parse kubectl oracle")?;
    let expected = &fixture["pod"];
    let field = |key: &str| {
        expected[key]
            .as_str()
            .filter(|value| !value.is_empty())
            .with_context(|| format!("kubectl oracle lacks pod {key}"))
    };
    let namespace = field("namespace")?;
    let pod = field("name")?;
    let uid = field("uid")?;
    let job = &expected["owner_job"];
    ensure!(
        ["name", "uid"]
            .into_iter()
            .all(|key| job[key].as_str().is_some_and(|value| !value.is_empty())),
        "kubectl oracle lacks the controlling Job identity"
    );
    let expected_events = fixture["events"]
        .as_array()
        .filter(|events| !events.is_empty())
        .context("kubectl oracle lacks fixture events")?;

    // Use the read/write mode's independent admin quota. Its permission
    // matrix uses one call; the read-only quota is tested separately by PG.
    let tools = Tools::new(client, token, "/");
    let mut errors = Vec::new();
    record(
        &mut errors,
        "pods",
        async {
            let (result, trace) = kube_probe(
                &tools,
                json!({"action": "pods", "namespace": namespace, "pod_uid": uid}),
            )
            .await?;
            let items = result["items"].as_array().context("missing pod list")?;
            let [observed] = items.as_slice() else {
                bail!("expected exactly one Pod for the kubectl fixture UID");
            };
            let containers = observed["containers"]
                .as_array()
                .context("missing fixture container status")?;
            let [service] = containers.as_slice() else {
                bail!("expected exactly one fixture container");
            };
            ensure!(
                observed["name"] == pod
                    && observed["uid"] == uid
                    && observed["owner_job"] == *job
                    && observed["workload"] == "source_service"
                    && observed["phase"] == "Succeeded"
                    && service["name"] == "service"
                    && service["state"] == "terminated"
                    && service["exit_code"] == 0,
                "Pod result did not match the completed Job and Pod observed by kubectl"
            );
            proofs.push(Proof::new("obsr_diag_dev_read.pods", trace, false)?);
            Ok(())
        }
        .await,
    );
    record(
        &mut errors,
        "events",
        async {
            // A pod_uid filter would omit the owning Job's events.
            let (result, trace) = kube_probe(
                &tools,
                json!({"action": "events", "namespace": namespace, "page_limit": 100}),
            )
            .await?;
            let events = result["items"].as_array().context("missing event list")?;
            let pod_ref = json!({"kind": "Pod", "name": pod, "uid": uid});
            let job_ref = json!({"kind": "Job", "name": job["name"], "uid": job["uid"]});
            let fields = [
                "type",
                "reason",
                "count",
                "first_seen",
                "last_seen",
                "involved",
            ];
            ensure!(
                events.iter().all(|event| {
                    event.as_object().is_some_and(|object| {
                        object.len() == fields.len()
                            && fields.iter().all(|key| object.contains_key(*key))
                    }) && event["count"].as_u64().is_some_and(|count| count > 0)
                        && (event["involved"] == pod_ref || event["involved"] == job_ref)
                }),
                "event result contained a non-projected or unrelated event"
            );
            for (involved, reason) in [(&pod_ref, "Started"), (&job_ref, "SuccessfulCreate")] {
                ensure!(
                    expected_events.iter().any(|expected| {
                        expected["involved"] == *involved
                            && expected["reason"] == reason
                            && expected["type"] == "Normal"
                            && events.iter().any(|observed| {
                                ["involved", "reason", "type"]
                                    .into_iter()
                                    .all(|key| observed[key] == expected[key])
                            })
                    }),
                    "no event matched kubectl for the fixture's {reason} reason"
                );
            }
            proofs.push(Proof::new("obsr_diag_dev_read.events", trace, false)?);
            Ok(())
        }
        .await,
    );
    record(
        &mut errors,
        "container_log",
        async {
            let (result, trace) = kube_probe(
                &tools,
                json!({
                    "action": "container_log",
                    "namespace": namespace,
                    "pod": pod,
                    "pod_uid": uid,
                    "container": "service",
                }),
            )
            .await?;
            ensure!(
                result["lines"] == json!([DEV_PUBLIC_LOG, "token=<redacted>"])
                    && result["redacted"] == true
                    && result["truncated"] == false
                    && result["omitted_lines"] == 0,
                "container log did not retain the public fixture line and redact the canary"
            );
            proofs.push(Proof::new(
                "obsr_diag_dev_read.container_log",
                trace,
                false,
            )?);
            Ok(())
        }
        .await,
    );
    finish(&errors)
}

async fn kube_probe(tools: &Tools<'_>, args: Value) -> Result<(Value, Uuid)> {
    let reply = tools.request("obsr_diag_dev_read", args).await?;
    check_clean(reply.body())?;
    let trace = reply.trace()?;
    let mut reply = reply.into_success()?;
    let snapshot = &mut reply["structuredContent"]["data"];
    let [source] = sources(snapshot)? else {
        bail!("expected only Kubernetes provenance");
    };
    ensure!(
        source["name"] == "kubernetes_dev"
            && source["state"] == "fresh"
            && snapshot["partial"] == false,
        "Kubernetes developer diagnostic did not return a fresh, complete snapshot"
    );
    Ok((snapshot["result"].take(), trace))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compiler_marker_must_be_wholly_inside_the_requested_page() {
        let mut result = json!({
            "markers": [{"kind": "compiler_error", "offset": 280_000, "end_offset": 280_080}]
        });
        assert_eq!(
            compiler_marker(&result, 270_000, 280_080).unwrap(),
            Some((280_000, 280_080))
        );
        assert!(compiler_marker(&result, 280_001, 280_080).is_err());
        assert!(compiler_marker(&result, 270_000, 280_079).is_err());
        result["markers"][0]["kind"] = json!("rpm_script_exit");
        assert!(compiler_marker(&result, 270_000, 280_080).is_err());
    }
}
