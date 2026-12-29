use std::{env, path::PathBuf, time::Duration};

use anyhow::{Context as _, Result, ensure};
use reqwest::{Method, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::{
    process::Command,
    time::{sleep, timeout},
};

use super::super::super::handoff;
use super::super::{Audience, Client, Role};
use super::{
    ARCH, Api, Attempt, PACKAGE, REPO, SPEC, Target, Tools, WRITE, lifecycle, present, until,
};

const ACTION: &str = "send_sysrq";
const FIXTURE: &str = "obsr-differential-sysrq";
const NODE: &str = "obsr-dev-control-plane";
const EVENT: &str = "sysrq_dispatch";
const STAGE: &str = "queued_to_worker_stream";
const DENIAL: &str = "execute_cmd_no_permission";
// A task-state diagnostic, never a state-changing key. The oracle is the
// dispatcher event for the owned attempt, not guest execution.
const DIAGNOSTIC: &str = "t";

pub(super) fn enabled() -> bool {
    env::var("OBSR_MCP_SYSRQ_DISPATCH").as_deref() == Ok("1")
}

#[derive(Serialize)]
pub(in crate::mcp) struct DispatchEvidence {
    fixture: String,
    worker: &'static str,
    package: &'static str,
    event: &'static str,
    stage: &'static str,
    mcp: ControlEvidence,
    public: ControlEvidence,
    kvm_execution: &'static str,
}

#[derive(Serialize)]
struct ControlEvidence {
    project: String,
    job_id: i64,
    attempt: u32,
    denial_transport_http: u16,
    denial_code: &'static str,
    queue_events_before_authorized_request: usize,
    queue_events_after_authorized_request: usize,
}

#[derive(Deserialize)]
struct Current {
    #[serde(flatten)]
    identity: Attempt,
    worker_id: String,
}

#[derive(Deserialize)]
struct Resources {
    current: Option<Current>,
}

async fn active(api: &Api<'_>, target: Target<'_>) -> Result<Option<Attempt>> {
    if target.status(api).await?.as_deref() != Some("building") {
        return Ok(None);
    }
    let bytes = api.get(&target.resource_history()).await?.bytes;
    let resources: Resources = serde_json::from_slice(&bytes)?;
    if let Some(current) = resources.current {
        ensure!(
            current.worker_id == NODE
                && current.identity.job_id > 0
                && current.identity.attempt > 0,
            "SysRq fixture is not assigned to the owned Kind worker"
        );
        Ok(Some(current.identity))
    } else {
        Ok(None)
    }
}

async fn queue_count(active: Attempt) -> Result<usize> {
    let output = timeout(
        Duration::from_secs(8),
        Command::new("kubectl")
            .args([
                "--context",
                "kind-obsr-dev",
                "--namespace",
                "obsr",
                "--request-timeout=5s",
                "logs",
                "--selector=app.kubernetes.io/instance=obsr,app.kubernetes.io/component=dispatcher",
                "--container=dispatcher",
                "--since=5m",
                "--tail=-1",
            ])
            .kill_on_drop(true)
            .output(),
    )
    .await
    .context("dispatcher log read timed out")?
    .context("read stock Kind dispatcher logs")?;
    ensure!(output.status.success(), "dispatcher log read failed");
    let mut count = 0;
    for line in output.stdout.split(|byte| *byte == b'\n') {
        let Ok(entry) = serde_json::from_slice::<Value>(line) else {
            continue;
        };
        let fields = &entry["fields"];
        if fields["event"] == EVENT
            && fields["stage"] == STAGE
            && fields["job_id"] == active.job_id
            && fields["attempt"] == active.attempt
        {
            count += 1;
        }
    }
    Ok(count)
}

async fn native_assignment(attempt: Attempt) -> Result<()> {
    let output = timeout(
        Duration::from_secs(8),
        Command::new("kubectl")
            .args([
                "--context",
                "kind-obsr-dev",
                "--namespace",
                "obsr-workers",
                "--request-timeout=5s",
                "logs",
                "daemonset/obsr-worker",
                "--container=worker",
                "--since=5m",
            ])
            .kill_on_drop(true)
            .output(),
    )
    .await
    .context("native worker log read timed out")??;
    ensure!(
        output.status.success()
            && output.stdout.split(|byte| *byte == b'\n').any(|line| {
                let Ok(entry) = serde_json::from_slice::<Value>(line) else {
                    return false;
                };
                let fields = &entry["fields"];
                fields["engine"] == "native-kvm"
                    && fields["job_id"] == attempt.job_id
                    && fields["attempt"] == attempt.attempt
            }),
        "owned SysRq attempt lacks a matching native KVM assignment"
    );
    Ok(())
}

enum Control<'a> {
    Mcp(&'a Tools<'a>, &'a Client),
    Public,
}

async fn exercise(
    api: &Api<'_>,
    target: Target<'_>,
    control: Control<'_>,
) -> Result<ControlEvidence> {
    let path = format!(
        "/build/{}?cmd=sendsysrq&repository={REPO}&arch={ARCH}&package={FIXTURE}&sysrq={DIAGNOSTIC}",
        target.project
    );
    let mut args = json!({
        "action": ACTION,
        "project": target.project,
        "repository": [REPO],
        "arch": [ARCH],
        "package": [FIXTURE],
        "sysrq": DIAGNOSTIC,
    });
    let (client, audience) = match control {
        Control::Mcp(_, client) => (client, Audience::ReadWrite),
        Control::Public => (&api.client, Audience::Api),
    };
    let bob = api.authority.human(Role::Bob, audience).await?;
    let spec = SPEC
        .replace(PACKAGE, FIXTURE)
        .replace("%build\n", "%build\nsleep 30\n");
    ensure!(
        !present(api, &format!("{}/_meta", target.source())).await?,
        "SysRq fixture package already exists"
    );
    target.submit(api, &spec).await?;
    let attempt = until(|| active(api, target))
        .await?
        .context("no running owned native KVM SysRq fixture attempt")?;
    native_assignment(attempt).await?;
    ensure!(
        queue_count(attempt).await? == 0,
        "unexpected dispatcher event before the SysRq controls"
    );
    let expected = json!([{
        "scope":"build", "project":target.project, "repository":REPO, "arch":ARCH,
        "items":[{"package":FIXTURE, "job_id":attempt.job_id, "attempt":attempt.attempt}],
    }]);
    let denial_transport_http = match control {
        Control::Mcp(tools, _) => {
            let preview = tools.call(WRITE, args.clone()).await?;
            let confirmation = &preview["structuredContent"]["data"]["confirmation"];
            ensure!(
                confirmation["targets"] == expected,
                "SysRq preview did not select exactly the owned attempt"
            );
            args["confirmation_id"] = json!(lifecycle::string(
                &preview,
                "/structuredContent/data/confirmation/id"
            )?);
            let denied = client
                .rpc(
                    "/",
                    Some(bob.token()),
                    "tools/call",
                    json!({"name":WRITE,"arguments":&args}),
                )
                .await?;
            handoff::rejected(&denied, DENIAL)?;
            denied.status.as_u16()
        }
        Control::Public => {
            let denied = client
                .http()
                .post(client.url(&path)?)
                .bearer_auth(bob.token())
                .send()
                .await
                .map_err(reqwest::Error::without_url)?;
            ensure!(
                denied.status() == StatusCode::FORBIDDEN
                    && denied
                        .headers()
                        .get("x-opensuse-errorcode")
                        .is_some_and(|code| code == DENIAL),
                "expected public SysRq authorization denial {DENIAL}, got HTTP {}",
                denied.status()
            );
            denied.status().as_u16()
        }
    };
    // Give an erroneous notification a chance to reach the independent observer
    // before the authorized request can contribute an event.
    sleep(Duration::from_secs(1)).await;
    let before = queue_count(attempt).await?;
    ensure!(
        before == 0 && active(api, target).await? == Some(attempt),
        "SysRq denial or preview was not side-effect free, or the fixture attempt changed"
    );
    match control {
        Control::Mcp(tools, _) => {
            let receipt = tools.call(WRITE, args).await?;
            let data = &receipt["structuredContent"]["data"];
            ensure!(
                data["outcome"] == "completed"
                    && data["targets"] == expected
                    && data["reports"] == json!([[{"outcome":"accepted"}]]),
                "confirmed SysRq did not accept exactly the owned attempt"
            );
        }
        Control::Public => {
            let response = api.request(Method::POST, &path, None).await?;
            ensure!(
                response.status() == StatusCode::OK,
                "public SysRq returned HTTP {}",
                response.status()
            );
            let body = Api::representation(response).await?;
            let xml = roxmltree::Document::parse(std::str::from_utf8(&body.bytes)?)?;
            let status = xml.root_element();
            ensure!(
                status.has_tag_name("status") && status.attribute("code") == Some("ok"),
                "public SysRq did not return the OBS success status"
            );
        }
    }
    timeout(Duration::from_secs(8), async {
        loop {
            if queue_count(attempt).await? > 0 {
                break Ok::<_, anyhow::Error>(());
            }
            sleep(Duration::from_millis(250)).await;
        }
    })
    .await
    .context("no matching successful dispatcher queue event after SysRq")??;
    sleep(Duration::from_secs(1)).await;
    let after = queue_count(attempt).await?;
    ensure!(
        after == 1 && active(api, target).await? == Some(attempt),
        "SysRq did not leave exactly one dispatcher event for the unchanged running attempt"
    );
    Ok(ControlEvidence {
        project: target.project.to_owned(),
        job_id: attempt.job_id,
        attempt: attempt.attempt,
        denial_transport_http,
        denial_code: DENIAL,
        queue_events_before_authorized_request: before,
        queue_events_after_authorized_request: after,
    })
}

pub(super) async fn run(
    api: &Api<'_>,
    endpoints: (&Tools<'_>, &Tools<'_>),
    targets: [Target<'_>; 2],
) -> Result<DispatchEvidence> {
    let provider = env::var("KIND_EXPERIMENTAL_PROVIDER");
    ensure!(
        enabled()
            && matches!(
                provider.as_deref(),
                Ok("docker" | "podman") | Err(env::VarError::NotPresent)
            )
            && env::var("OBSR_MCP_RESOLVE").as_deref() == Ok("127.0.0.1"),
        "SysRq requires owned Kind with a native KVM build worker"
    );
    let project = env::var("OBSR_MCP_PROJECT").context("missing owned SysRq fixture prefix")?;
    ensure!(
        project.strip_prefix("obsr-mcp-").is_some_and(|suffix| {
            suffix.len() == 16 && suffix.bytes().all(|byte| byte.is_ascii_hexdigit())
        }) && targets[0].project == format!("{project}-diff-both-mcp-build-control")
            && targets[1].project == format!("{project}-diff-both-web-build-control"),
        "SysRq target projects are not the owned build-control twins"
    );
    let ca = PathBuf::from(env::var_os("OBSR_MCP_CA").context("missing stock Kind edge CA")?);
    let client = Client::new(&env::var("OBSR_MCP_URL")?, Some(&ca))?;
    ensure!(
        client.url("/")?.scheme() == "https" && api.client.url("/")?.scheme() == "https",
        "SysRq requires the local HTTPS fixture edge"
    );
    let [mcp, public] = targets.map(|target| Target {
        package: FIXTURE,
        ..target
    });
    // The stock worker may have only one slot. Do not wait on both attempts at once.
    let mcp = exercise(api, mcp, Control::Mcp(endpoints.0, &client))
        .await
        .context("MCP SysRq control")?;
    let public = exercise(api, public, Control::Public)
        .await
        .context("public SysRq control")?;
    ensure!(
        mcp.job_id != public.job_id,
        "SysRq twins selected the same job"
    );
    Ok(DispatchEvidence {
        fixture: project,
        worker: NODE,
        package: FIXTURE,
        event: EVENT,
        stage: STAGE,
        mcp,
        public,
        kvm_execution: "not_observed",
    })
}
