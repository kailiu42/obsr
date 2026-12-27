use std::{env, path::PathBuf};

use anyhow::{Context as _, Result, anyhow, ensure};
use roxmltree::{Document, Node};
use serde_json::json;
use uuid::Uuid;

use super::{ARCH, Tools, check_clean, sources};
use crate::mcp::{
    auth::{Audience, Authority, Identity, Role},
    client::Client,
};

const COUNTERS: [&str; 5] = ["high", "med", "low", "next", "notready"];

struct WorkerStatusApi {
    client: Client,
    identity: Identity,
}

impl WorkerStatusApi {
    async fn connect() -> Result<Self> {
        let authority = Authority::from_env()?;
        let ca = env::var_os("OBSR_MCP_CA").map(PathBuf::from);
        let origin = authority.api_url("/")?;
        let client = Client::new(origin.as_str(), ca.as_deref())?;
        let identity = authority.human(Role::Admin, Audience::Api).await?;
        Ok(Self { client, identity })
    }

    async fn read(&self) -> Result<String> {
        let response = self
            .client
            .http()
            .get(self.client.url("/build/_workerstatus")?)
            .bearer_auth(self.identity.token())
            .send()
            .await
            .map_err(|_| anyhow!("public workerstatus request failed"))?;
        ensure!(
            response.status() == reqwest::StatusCode::OK,
            "public workerstatus returned HTTP {}",
            response.status()
        );
        response
            .text()
            .await
            .map_err(|_| anyhow!("could not read public workerstatus XML"))
    }
}

pub(super) async fn worker_status_xml() -> Result<String> {
    WorkerStatusApi::connect().await?.read().await
}

#[derive(Debug, PartialEq, Eq)]
struct Queue {
    started_at: u64,
    counters: [u64; COUNTERS.len()],
}

fn unique<'a, 'input>(
    mut nodes: impl Iterator<Item = Node<'a, 'input>>,
    label: &str,
) -> Result<Node<'a, 'input>> {
    let node = nodes
        .next()
        .with_context(|| format!("public workerstatus lacks {label}"))?;
    ensure!(
        nodes.next().is_none(),
        "public workerstatus duplicated {label}"
    );
    Ok(node)
}

fn number(node: Node<'_, '_>, name: &str) -> Result<u64> {
    node.attribute(name)
        .and_then(|value| value.parse().ok())
        .with_context(|| format!("public workerstatus lacks numeric {name}"))
}

fn queue(xml: &str) -> Result<Queue> {
    let doc = Document::parse(xml).map_err(|_| anyhow!("invalid public workerstatus XML"))?;
    let root = doc.root_element();
    ensure!(
        root.has_tag_name("workerstatus"),
        "unexpected public workerstatus root"
    );
    let scheduler = unique(
        root.children()
            .filter(|node| node.has_tag_name("partition"))
            .flat_map(|partition| partition.children())
            .filter(|node| {
                node.has_tag_name("daemon")
                    && node.attribute("type") == Some("scheduler")
                    && node.attribute("arch") == Some(ARCH)
            }),
        "the fixture-architecture scheduler",
    )?;
    ensure!(
        scheduler.attribute("state") == Some("running"),
        "public workerstatus scheduler is not running on the fixture architecture"
    );
    let priorities = unique(
        scheduler
            .children()
            .filter(|node| node.has_tag_name("queue")),
        "the scheduler priority queue",
    )?;
    let blocked = unique(
        root.children()
            .filter(|node| node.has_tag_name("blocked") && node.attribute("arch") == Some(ARCH)),
        "the fixture-architecture blocked count",
    )?;
    Ok(Queue {
        started_at: number(scheduler, "starttime")?,
        counters: [
            number(priorities, "high")?,
            number(priorities, "med")?,
            number(priorities, "low")?,
            number(priorities, "next")?,
            number(blocked, "jobs")?,
        ],
    })
}

pub(super) async fn check(tools: &Tools<'_>) -> Result<Uuid> {
    let api = WorkerStatusApi::connect().await?;
    let before = queue(&api.read().await?)?;
    let reply = tools
        .reply(
            "obsr_diag_read",
            json!({"action": "scheduler_queues", "arch": ARCH}),
        )
        .await?;
    check_clean(&reply.body)?;
    let data = reply.data()?;
    let after = queue(&api.read().await?)?;
    ensure!(
        before == after,
        "public scheduler identity or queue counters changed across the MCP observation"
    );

    // The public census covers the running scheduler and five queue counters.
    // It does not expose the election epoch or queue age; check only their
    // shape and provenance here, not their independently observed values.
    let result = &data["result"];
    check_provenance(data)?;
    ensure!(
        result["epoch"].as_i64().is_some_and(|epoch| epoch > 0)
            && result
                .get("oldest_wait_seconds")
                .is_some_and(|age| age.is_null() || age.as_u64().is_some()),
        "scheduler queue lacks a valid epoch or nullable queue age"
    );
    for (field, expected) in COUNTERS.into_iter().zip(before.counters) {
        ensure!(
            result[field].as_u64() == Some(expected),
            "scheduler queue counter {field} did not match public workerstatus"
        );
    }
    reply.trace()
}

fn check_provenance(data: &serde_json::Value) -> Result<()> {
    let sources = sources(data)?;
    let heartbeat = sources
        .iter()
        .find(|source| source["name"] == "scheduler_heartbeat")
        .context("scheduler heartbeat provenance missing")?;
    let age = sources
        .iter()
        .find(|source| source["name"] == "scheduler_queue_age")
        .context("scheduler age provenance missing")?;
    let observed = |source: &serde_json::Value| {
        source["observed_at"]
            .as_str()
            .is_some_and(|at| !at.is_empty())
    };
    ensure!(
        sources.len() == 2 && heartbeat["state"] == "fresh" && observed(heartbeat),
        "scheduler queue counters lack fresh heartbeat provenance"
    );
    let value = data["result"]
        .get("oldest_wait_seconds")
        .context("queue omitted age field")?;
    let valid = match age["state"].as_str() {
        Some("fresh") => {
            observed(age) && data["partial"] == false && (value.is_null() || value.is_u64())
        }
        Some("stale") => observed(age) && data["partial"] == true && value.is_null(),
        Some("unavailable") => {
            age["observed_at"].is_null() && data["partial"] == true && value.is_null()
        }
        _ => false,
    };
    ensure!(
        valid,
        "scheduler reported a queue age without valid provenance"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fresh_public_counters_do_not_make_unavailable_age_numeric() -> Result<()> {
        let mut data = json!({
            "partial": true, "result": {"oldest_wait_seconds":null},
            "sources": [
                {"name":"scheduler_heartbeat","state":"fresh","observed_at":"2026-12-01T00:00:00Z"},
                {"name":"scheduler_queue_age","state":"unavailable","observed_at":null}
            ]
        });
        check_provenance(&data)?;
        data["result"]["oldest_wait_seconds"] = json!(0);
        assert!(check_provenance(&data).is_err());
        Ok(())
    }

    #[test]
    fn queue_uses_only_the_requested_architecture() -> Result<()> {
        let xml = r#"<workerstatus>
            <blocked arch="i586" jobs="90"/>
            <blocked arch="x86_64" jobs="50"/>
            <partition>
                <daemon type="scheduler" arch="i586" state="running" starttime="1">
                    <queue high="91" med="92" low="93" next="94"/>
                </daemon>
                <daemon type="scheduler" arch="x86_64" state="running" starttime="2">
                    <queue high="10" med="20" low="30" next="40"/>
                </daemon>
            </partition>
        </workerstatus>"#;
        assert_eq!(
            queue(xml)?,
            Queue {
                started_at: 2,
                counters: [10, 20, 30, 40, 50],
            }
        );
        assert!(queue(&xml.replace(r#"<blocked arch="x86_64" jobs="50"/>"#, "")).is_err());
        Ok(())
    }
}
