use std::env;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use reqwest::{Certificate, Client, StatusCode, Url};
use roxmltree::{Document, Node};
use tokio::{fs, process::Command, sync::Mutex, time::timeout};

#[derive(Debug)]
pub(super) struct Status {
    pub(super) clients: usize,
    idle: Vec<String>,
    building: Vec<(String, String)>,
    away: Vec<String>,
    down: Vec<String>,
}

impl Status {
    pub(super) fn parse(xml: &str) -> Result<Self> {
        let document = Document::parse(xml).context("workerstatus is not well-formed XML")?;
        let root = document.root_element();
        ensure!(
            root.tag_name().name() == "workerstatus" && root.tag_name().namespace().is_none(),
            "expected <workerstatus>, got <{}>",
            root.tag_name().name()
        );
        let mut status = Self {
            clients: required(root, "clients")?
                .parse()
                .context("clients count")?,
            idle: Vec::new(),
            building: Vec::new(),
            away: Vec::new(),
            down: Vec::new(),
        };
        let mut partitions = 0;
        for node in root.children().filter(Node::is_element) {
            match node.tag_name().name() {
                "idle" => status.idle.push(worker_id(node)?.into()),
                "building" => {
                    required(node, "project")?;
                    required(node, "repository")?;
                    required(node, "arch")?;
                    required(node, "starttime")?
                        .parse::<u64>()
                        .context("building starttime")?;
                    status
                        .building
                        .push((worker_id(node)?.into(), required(node, "package")?.into()));
                }
                "away" => status.away.push(worker_id(node)?.into()),
                "down" => status.down.push(worker_id(node)?.into()),
                "partition" => partitions += 1,
                _ => {}
            }
        }
        ensure!(
            partitions == 1,
            "expected one daemon partition, got {partitions}"
        );
        ensure!(
            status.clients == status.idle.len() + status.building.len(),
            "clients={} does not count {} idle + {} building entries",
            status.clients,
            status.idle.len(),
            status.building.len()
        );
        Ok(status)
    }

    pub(super) fn idle(&self, worker: &str) -> bool {
        self.idle.iter().any(|id| id == worker)
    }

    pub(super) fn building(&self, worker: &str, package: &str) -> bool {
        self.building
            .iter()
            .any(|(id, name)| id == worker && name == package)
    }

    pub(super) fn away(&self, worker: &str) -> bool {
        self.away.iter().any(|id| id == worker)
    }

    pub(super) fn down(&self, worker: &str) -> bool {
        self.down.iter().any(|id| id == worker)
    }

    pub(super) fn withdrawn(&self, worker: &str) -> Result<()> {
        ensure!(
            !self.idle(worker),
            "<idle> reappeared for withdrawn worker {worker}"
        );
        Ok(())
    }
}

fn required<'document>(node: Node<'document, '_>, name: &str) -> Result<&'document str> {
    node.attribute(name)
        .filter(|value| !value.is_empty())
        .with_context(|| format!("<{}> is missing {name}", node.tag_name().name()))
}

fn worker_id<'document>(node: Node<'document, '_>) -> Result<&'document str> {
    required(node, "hostarch")?;
    required(node, "workerid")
}

pub(super) struct Api {
    origin: Url,
    client: Client,
    token: Mutex<String>,
    report: PathBuf,
}

impl Api {
    pub(super) async fn from_env() -> Result<Self> {
        let origin = Url::parse(&env::var("OBSR_DRAIN_API")?)?;
        let host = origin.host_str().context("drain API has no hostname")?;
        let ca = fs::read(env::var_os("OBSR_DRAIN_CA").context("OBSR_DRAIN_CA")?).await?;
        let client = Client::builder()
            .add_root_certificate(Certificate::from_pem(&ca)?)
            .resolve(host, SocketAddr::from((Ipv4Addr::LOCALHOST, 8443)))
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(10))
            .build()?;
        let token = Mutex::new(login(&origin).await?);
        let report = PathBuf::from(env::var_os("OBSR_DRAIN_REPORT").context("OBSR_DRAIN_REPORT")?);
        Ok(Self {
            origin,
            client,
            token,
            report,
        })
    }

    pub(super) async fn snapshot(&self, label: &str) -> Result<Status> {
        static SEQUENCE: AtomicUsize = AtomicUsize::new(0);
        ensure!(
            !label.is_empty()
                && label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_')),
            "invalid snapshot label: {label}"
        );
        let url = self.origin.join("/build/_workerstatus")?;
        let mut token = self.token.lock().await;
        let request = |token: &str| self.client.get(url.clone()).bearer_auth(token).send();
        let mut response = request(&token).await?;
        if response.status() == StatusCode::UNAUTHORIZED {
            // Independent of the worker token: a long RPM build can outlive the
            // observer's token too.
            *token = login(&self.origin).await?;
            response = request(&token).await?;
        }
        drop(token);
        ensure!(
            response.status() == StatusCode::OK,
            "GET {url} ({label}) returned {}",
            response.status()
        );
        let mime = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next());
        ensure!(
            matches!(mime, Some("text/xml" | "application/xml")),
            "GET {url} ({label}) returned non-XML Content-Type {mime:?}"
        );
        let xml = response.text().await?;
        let sequence = SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let path = self
            .report
            .join(format!("{label}-{}-{sequence:05}.xml", std::process::id()));
        fs::write(&path, &xml).await?;
        Status::parse(&xml).with_context(|| format!("snapshot {}", path.display()))
    }
}

async fn login(origin: &Url) -> Result<String> {
    let hook = env::var_os("OBSR_DRAIN_HOOK").context("OBSR_DRAIN_HOOK")?;
    let output = timeout(
        Duration::from_secs(45),
        Command::new("bash")
            .arg(hook)
            .arg("admin-login")
            .arg(origin.origin().ascii_serialization())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .context("timed out acquiring workerstatus observer token")??;
    ensure!(
        output.status.success(),
        "workerstatus observer login failed: {}",
        output.status
    );
    let mut token = String::from_utf8(output.stdout)?;
    token.truncate(token.trim_end().len());
    ensure!(!token.is_empty(), "workerstatus observer token was empty");
    Ok(token)
}

#[cfg(test)]
mod tests {
    use super::*;

    const WORKER: &str = "runner:1";
    const IDLE: &str = r#"<idle workerid="runner:1" hostarch="x86_64"/>"#;
    const BUILDING: &str = r#"<building workerid="runner:1" hostarch="x86_64" project="QA" repository="standard" package="hold" arch="x86_64" starttime="1"/>"#;
    const CONTROLS: &str = r#"<away workerid="disabled:1" hostarch="x86_64"/><down workerid="offline:1" hostarch="x86_64"/><partition/>"#;

    fn frame(idle: bool) -> Result<Status> {
        let clients = 1 + usize::from(idle);
        let idle = if idle { IDLE } else { "" };
        Status::parse(&format!(
            r#"<workerstatus clients="{clients}">{idle}{BUILDING}{CONTROLS}</workerstatus>"#
        ))
    }

    fn replay(post_withdrawal: &[Status]) -> Result<()> {
        let before = frame(true)?;
        ensure!(before.idle(WORKER) && before.building(WORKER, "hold"));
        for (index, snapshot) in post_withdrawal.iter().enumerate() {
            snapshot
                .withdrawn(WORKER)
                .with_context(|| format!("post-withdrawal frame {index}"))?;
            ensure!(snapshot.building(WORKER, "hold"));
            ensure!(snapshot.away("disabled:1") && snapshot.down("offline:1"));
            ensure!(snapshot.clients + 1 == before.clients);
        }
        Ok(())
    }

    #[test]
    fn repeated_heartbeats_keep_the_idle_entry_withdrawn() -> Result<()> {
        replay(&[frame(false)?, frame(false)?, frame(false)?])
    }

    #[test]
    fn a_later_heartbeat_reintroducing_idle_is_rejected_at_that_frame() -> Result<()> {
        let mutant = [frame(false)?, frame(true)?, frame(false)?];
        let error = replay(&mutant).expect_err("transient idle is not acceptable");
        assert_eq!(
            format!("{error:#}"),
            "post-withdrawal frame 1: <idle> reappeared for withdrawn worker runner:1"
        );
        Ok(())
    }
}
