use std::collections::BTreeMap;
use std::process::Stdio;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use serde_json::Value;
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    task::JoinHandle,
    time::{Instant, sleep},
};

use super::{
    Config, OWNER, OWNER_SELECTOR,
    evidence::{Evidence, Scenario},
    isolation,
};

#[derive(Default)]
struct Jobs {
    uids: BTreeMap<String, String>,
    deleted: BTreeMap<String, String>,
}

impl Jobs {
    fn append(&mut self, event: &Value) -> Result<()> {
        let kind = event["type"].as_str().context("missing Job event type")?;
        let metadata = &event["object"]["metadata"];
        match kind {
            "BOOKMARK" => return Ok(()),
            "ADDED" | "MODIFIED" | "DELETED" => {}
            _ => bail!("Job watch failed"),
        }
        let name = metadata["name"]
            .as_str()
            .context("missing observed Job name")?;
        if name == "obsrb-preflight" {
            return Ok(());
        }
        let uid = metadata["uid"]
            .as_str()
            .context("missing observed Job UID")?;
        match self.uids.get(name) {
            Some(prior) => ensure!(prior == uid, "attempt Job was recreated"),
            None => {
                ensure!(kind == "ADDED", "Job watch missed an add event");
                self.uids.insert(name.into(), uid.into());
            }
        }
        if kind == "DELETED" {
            self.deleted.insert(name.into(), uid.into());
        }
        Ok(())
    }

    fn settled(&self) -> bool {
        !self.uids.is_empty() && self.uids == self.deleted
    }
}

struct Watch<T> {
    state: Arc<Mutex<T>>,
    reader: JoinHandle<Result<()>>,
}

impl<T> Drop for Watch<T> {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

impl<T: Send + 'static> Watch<T> {
    async fn start(
        config: &Config,
        path: &str,
        state: T,
        append: impl Fn(&mut T, &Value) -> Result<()> + Send + 'static,
    ) -> Result<Self> {
        let query = reqwest::Url::parse_with_params(
            "http://localhost",
            [("labelSelector", OWNER_SELECTOR)],
        )?;
        let query = query.query().context("watch selector is missing")?;
        let list = config.raw(&format!("{path}?{query}")).await?;
        ensure!(
            list["items"]
                .as_array()
                .is_some_and(|items| items.iter().all(|v| {
                    let m = &v["metadata"];
                    m["name"] == "obsrb-preflight" || m["labels"]["job-name"] == "obsrb-preflight"
                })),
            "previous build objects still exist before submission"
        );
        let version = list["metadata"]["resourceVersion"]
            .as_str()
            .context("watch resourceVersion is missing")?;
        ensure!(
            version.bytes().all(|b| b.is_ascii_digit()) && !version.is_empty(),
            "invalid resourceVersion"
        );
        // Starting from the list revision closes the gap even if submission
        // beats TCP setup. Do not relist on HTTP 410; absence is not proof.
        let url =
            format!("{path}?{query}&watch=true&allowWatchBookmarks=true&resourceVersion={version}");
        let mut child = config
            .kubectl()
            .args(["get", "--raw", &url])
            .stdout(Stdio::piped())
            .spawn()?;
        let stdout = child
            .stdout
            .take()
            .context("Kubernetes watch stdout unavailable")?;
        let state = Arc::new(Mutex::new(state));
        let target = Arc::clone(&state);
        let reader = tokio::spawn(async move {
            let mut lines = BufReader::new(stdout).lines();
            while let Some(line) = lines.next_line().await? {
                // Do not save raw manifests or include them in parse errors.
                let event: Value =
                    serde_json::from_str(&line).context("invalid Kubernetes watch event")?;
                append(
                    &mut *target
                        .lock()
                        .map_err(|_| anyhow::anyhow!("watch state poisoned"))?,
                    &event,
                )?;
            }
            let status = child.wait().await?;
            bail!("Kubernetes watch disconnected ({status})")
        });
        Ok(Self { state, reader })
    }

    async fn alive(&mut self) -> Result<()> {
        if self.reader.is_finished() {
            (&mut self.reader).await??;
            bail!("Kubernetes watch ended before evidence was complete");
        }
        Ok(())
    }

    fn state(&self) -> Result<MutexGuard<'_, T>> {
        self.state
            .lock()
            .map_err(|_| anyhow::anyhow!("watch state poisoned"))
    }
}

pub(super) struct Observation {
    pods: Watch<Evidence>,
    jobs: Watch<Jobs>,
}

pub(super) struct Outcome {
    pub(super) summary: Value,
    pub(super) attempts: Vec<(u64, u32)>,
    pub(super) limits: Vec<(u64, u64)>,
}

impl Observation {
    pub(super) async fn start(config: &Config) -> Result<Self> {
        let pods = format!("/api/v1/namespaces/{}/pods", config.namespace);
        let jobs = format!("/apis/batch/v1/namespaces/{}/jobs", config.namespace);
        let mode = config.mode.clone();
        let (pods, jobs) = tokio::try_join!(
            Watch::start(
                config,
                &pods,
                Evidence::new(&config.namespace, OWNER),
                move |evidence, event| {
                    if event["type"] == "ADDED" {
                        let pod = &event["object"];
                        if !pod["metadata"]["ownerReferences"]
                            .as_array()
                            .is_some_and(|refs| {
                                refs.iter()
                                    .any(|o| o["kind"] == "Job" && o["name"] == "obsrb-preflight")
                            })
                        {
                            isolation::validate_pod(pod, &mode)?;
                        }
                    }
                    evidence.append(event)
                }
            ),
            Watch::start(config, &jobs, Jobs::default(), Jobs::append)
        )?;
        Ok(Self { pods, jobs })
    }

    pub(super) async fn alive(&mut self) -> Result<()> {
        self.pods.alive().await?;
        self.jobs.alive().await
    }

    pub(super) async fn running_job(&mut self) -> Result<Option<String>> {
        self.alive().await?;
        let pods = self.pods.state()?;
        if !pods.has_running_build() {
            return Ok(None);
        }
        let name = pods
            .only_job_name()
            .context("expected exactly one build Pod")?;
        Ok(Some(name.to_owned()))
    }

    pub(super) async fn mark_restart(&mut self) -> Result<()> {
        self.alive().await?;
        self.pods.state()?.restart_boundary()
    }

    pub(super) async fn settled(&mut self) -> Result<bool> {
        self.alive().await?;
        Ok(self.pods.state()?.all_deleted() && self.jobs.state()?.settled())
    }

    pub(super) async fn finish(
        mut self,
        scenario: Scenario,
        overhead: u64,
        poll: Duration,
    ) -> Result<Outcome> {
        let end = Instant::now() + Duration::from_secs(90);
        while !self.settled().await? {
            ensure!(
                Instant::now() < end,
                "Job and Pod did not finish and clean up before the deadline"
            );
            sleep(poll).await;
        }
        self.alive().await?;
        let pods = self.pods.state()?;
        let jobs = self.jobs.state()?;
        let summary = pods.validate(scenario, overhead)?;
        let attempts: Vec<_> = pods.attempts().collect();
        ensure!(
            attempts.len() == jobs.uids.len()
                && pods
                    .job_owners()
                    .all(|(name, uid)| jobs.uids.get(name).is_some_and(|job| job == uid)),
            "Kubernetes Job creation does not match the observed OBS attempts"
        );
        Ok(Outcome {
            summary,
            attempts,
            limits: pods.attempt_limits().collect(),
        })
    }
}
