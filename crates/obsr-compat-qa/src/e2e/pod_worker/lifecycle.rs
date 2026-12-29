use std::fs;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use reqwest::Method;
use serde::Deserialize;
use serde_json::json;
use tokio::time::{Instant, sleep};

use super::{
    CONTROL_NS, Scenario, config, save,
    watch::{Observation, Outcome},
};
use crate::e2e::{Run, p2_source::bff::Browser};

const FIXTURE: &str = include_str!("../../../e2e/fixtures/pod-worker/lifecycle.spec");
const PROBE: &str = include_str!("../../../e2e/fixtures/pod-worker/probe.c");
const HOLDING: &str = "obsr-pod-worker: holding live build";
const CANCEL_CLEANUP: Duration = Duration::from_secs(120);
const CANCEL_OBSERVE: Duration = Duration::from_secs(180);

#[derive(Deserialize)]
struct History {
    current: Option<Identity>,
    builds: Vec<Build>,
}

#[derive(Deserialize)]
struct Identity {
    job_id: u64,
    attempt: u32,
}

impl Identity {
    fn key(&self) -> (u64, u32) {
        (self.job_id, self.attempt)
    }
}

#[derive(Deserialize)]
struct Build {
    #[serde(flatten)]
    id: Identity,
    outcome: String,
    failure_class: Option<String>,
    grant: Option<Grant>,
}

#[derive(Deserialize)]
struct Grant {
    charged: Charge,
    cpu_limit_millis: u64,
}

#[derive(Deserialize)]
struct Charge {
    cpu_millis: u64,
    memory_bytes: u64,
    disk_bytes: u64,
}

struct Workload {
    project: String,
    package: String,
}

impl Workload {
    fn new(case: &str) -> Self {
        Self {
            project: format!("obsr-e2e:pod-{case}"),
            package: format!("obsr-pod-{case}"),
        }
    }

    fn package_path(&self) -> String {
        format!("/build/{}/standard/x86_64/{}", self.project, self.package)
    }

    async fn prepare(&self, run: &mut Run) -> Result<()> {
        run.login_admin().await?;
        run.reset_projects(&[&self.project]).await?;
        let meta = format!(
            r#"<project name="{}"><title>Pod worker lifecycle</title><description/>
                <person userid="obsr-e2e" role="maintainer"/>
                <person userid="alice" role="maintainer"/>
                <publish><disable/></publish>
                <repository name="standard">
                  <path project="obsr-e2e:base" repository="standard"/><arch>x86_64</arch>
                </repository></project>"#,
            self.project
        );
        run.admin_request(Method::PUT, &format!("/source/{}/_meta", self.project))
            .header("Content-Type", "application/xml")
            .body(meta)
            .send()
            .await?
            .error_for_status()?;
        if config(run)?.mode == "kata" {
            run.require_pod_vm(&[&self.project]).await
        } else {
            run.allow_containers(&[&self.project]).await
        }
    }

    async fn submit(&self, run: &Run, case: &str) -> Result<()> {
        let meta = format!(
            r#"<package name="{}" project="{}"><title>Pod worker lifecycle</title><description/></package>"#,
            self.package, self.project
        );
        run.request(
            Method::PUT,
            &format!("/source/{}/{}/_meta", self.project, self.package),
        )
        .header("Content-Type", "application/xml")
        .body(meta)
        .send()
        .await?
        .error_for_status()?;
        run.osc_args(&["co", &self.project, &self.package], None)
            .await?;
        let wc = run.private.join(&self.project).join(&self.package);
        let spec = format!("{}.spec", self.package);
        fs::write(
            wc.join(&spec),
            FIXTURE
                .replace("@PACKAGE@", &self.package)
                .replace("@CASE@", case),
        )?;
        fs::write(wc.join("probe.c"), PROBE)?;
        run.osc_args(&["add", &spec, "probe.c"], Some(&wc)).await?;
        run.osc_args(&["ci", "-m", "Submit Pod lifecycle fixture"], Some(&wc))
            .await?;
        Ok(())
    }

    async fn history(&self, browser: &Browser) -> Result<History> {
        let path = format!(
            "/ui-api/v1/projects/{}/packages/{}/repositories/standard/x86_64/resources",
            self.project, self.package
        );
        Ok(browser
            .request(Method::GET, &path)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?)
    }

    async fn result(&self, run: &Run) -> Result<Option<String>> {
        let text = run
            .get(&format!(
                "/build/{}/_result?repository=standard&arch=x86_64&package={}",
                self.project, self.package
            ))
            .await?;
        let doc = roxmltree::Document::parse(&text)?;
        let mut matches = doc.descendants().filter(|node| {
            node.has_tag_name("status")
                && node.attribute("package") == Some(&self.package)
                && node.parent_element().is_some_and(|result| {
                    result.attribute("project") == Some(&self.project)
                        && result.attribute("repository") == Some("standard")
                        && result.attribute("arch") == Some("x86_64")
                })
        });
        let code = matches.next().and_then(|node| node.attribute("code"));
        ensure!(matches.next().is_none(), "multiple OBS package results");
        Ok(code.map(str::to_owned))
    }

    async fn wait_for_build_script(
        &self,
        run: &mut Run,
        browser: &Browser,
        obs: &mut Observation,
    ) -> Result<String> {
        let end = Instant::now() + run.build_timeout;
        loop {
            run.refresh().await?;
            if let Some(job) = obs.running_job().await? {
                let history = self.history(browser).await?;
                if let Some(current) = history.current
                    && history.builds.is_empty()
                    && job == format!("obsrb-{:x}-{:x}-0", current.job_id, current.attempt)
                    && let Ok(log) = run
                        .get(&format!("{}/_log?nostream=1", self.package_path()))
                        .await
                    && log.contains(HOLDING)
                {
                    return Ok(job);
                }
            }
            ensure!(
                Instant::now() < end,
                "fixture did not reach the running build script"
            );
            sleep(run.poll).await;
        }
    }

    async fn wait_for_success(
        &self,
        run: &mut Run,
        browser: &Browser,
        obs: &mut Observation,
        attempts: usize,
    ) -> Result<History> {
        let end = Instant::now() + run.build_timeout;
        loop {
            obs.alive().await?;
            run.refresh().await?;
            if self.result(run).await?.as_deref() == Some("succeeded") {
                let history = self.history(browser).await?;
                if history.current.is_none() && history.builds.len() >= attempts {
                    return Ok(history);
                }
            }
            ensure!(
                Instant::now() < end,
                "expected a completed OBS build with attempt telemetry"
            );
            sleep(run.poll).await;
        }
    }

    async fn wait_for_fixed_memory_failure(
        &self,
        run: &mut Run,
        browser: &Browser,
        obs: &mut Observation,
    ) -> Result<History> {
        let end = Instant::now() + run.build_timeout;
        loop {
            obs.alive().await?;
            run.refresh().await?;
            let history = self.history(browser).await?;
            ensure!(
                history.builds.len() <= 1,
                "a retry started beyond the fixed memory grant"
            );
            if self.result(run).await?.as_deref() == Some("failed")
                && history.current.is_none()
                && history.builds.len() == 1
            {
                return Ok(history);
            }
            ensure!(
                Instant::now() < end,
                "fixed memory failure did not settle without a retry"
            );
            sleep(run.poll).await;
        }
    }

    async fn cancel(
        &self,
        run: &mut Run,
        browser: &Browser,
        obs: &mut Observation,
        job: &str,
    ) -> Result<()> {
        let start = Instant::now();
        run.request(
            Method::POST,
            &format!(
                "/build/{}?cmd=abortbuild&package={}&repository=standard&arch=x86_64",
                self.project, self.package
            ),
        )
        .send()
        .await?
        .error_for_status()?;
        loop {
            obs.alive().await?;
            run.refresh().await?;
            let history = self.history(browser).await?;
            let status = self.result(run).await?;
            assert_no_late_result(&history, status.as_deref())?;
            let removed = obs.settled().await? && companions_gone(run, job).await?;
            let inactive = history.current.is_none()
                && !matches!(
                    status.as_deref(),
                    Some("scheduled" | "building" | "signing")
                );
            let elapsed = start.elapsed();
            ensure!(
                removed && inactive || elapsed < CANCEL_CLEANUP,
                "cancel did not retire Job, Pod, input, ticket and OBS assignment before 120s"
            );
            if elapsed >= CANCEL_OBSERVE {
                return Ok(());
            }
            sleep(run.poll).await;
        }
    }
}

async fn companions_gone(run: &Run, job: &str) -> Result<bool> {
    let cfg = config(run)?;
    let input = format!("configmap/{job}");
    let ticket = format!("secret/{job}");
    let resources = cfg
        .command(
            &[
                "-n",
                &cfg.namespace,
                "get",
                &input,
                &ticket,
                "--ignore-not-found",
                "-o",
                "name",
            ],
            Duration::from_secs(15),
        )
        .await?;
    Ok(resources.is_empty())
}

fn assert_no_late_result(history: &History, status: Option<&str>) -> Result<()> {
    ensure!(
        status != Some("succeeded")
            && !history
                .builds
                .iter()
                .any(|build| build.outcome == "succeeded"),
        "cancelled fixture published a late success"
    );
    Ok(())
}

async fn restart(run: &Run, obs: &mut Observation) -> Result<()> {
    let cfg = config(run)?;
    let before = cfg.deployment().await?;
    let name = format!("deployment/{}", cfg.deployment);
    obs.mark_restart().await?;
    cfg.command(
        &["-n", CONTROL_NS, "rollout", "restart", &name],
        Duration::from_secs(20),
    )
    .await?;
    cfg.command(
        &[
            "-n",
            CONTROL_NS,
            "rollout",
            "status",
            &name,
            "--timeout=100s",
        ],
        Duration::from_secs(110),
    )
    .await?;
    let after = cfg.deployment().await?;
    let generation = |v: &serde_json::Value| v["metadata"]["generation"].as_u64();
    ensure!(
        before["metadata"]["uid"] == after["metadata"]["uid"]
            && generation(&after) > generation(&before)
            && after["status"]["observedGeneration"].as_u64() == generation(&after)
            && before["spec"]["template"]["spec"]["volumes"]
                == after["spec"]["template"]["spec"]["volumes"],
        "controller rollout did not restart the original Deployment with its retained PVC"
    );
    ensure!(
        obs.running_job().await?.is_some(),
        "build did not remain active through controller rollout"
    );
    Ok(())
}

pub(super) async fn match_package_attempts(
    run: &Run,
    step: &str,
    observed: &Outcome,
) -> Result<()> {
    let (project, packages): (&str, &[&str]) = match step {
        "pod.rpm.build" => ("obsr-e2e:hello", &["obsr-e2e-hello"]),
        "pod.debian.build" => ("obsr-e2e:debian", &["obsr-support", "obsr-lib", "obsr-app"]),
        "pod.arch.build" => ("obsr-e2e:arch", &["obsr-lib", "obsr-app"]),
        "pod.alpine.build" => ("obsr-e2e:alpine", &["obsr-lib", "obsr-app"]),
        _ => bail!("unexpected fixture format"),
    };
    let browser = Browser::login(run).await?;
    let mut matched = Vec::with_capacity(packages.len());
    for package in packages {
        let history = Workload {
            project: project.into(),
            package: (*package).into(),
        }
        .history(&browser)
        .await?;
        let [build] = history.builds.as_slice() else {
            bail!("expected one OBS result for {project}/{package}");
        };
        ensure!(
            history.current.is_none() && build.outcome == "succeeded",
            "OBS did not accept exactly one successful attempt for {project}/{package}"
        );
        let limit = observed
            .attempts
            .iter()
            .position(|attempt| *attempt == build.id.key())
            .and_then(|index| observed.limits.get(index))
            .context("no mounted scratch grant for the OBS package build")?;
        verify_grant(build, *limit)?;
        matched.push(build.id.key());
    }
    matched.sort_unstable();
    let mut watched = observed.attempts.clone();
    watched.sort_unstable();
    ensure!(
        matched == watched,
        "successful Kubernetes attempts do not match fixture package results"
    );
    browser.logout().await
}

fn match_history(history: &History, observed: &Outcome, class: Option<&str>) -> Result<()> {
    let mut builds: Vec<_> = history.builds.iter().collect();
    builds.sort_unstable_by_key(|b| b.id.key());
    ensure!(
        history.current.is_none()
            && builds.len() == observed.attempts.len()
            && builds
                .iter()
                .map(|a| a.id.key())
                .eq(observed.attempts.iter().copied()),
        "OBS attempt identities do not match the Job/Pod watch"
    );
    ensure!(
        builds.len() == observed.limits.len(),
        "missing mounted scratch grant"
    );
    for (build, &limit) in builds.iter().zip(&observed.limits) {
        verify_grant(build, limit)?;
    }
    match (class, builds.as_slice()) {
        (Some(class), [first, retry]) => ensure!(
            first.outcome == "failed"
                && first.failure_class.as_deref() == Some(class)
                && retry.outcome == "succeeded",
            "OBS telemetry disagrees with Kubernetes failure and healing"
        ),
        (Some("memory_strong"), [first]) => ensure!(
            first.outcome == "failed" && first.failure_class.as_deref() == Some("memory_strong"),
            "OBS did not record the genuine native OOM failure"
        ),
        (None, [result]) => ensure!(
            result.outcome == "succeeded",
            "original attempt did not commit once"
        ),
        _ => bail!("unexpected number of completed attempts"),
    }
    Ok(())
}

fn verify_grant(build: &Build, (memory, disk): (u64, u64)) -> Result<()> {
    let grant = build
        .grant
        .as_ref()
        .context("missing explicit enforced OBS grant")?;
    ensure!(
        grant.charged.cpu_millis == 2000
            && grant.cpu_limit_millis == 2000
            && grant.charged.memory_bytes == memory
            && grant.charged.disk_bytes == disk,
        "explicit OBS grant differs from the certified Pod CPU, memory or mounted D capacity"
    );
    Ok(())
}

pub(super) async fn run(run: &mut Run, scenario: Scenario) -> Result<()> {
    let (label, recipe, expected_failure) = match scenario {
        Scenario::Oom => ("oom", "oom", Some("memory_strong")),
        Scenario::Disk => ("disk", "disk", Some("disk_strong")),
        Scenario::Restart => ("restart", "hold", None),
        Scenario::Cancel => ("cancel", "hold", None),
        Scenario::Success(_) => bail!("package success is not a lifecycle fixture"),
    };
    let browser = Browser::login(run).await?;
    let work = Workload::new(label);
    work.prepare(run).await?;
    let mut observation = if matches!(scenario, Scenario::Disk) {
        Observation::start_disk(config(run)?).await?
    } else {
        Observation::start(config(run)?).await?
    };
    work.submit(run, recipe).await?;
    let history = match label {
        "cancel" => {
            let job = work
                .wait_for_build_script(run, &browser, &mut observation)
                .await?;
            work.cancel(run, &browser, &mut observation, &job).await?;
            None
        }
        "restart" => {
            work.wait_for_build_script(run, &browser, &mut observation)
                .await?;
            restart(run, &mut observation).await?;
            Some(
                work.wait_for_success(run, &browser, &mut observation, 1)
                    .await?,
            )
        }
        "oom" => Some(
            work.wait_for_fixed_memory_failure(run, &browser, &mut observation)
                .await?,
        ),
        _ => Some(
            work.wait_for_success(run, &browser, &mut observation, 2)
                .await?,
        ),
    };
    let overhead = config(run)?.disk_overhead;
    let observed = observation.finish(scenario, overhead, run.poll).await?;
    if let Some(history) = history {
        match_history(&history, &observed, expected_failure)?;
    }
    browser.logout().await?;
    let mut summary =
        json!({"kubernetes": observed.summary, "obs_attempt_count": observed.attempts.len()});
    if label == "cancel" {
        summary["late_success"] = json!(false);
        summary["observation_seconds"] = json!(CANCEL_OBSERVE.as_secs());
    }
    save(run, &summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cancellation_rejects_both_visible_and_historical_late_success() -> Result<()> {
        let empty = serde_json::from_value(json!({"current": null, "builds": []}))?;
        assert!(assert_no_late_result(&empty, Some("succeeded")).is_err());
        assert_no_late_result(&empty, Some("disabled"))?;
        let historical = serde_json::from_value(json!({"current": null, "builds": [
            {"job_id": 8, "attempt": 1, "outcome": "succeeded"}
        ]}))?;
        assert!(assert_no_late_result(&historical, None).is_err());
        Ok(())
    }
}
