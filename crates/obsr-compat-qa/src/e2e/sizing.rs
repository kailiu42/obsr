//! Podman sizing contracts observed through HTTP, build logs, and downloaded RPMs.

mod b12;
mod protocol;

use std::fs;
use std::time::Instant;

use anyhow::{Context, Result, bail, ensure};
use reqwest::Method;
use serde::Deserialize;
use tokio::process::Command;
use tokio::time::sleep;

use super::{Run, p2_source::bff::Browser};

pub(super) const PROJECT: &str = "obsr-e2e:sizing";
const OOM: &str = "obsr-sizing-oom";
const DISK: &str = "obsr-sizing-disk";
const RACE: &str = "obsr-sizing-race";
const COMPILE: &str = "obsr-sizing-compile";
const CONTROL: &str = "obsr-sizing-control";
const SHADOW_DISK: &str = "obsr-sizing-shadow-disk";
const ANCHOR_PROJECT: &str = "obsr-e2e:sizing-tail";
const ANCHOR: &str = "obsr-sizing-tail-base";
pub(super) const PACKAGES: &[&str] = &[OOM, DISK, RACE, COMPILE, CONTROL, SHADOW_DISK];

pub(super) const STEPS: &[(&str, &[&str])] = &[
    ("auth.token", &[]),
    ("osc.whois", &["auth.token"]),
    ("sizing.base", &["osc.whois"]),
    ("base.upload", &["sizing.base"]),
    ("base.ready", &["base.upload"]),
    ("sizing.project", &["base.ready"]),
    ("sizing.enforce", &["sizing.project"]),
    ("sizing.oom", &["sizing.enforce"]),
    ("sizing.disk", &["sizing.enforce"]),
    ("sizing.race", &["sizing.enforce"]),
    ("sizing.compile", &["sizing.enforce"]),
    ("sizing.off", &["sizing.enforce"]),
    ("sizing.b12", &["base.ready", "sizing.off"]),
    ("sizing.b12-oracle", &["sizing.off"]),
    ("sizing.shadow", &["sizing.off"]),
    ("sizing.protocol-enforce", &["sizing.off"]),
    ("sizing.protocol", &["sizing.protocol-enforce"]),
];

pub(super) const LEGACY_STEPS: &[(&str, &[&str])] = &[
    ("auth.token", &[]),
    ("osc.whois", &["auth.token"]),
    ("sizing.base", &["osc.whois"]),
    ("base.upload", &["sizing.base"]),
    ("base.ready", &["base.upload"]),
    ("sizing.protocol", &["base.ready"]),
];

#[derive(Debug, Deserialize, PartialEq, Eq)]
struct Charge {
    cpu_millis: u64,
    memory_bytes: u64,
    disk_bytes: u64,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
struct Grant {
    charged: Charge,
    jobs: u32,
    cpu_limit_millis: u64,
}

#[derive(Debug, Deserialize)]
struct Attempt {
    job_id: i64,
    attempt: u32,
    grant: Option<Grant>,
    shadow_grant: Option<Grant>,
    reasons: Option<Vec<String>>,
    outcome: Option<String>,
    failure_class: Option<String>,
    evidence: Option<String>,
    oom_kills: Option<u64>,
    disk_peak: Option<u64>,
}

impl Attempt {
    fn grant(&self) -> Result<&Grant> {
        self.grant.as_ref().context("attempt has no actual grant")
    }

    fn has_retry_reason(&self, kind: &str) -> bool {
        self.reasons.as_ref().is_some_and(|reasons| {
            reasons.iter().any(|reason| {
                reason.split_once(": ").is_some_and(|(class, decision)| {
                    class == kind && decision.starts_with("retry ")
                })
            })
        })
    }
}

#[derive(Deserialize)]
struct History {
    current: Option<Attempt>,
    builds: Vec<Attempt>,
    profile: Option<Profile>,
}

#[derive(Deserialize)]
struct Profile {
    sample_count: usize,
    mem_floor: Option<u64>,
    disk_bound: Option<f64>,
    race_cap: Option<u32>,
}

struct Build {
    attempts: Vec<Attempt>,
    log: String,
}

pub(super) async fn step(run: &mut Run, id: &str) -> Result<()> {
    match id {
        "sizing.base" => {
            run.login_admin().await?;
            run.reset_projects(&["obsr-e2e:base"]).await?;
            run.base_project().await
        }
        "sizing.project" => {
            // Provision Alice before adding her as a maintainer in OBS metadata.
            Browser::login(run).await?.logout().await?;
            run.reset_projects(&[PROJECT]).await?;
            let meta = format!(
                r#"<project name="{PROJECT}">
                    <title>Adaptive sizing fixtures</title><description/>
                    <person userid="obsr-e2e" role="maintainer"/>
                    <person userid="alice" role="maintainer"/>
                    <publish><disable/></publish>
                    <repository name="standard">
                      <path project="obsr-e2e:base" repository="standard"/><arch>x86_64</arch>
                    </repository>
                  </project>"#
            );
            put(run, &format!("/source/{PROJECT}/_meta"), meta, true).await?;
            run.allow_containers(&[PROJECT]).await
        }
        "sizing.b12" => b12::run(run).await,
        "sizing.b12-oracle" => replay_b12(run).await,
        "sizing.shadow" => shadow(run).await,
        "sizing.enforce" | "sizing.protocol-enforce" => control(run, &["mode", "enforce"]).await,
        "sizing.off" => control(run, &["mode", "off"]).await,
        "sizing.oom" => recovery(run, OOM, "oom", "memory_strong").await,
        "sizing.disk" => recovery(run, DISK, "disk", "disk_strong").await,
        "sizing.race" => {
            let result = async {
                prepare_race_anchor(run).await?;
                recovery(run, RACE, "race", "suspected_race").await
            }
            .await;
            let cleanup = run.reset_projects(&[ANCHOR_PROJECT]).await;
            result.and(cleanup)
        }
        "sizing.compile" => compile_error(run).await,
        "sizing.protocol" => protocol::run(run).await,
        _ => bail!("unknown sizing step {id}"),
    }
}

async fn put(run: &Run, path: &str, body: String, admin: bool) -> Result<()> {
    let request = if admin {
        run.admin_request(Method::PUT, path)
    } else {
        run.request(Method::PUT, path)
    };
    request
        .header("Content-Type", "application/xml")
        .body(body)
        .send()
        .await?
        .error_for_status()?;
    Ok(())
}

async fn submit(run: &Run, package: &str, probe: &str) -> Result<()> {
    let meta = format!(
        "<package project=\"{PROJECT}\" name=\"{package}\"><title>{package}</title><description/></package>"
    );
    put(
        run,
        &format!("/source/{PROJECT}/{package}/_meta"),
        meta,
        false,
    )
    .await?;
    run.osc_args(&["co", PROJECT, package], None).await?;
    let wc = run.private.join(PROJECT).join(package);
    let spec = format!("{package}.spec");
    fs::write(
        wc.join(&spec),
        include_str!("../../e2e/fixtures/sizing/fixture.spec")
            .replace("@PACKAGE@", package)
            .replace("@CASE@", probe),
    )?;
    let fixtures = run.root.join("e2e/fixtures/sizing");
    for name in ["probe.sh", "probe.c", "race.mk"] {
        fs::copy(fixtures.join(name), wc.join(name))?;
    }
    run.osc_args(&["add", &spec, "probe.sh", "probe.c", "race.mk"], Some(&wc))
        .await?;
    run.osc_args(&["ci", "-m", "Commit sizing fixture"], Some(&wc))
        .await?;
    Ok(())
}

// Exploration is disabled on the queue's longest critical path. Keep a cold,
// VM-only control queued without competing for the only Podman slot.
async fn prepare_race_anchor(run: &mut Run) -> Result<()> {
    run.login_admin().await?;
    run.reset_projects(&[ANCHOR_PROJECT]).await?;
    put(
        run,
        &format!("/source/{ANCHOR_PROJECT}/_meta"),
        format!(
            r#"<project name="{ANCHOR_PROJECT}"><title>Critical-path control</title><description/>
               <person userid="obsr-e2e" role="maintainer"/>
               <repository name="standard"><path project="obsr-e2e:base" repository="standard"/>
               <arch>x86_64</arch></repository></project>"#
        ),
        true,
    )
    .await?;
    let path = format!("/source/{ANCHOR_PROJECT}/{ANCHOR}");
    put(
        run,
        &format!("{path}/_meta"),
        format!("<package project=\"{ANCHOR_PROJECT}\" name=\"{ANCHOR}\"><title>{ANCHOR}</title><description/></package>"),
        false,
    )
    .await?;
    run.request(Method::PUT, &format!("{path}/{ANCHOR}.spec"))
        .header("Content-Type", "application/octet-stream")
        .body(format!(
            "Name: {ANCHOR}\nVersion: 1\nRelease: 0\nSummary: Queue control\nLicense: MIT\n\
             %description\nControl for the sizing critical path.\n%files\n"
        ))
        .send()
        .await?
        .error_for_status()?;
    let deadline = Instant::now() + run.build_timeout;
    loop {
        let text = run.get(&format!("/build/{ANCHOR_PROJECT}/_result")).await?;
        fs::write(
            run.artifacts.join("sizing-tail-result.xml"),
            run.scrub(&text),
        )?;
        let doc = roxmltree::Document::parse(&text)?;
        if doc.descendants().any(|node| {
            node.has_tag_name("status")
                && node.attribute("package") == Some(ANCHOR)
                && node.attribute("code") == Some("scheduled")
        }) {
            return Ok(());
        }
        ensure!(
            Instant::now() < deadline,
            "critical-path control did not settle"
        );
        run.refresh().await?;
        sleep(run.poll).await;
    }
}

async fn rebuild(run: &Run, package: &str) -> Result<()> {
    run.request(
        Method::POST,
        &format!("/build/{PROJECT}?cmd=rebuild&package={package}&repository=standard&arch=x86_64"),
    )
    .send()
    .await?
    .error_for_status()?;
    Ok(())
}

async fn control(run: &Run, args: &[&str]) -> Result<()> {
    run.exec(
        Command::new("bash")
            .arg(run.root.join("e2e/env.sh"))
            .args(["sizing", &run.api])
            .args(args),
    )
    .await?;
    Ok(())
}

async fn history(run: &Run, browser: &Browser, package: &str, label: &str) -> Result<History> {
    let path = format!(
        "/ui-api/v1/projects/{PROJECT}/packages/{package}/repositories/standard/x86_64/resources"
    );
    let text = browser
        .request(Method::GET, &path)
        .send()
        .await?
        .error_for_status()?
        .text()
        .await?;
    fs::write(
        run.artifacts
            .join(format!("{package}-{label}-resources.json")),
        run.scrub(&text),
    )?;
    Ok(serde_json::from_str(&text)?)
}

async fn replay_b12(run: &Run) -> Result<()> {
    let token = run.kind_token("writer-login").await?;
    let ca = run.ca.as_ref().context("B12 replay requires the kind CA")?;
    // Keep the bearer out of the command line and fail reports. Its private
    // report directory is deliberately not part of the uploaded artifacts.
    let output = super::exec::capture(
        Command::new(std::env::current_exe()?)
            .env("OBSR_COMPAT_OBSR_ALICE_TOKEN", &token)
            .env("OBSR_COMPAT_OBSR_URL", &run.api)
            .env("SSL_CERT_FILE", ca)
            .arg("--root")
            .arg(&run.root)
            .arg("--report-dir")
            .arg(run.private.join("b12-replay"))
            .args([
                "replay",
                "--target",
                "obsr-kind",
                "--suite",
                "sizing",
                "--recordings",
            ])
            .arg(run.root.join("recordings/upstream")),
        &run.private,
    )
    .await?;
    let diagnostic = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    fs::write(
        run.artifacts.join("b12-replay.log"),
        run.scrub(&diagnostic.replace(&token, "[redacted]")),
    )?;
    ensure!(
        output.status.success(),
        "B12 oracle replay failed; see b12-replay.log"
    );
    Ok(())
}

async fn wait(
    run: &mut Run,
    browser: &Browser,
    package: &str,
    label: &str,
    after: i64,
    outcome: &str,
) -> Result<Build> {
    let deadline = Instant::now() + run.build_timeout;
    let build = format!("/build/{PROJECT}/standard/x86_64/{package}");
    let log_path = format!("{build}/_log?nostream=1");
    let result_path =
        format!("/build/{PROJECT}/_result?repository=standard&arch=x86_64&package={package}");
    let mut signaled = None;
    loop {
        ensure!(
            Instant::now() < deadline,
            "{package}/{label} did not reach {outcome}"
        );
        run.refresh().await?;
        let History {
            current,
            mut builds,
            ..
        } = history(run, browser, package, label).await?;
        if let Some(active) = current.as_ref().filter(|a| a.job_id > after)
            && let Ok(log) = run.get(&log_path).await
            && log.contains("sizing-probe:")
        {
            fs::write(
                run.artifacts.join(format!(
                    "{package}-{}-{}-live.log",
                    active.job_id, active.attempt
                )),
                run.scrub(&log),
            )?;
            if matches!(package, DISK | SHADOW_DISK)
                && log.contains("sizing-probe: disk ready")
                && signaled != Some(active.attempt)
            {
                let stage = if active.attempt == 1 && label != "learned" {
                    "first"
                } else {
                    "next"
                };
                control(run, &["disk-signal", stage]).await?;
                signaled = Some(active.attempt);
            }
        }
        let result = run.get(&result_path).await?;
        fs::write(
            run.artifacts.join(format!("{package}-{label}-result.xml")),
            run.scrub(&result),
        )?;
        let package_status = roxmltree::Document::parse(&result)?
            .descendants()
            .find(|n| n.has_tag_name("status") && n.attribute("package") == Some(package))
            .and_then(|n| n.attribute("code"))
            .map(str::to_owned);
        builds.retain(|a| a.job_id > after);
        builds.sort_unstable_by_key(|a| (a.job_id, a.attempt));
        if !builds.is_empty()
            && current.is_none()
            && !builds.last().is_some_and(|attempt| {
                attempt
                    .failure_class
                    .as_deref()
                    .is_some_and(|kind| attempt.has_retry_reason(kind))
            })
            && matches!(
                package_status.as_deref(),
                Some("succeeded" | "failed" | "broken" | "unresolvable")
            )
        {
            let log = run.get(&log_path).await?;
            fs::write(
                run.artifacts.join(format!("{package}-{label}-final.log")),
                run.scrub(&log),
            )?;
            ensure!(
                package_status.as_deref() == Some(outcome),
                "{package}/{label}: expected {outcome}, got {package_status:?}"
            );
            let job = builds[0].job_id;
            ensure!(
                builds.iter().all(|a| a.job_id == job),
                "{package}/{label}: unexpected parallel build"
            );
            ensure!(
                builds.iter().zip(1..).all(|(a, n)| a.attempt == n),
                "{package}/{label}: missing attempt telemetry"
            );
            ensure!(
                builds.last().and_then(|a| a.outcome.as_deref()) == Some(outcome),
                "{package}/{label}: history outcome disagrees with _result"
            );
            if outcome == "succeeded" {
                verify_rpm(run, package, &build).await?;
            }
            return Ok(Build {
                attempts: builds,
                log,
            });
        }
        sleep(run.poll).await;
    }
}

async fn verify_rpm(run: &Run, package: &str, build: &str) -> Result<()> {
    let list = run.get(build).await?;
    let document = roxmltree::Document::parse(&list)?;
    let rpm = document
        .descendants()
        .filter(|n| n.has_tag_name("binary"))
        .filter_map(|n| n.attribute("filename"))
        .find(|name| name.starts_with(package) && name.ends_with(".x86_64.rpm"))
        .context("built binary RPM is missing")?;
    ensure!(
        rpm.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-+".contains(&b)),
        "invalid RPM filename"
    );
    let data = run
        .request(Method::GET, &format!("{build}/{rpm}"))
        .send()
        .await?
        .error_for_status()?
        .bytes()
        .await?;
    let file = run.private.join(rpm);
    fs::write(&file, data)?;
    let name = run
        .exec(
            Command::new("rpm")
                .args(["-qp", "--qf", "%{NAME}"])
                .arg(file),
        )
        .await?;
    ensure!(
        name == package,
        "downloaded RPM reports unexpected name {name}"
    );
    Ok(())
}

fn probe(log: &str) -> Result<&str> {
    log.lines()
        .find_map(|line| line.split_once("sizing-probe: jobs=").map(|(_, s)| s))
        .context("missing effective RPM jobs and cgroup limits")
}

async fn shadow(run: &mut Run) -> Result<()> {
    let browser = Browser::login(run).await?;
    submit(run, CONTROL, "control").await?;
    let off = wait(run, &browser, CONTROL, "off", 0, "succeeded").await?;
    control(run, &["mode", "shadow"]).await?;
    rebuild(run, CONTROL).await?;
    let shadow = wait(
        run,
        &browser,
        CONTROL,
        "shadow",
        off.attempts[0].job_id,
        "succeeded",
    )
    .await?;
    ensure!(
        off.attempts.len() == 1 && shadow.attempts.len() == 1,
        "unexpected control retry"
    );
    let actual = off.attempts[0].grant()?;
    ensure!(
        off.attempts[0].shadow_grant.is_none(),
        "off returned a recommendation"
    );
    ensure!(
        shadow.attempts[0].grant()? == actual,
        "shadow changed the actual static grant"
    );
    ensure!(
        shadow.attempts[0]
            .shadow_grant
            .as_ref()
            .is_some_and(|g| g != actual),
        "shadow comparison was not discriminating"
    );
    ensure!(
        probe(&off.log)? == probe(&shadow.log)?,
        "shadow changed cgroup limits or RPM parallelism"
    );
    submit(run, SHADOW_DISK, "disk").await?;
    let fault = wait(run, &browser, SHADOW_DISK, "shadow-fault", 0, "failed").await?;
    ensure!(
        fault.attempts.len() == 1 && fault.log.contains("No space left on device"),
        "shadow did not preserve the genuine ENOSPC failure"
    );
    browser.logout().await
}

async fn compile_error(run: &mut Run) -> Result<()> {
    let browser = Browser::login(run).await?;
    submit(run, COMPILE, "compile").await?;
    let fault = wait(run, &browser, COMPILE, "compile", 0, "failed").await?;
    ensure!(
        fault.attempts.len() == 1
            && fault.attempts[0].failure_class.as_deref() == Some("other")
            && fault.log.contains("SIZING_EXPECTED_COMPILER_ERROR"),
        "ordinary compiler failure was retried or incorrectly attributed"
    );
    browser.logout().await
}

fn verify_retry(build: &Build, kind: &str) -> Result<()> {
    let [first, retry] = build.attempts.as_slice() else {
        bail!("expected one retry for {kind}, got {:?}", build.attempts);
    };
    ensure!(
        first.outcome.as_deref() == Some("failed") && first.failure_class.as_deref() == Some(kind),
        "expected {kind}: {first:?}"
    );
    ensure!(
        first.has_retry_reason(kind),
        "missing retry reason for {kind}: {first:?}"
    );
    let before = first.grant()?;
    let after = retry.grant()?;
    let changed = match kind {
        "memory_strong" => {
            first.oom_kills.is_some_and(|kills| kills > 0)
                && after.charged.memory_bytes > before.charged.memory_bytes
        }
        "disk_strong" => {
            first
                .evidence
                .as_deref()
                .is_some_and(|e| e.contains("No space left on device"))
                && first.disk_peak.is_some_and(|peak| {
                    u128::from(peak) * 100 >= u128::from(before.charged.disk_bytes) * 90
                })
                && after.charged.disk_bytes > before.charged.disk_bytes
        }
        "suspected_race" => {
            first
                .evidence
                .as_deref()
                .is_some_and(|e| e.contains("File exists"))
                && before.jobs > after.jobs
                && after.jobs == 1
        }
        _ => false,
    };
    ensure!(
        changed,
        "retry did not use the expected resource adjustment: {first:?}, {retry:?}"
    );
    let actual = probe(&build.log)?;
    let mut fields = actual.split_ascii_whitespace();
    let jobs: u32 = fields.next().context("missing probed jobs")?.parse()?;
    let memory: u64 = fields
        .next()
        .and_then(|s| s.strip_prefix("memory="))
        .context("missing probed memory limit")?
        .parse()?;
    let (quota, period) = fields
        .next()
        .and_then(|s| s.strip_prefix("cpu="))
        .and_then(|s| s.split_once('/'))
        .context("missing probed CPU quota and period")?;
    let quota: u64 = quota.parse()?;
    let period: u64 = period.parse()?;
    let page: u64 = fields
        .next()
        .and_then(|s| s.strip_prefix("page="))
        .context("missing probed page size")?
        .parse()?;
    // Linux rounds memory.max down to a page boundary.
    ensure!(
        jobs == after.jobs
            && page.is_power_of_two()
            && memory == after.charged.memory_bytes / page * page
            && period != 0
            && u128::from(quota) * 1_000 == u128::from(after.cpu_limit_millis) * u128::from(period),
        "retry did not execute with the reported grant: {actual}"
    );
    Ok(())
}

async fn profile(run: &Run, browser: &Browser, package: &str, samples: usize) -> Result<Profile> {
    let deadline = Instant::now() + run.build_timeout;
    loop {
        if let Some(profile) = history(run, browser, package, "profile").await?.profile
            && profile.sample_count >= samples
        {
            return Ok(profile);
        }
        ensure!(
            Instant::now() < deadline,
            "{package}: profile did not fold {samples} samples"
        );
        sleep(run.poll).await;
    }
}

async fn recovery(run: &mut Run, package: &str, probe: &str, kind: &str) -> Result<()> {
    let browser = Browser::login(run).await?;
    submit(run, package, probe).await?;
    let first = wait(run, &browser, package, "cold", 0, "succeeded").await?;
    verify_retry(&first, kind)?;
    let mut last = first.attempts[0].job_id;
    let mut learned = profile(run, &browser, package, 2).await?;
    if package == RACE {
        ensure!(learned.race_cap.is_none(), "one pair must not set race_cap");
        // Recompute the critical path from the folded duration rather than
        // retaining the cold estimate cached by the scheduler before the build.
        control(run, &["refresh-scheduler"]).await?;
        rebuild(run, package).await?;
        let confirmation = wait(run, &browser, package, "confirm", last, "succeeded").await?;
        verify_retry(&confirmation, kind)?;
        last = confirmation.attempts[0].job_id;
        learned = profile(run, &browser, package, 4).await?;
    }
    rebuild(run, package).await?;
    let next = wait(run, &browser, package, "learned", last, "succeeded").await?;
    ensure!(next.attempts.len() == 1, "learned job required a retry");
    let original = first.attempts[0].grant()?;
    let applied = next.attempts[0].grant()?;
    let used = match package {
        OOM => learned.mem_floor.is_some_and(|floor| {
            floor > original.charged.memory_bytes && applied.charged.memory_bytes >= floor
        }),
        DISK => learned.disk_bound.is_some_and(|bound| {
            bound > original.charged.disk_bytes as f64 && applied.charged.disk_bytes as f64 >= bound
        }),
        RACE => learned.race_cap == Some(1) && applied.jobs == 1,
        _ => false,
    };
    ensure!(
        used,
        "{package}: new job did not apply its learned resource bound"
    );
    browser.logout().await
}
