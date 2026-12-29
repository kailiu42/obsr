//! Native KVM sizing contracts observed through resource grants, guest logs,
//! worker backing disks and downloaded RPMs.

mod b12;
mod protocol;

use std::fs;
use std::time::Instant;

use anyhow::{Context, Result, bail, ensure};
use reqwest::Method;
use serde::{Deserialize, Serialize};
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
const POOL: &str = "qa-sizing";
const MIB: u64 = 1 << 20;
// Configured 1024 MiB filesystem reserve minus the log, output entries and metadata.
const FILESYSTEM_ALLOWANCE: u64 = (1024 - 16 - 16 - 2) * MIB;
const WORKER_DISK_OVERHEAD: u64 = (4096 + 2048 + 1024) * MIB;
const COLD_DISK: u64 = 640 * MIB;
const WIDE_DISK: u64 = 1280 * MIB;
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

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
struct Charge {
    cpu_millis: u64,
    memory_bytes: u64,
    disk_bytes: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
struct Grant {
    charged: Charge,
    jobs: u32,
    cpu_limit_millis: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct Attempt {
    job_id: i64,
    attempt: u32,
    grant: Option<Grant>,
    shadow_grant: Option<Grant>,
}

impl Attempt {
    fn grant(&self) -> Result<&Grant> {
        self.grant.as_ref().context("attempt has no actual grant")
    }
}

#[derive(Deserialize)]
struct History {
    current: Option<Attempt>,
    builds: Vec<Attempt>,
}

struct Build {
    active: Attempt,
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
            run.require_kvm_pool(&[PROJECT], POOL).await
        }
        "sizing.b12" => b12::run(run).await,
        "sizing.b12-oracle" => replay_b12(run).await,
        "sizing.shadow" => shadow(run).await,
        "sizing.enforce" | "sizing.protocol-enforce" => control(run, &["mode", "enforce"]).await,
        "sizing.off" => control(run, &["mode", "off"]).await,
        "sizing.oom" => guest_oom(run).await,
        "sizing.disk" => disk(run).await,
        "sizing.race" => {
            let result = async {
                prepare_race_anchor(run).await?;
                parallel_race(run).await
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

// Exploration is disabled on the queue's longest critical path. Keep a cold
// control queued in an unstaffed pool without competing for the native slot.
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
    run.require_kvm_pool(&[ANCHOR_PROJECT], "qa-sizing-tail")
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
    let mut observed: Option<Attempt> = None;
    let mut disk = None;
    loop {
        ensure!(
            Instant::now() < deadline,
            "{package}/{label} did not reach {outcome}"
        );
        run.refresh().await?;
        let History { current, builds } = history(run, browser, package, label).await?;
        ensure!(
            !builds
                .iter()
                .any(|build| build.job_id > after && build.attempt > 1),
            "{package}/{label}: unexpected native retry"
        );
        if let Some(active) = current.as_ref().filter(|a| a.job_id > after) {
            ensure!(
                active.attempt == 1
                    && observed
                        .as_ref()
                        .is_none_or(|prior| prior.job_id == active.job_id),
                "{package}/{label}: the native attempt changed"
            );
            if let Ok(log) = run.get(&log_path).await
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
                    && disk.is_none()
                {
                    let observation = scratch(run, &["observe"]).await?;
                    let (file, charge) = observation
                        .trim()
                        .split_once('\n')
                        .context("missing occupied disk accounting")?;
                    let (path, len) = file
                        .trim()
                        .rsplit_once(' ')
                        .context("invalid scratch observation")?;
                    let grant = active.grant()?.charged.disk_bytes;
                    ensure!(
                        len.parse::<u64>()? == grant + FILESYSTEM_ALLOWANCE
                            && charge.trim().parse::<u64>()? == grant + WORKER_DISK_OVERHEAD,
                        "native disk length or occupied charge does not match the active grant"
                    );
                    fs::write(
                        run.artifacts.join(format!("{package}-{label}-scratch.txt")),
                        &observation,
                    )?;
                    disk = Some(path.to_owned());
                }
            }
            if observed.is_none() {
                fs::write(
                    run.artifacts.join(format!("{package}-{label}-grant.json")),
                    serde_json::to_vec_pretty(active)?,
                )?;
                observed = Some(active.clone());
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
        if let Some(active) = observed.as_ref()
            && current.is_none()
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
            verify_limits(active.grant()?, probe(&log)?)?;
            if matches!(package, DISK | SHADOW_DISK) {
                let path = disk.context("missing live native scratch observation")?;
                let occupied = scratch(run, &["released", &path]).await?;
                ensure!(
                    occupied.trim() == "0",
                    "native worker disk charge remained occupied"
                );
                fs::write(
                    run.artifacts
                        .join(format!("{package}-{label}-scratch-released.txt")),
                    format!("{path}\n{occupied}"),
                )?;
            }
            if outcome == "succeeded" {
                verify_rpm(run, package, &build).await?;
            }
            return Ok(Build {
                active: active.clone(),
                log,
            });
        }
        sleep(run.poll).await;
    }
}

async fn scratch(run: &Run, args: &[&str]) -> Result<String> {
    run.exec(
        Command::new("bash")
            .arg(run.root.join("e2e/sizing-protocol.sh"))
            .arg("scratch")
            .args(args),
    )
    .await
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
        off.active.job_id,
        "succeeded",
    )
    .await?;
    let actual = off.active.grant()?;
    ensure!(
        off.active.shadow_grant.is_none(),
        "off returned a recommendation"
    );
    ensure!(
        shadow.active.grant()? == actual,
        "shadow changed the actual static grant"
    );
    ensure!(
        shadow
            .active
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
        fault.log.contains("No space left on device"),
        "shadow did not preserve the genuine ENOSPC failure"
    );
    browser.logout().await
}

async fn compile_error(run: &mut Run) -> Result<()> {
    let browser = Browser::login(run).await?;
    submit(run, COMPILE, "compile").await?;
    let fault = wait(run, &browser, COMPILE, "compile", 0, "failed").await?;
    ensure!(
        fault.log.contains("SIZING_EXPECTED_COMPILER_ERROR"),
        "ordinary compiler failure was not observed in the native guest"
    );
    browser.logout().await
}

fn verify_limits(grant: &Grant, actual: &str) -> Result<()> {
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
        jobs == grant.jobs
            && page.is_power_of_two()
            && memory == grant.charged.memory_bytes / page * page
            && period != 0
            && u128::from(quota) * 1_000 == u128::from(grant.cpu_limit_millis) * u128::from(period),
        "native build did not execute with the reported grant: {actual}"
    );
    Ok(())
}

async fn guest_oom(run: &mut Run) -> Result<()> {
    let browser = Browser::login(run).await?;
    submit(run, OOM, "oom").await?;
    let failed = wait(run, &browser, OOM, "guest-oom", 0, "failed").await?;
    ensure!(
        failed.active.grant()?.charged.memory_bytes < 448 * MIB
            && failed
                .log
                .lines()
                .any(|line| line == "sizing-probe: touching 448 MiB")
            && !failed
                .log
                .lines()
                .any(|line| line == "sizing-probe: touched 448 MiB"),
        "the constrained guest did not fail while touching more memory than its grant"
    );
    scratch(run, &["default", "large-memory"]).await?;
    let result = async {
        rebuild(run, OOM).await?;
        let larger = wait(
            run,
            &browser,
            OOM,
            "larger-memory",
            failed.active.job_id,
            "succeeded",
        )
        .await?;
        ensure!(
            larger.active.grant()?.charged.memory_bytes >= 768 * MIB
                && larger
                    .log
                    .lines()
                    .any(|line| line == "sizing-probe: touched 448 MiB"),
            "the larger memory grant did not complete the same allocation"
        );
        Ok(())
    }
    .await;
    let restore = scratch(run, &["default", "small-memory"]).await;
    result.and(restore.map(|_| ()))?;
    browser.logout().await
}

async fn disk(run: &mut Run) -> Result<()> {
    let browser = Browser::login(run).await?;
    submit(run, DISK, "disk").await?;
    let cold = wait(run, &browser, DISK, "cold", 0, "failed").await?;
    ensure!(
        cold.active.grant()?.charged.disk_bytes == COLD_DISK
            && cold.log.contains("No space left on device"),
        "the small native disk grant did not produce genuine ENOSPC"
    );
    scratch(run, &["default", "wide"]).await?;
    let result = async {
        rebuild(run, DISK).await?;
        let wide = wait(run, &browser, DISK, "wide", cold.active.job_id, "succeeded").await?;
        ensure!(
            wide.active.grant()?.charged.disk_bytes == WIDE_DISK
                && wide.log.contains("sizing-probe: allocated "),
            "same RPM did not allocate its payload on the larger native grant"
        );
        Ok(())
    }
    .await;
    let restore = scratch(run, &["default", "cold"]).await;
    result.and(restore.map(|_| ()))?;
    browser.logout().await
}

async fn parallel_race(run: &mut Run) -> Result<()> {
    let browser = Browser::login(run).await?;
    submit(run, RACE, "race").await?;
    let failed = wait(run, &browser, RACE, "parallel", 0, "failed").await?;
    ensure!(
        failed.active.grant()?.jobs > 1 && failed.log.contains("File exists"),
        "the native RPM did not exercise concurrent recipe jobs"
    );
    scratch(run, &["default", "serial"]).await?;
    let result = async {
        rebuild(run, RACE).await?;
        let serial = wait(
            run,
            &browser,
            RACE,
            "serial",
            failed.active.job_id,
            "succeeded",
        )
        .await?;
        ensure!(
            serial.active.grant()?.jobs == 1 && !serial.log.contains("File exists"),
            "the single-job grant did not avoid the same recipe race"
        );
        Ok(())
    }
    .await;
    let restore = scratch(run, &["default", "parallel"]).await;
    result.and(restore.map(|_| ()))?;
    browser.logout().await
}
