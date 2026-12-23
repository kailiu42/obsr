//! Real RPM probes for the two mixed worker protocol directions.

use std::fs;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use reqwest::Method;
use roxmltree::Document;
use serde::Deserialize;
use tokio::process::Command;
use tokio::time::{Instant, sleep, timeout};

use crate::e2e::{Run, p2_source::bff::Browser};

const PROJECT: &str = "obsr-e2e:protocol";
const BUILD: &str = "/build/obsr-e2e:protocol/standard/x86_64";
const WORKER: &str = "obsr-dev-control-plane";
const HOLD: &str = "obsr-protocol-hold";
const PROBE: &str = "obsr-protocol-probe";
const OVERSIZE: &str = "obsr-protocol-oversize";
const WORKSPACE_BYTES: u64 = 1 << 30;
const ALLOCATION_BYTES: u64 = 1280 << 20;
const HOLD_SECONDS: u64 = 90;
const OCCUPIED_INTERVAL: Duration = Duration::from_secs(10);
// Longer than a dispatcher idle rescan (30 seconds with up to 10% jitter).
const VACANT_INTERVAL: Duration = Duration::from_secs(40);

/// Check fixed-slot degradation on the current control plane or a fresh legacy control plane.
pub(super) async fn run(run: &mut Run) -> Result<()> {
    run.login_admin().await?;
    run.reset_projects(&[PROJECT]).await?;
    run.admin_request(Method::PUT, &format!("/source/{PROJECT}/_meta"))
        .header("Content-Type", "application/xml")
        .body(format!(
            r#"<project name="{PROJECT}"><title>Worker protocol compatibility</title>
            <description/><person userid="obsr-e2e" role="maintainer"/>
            <repository name="standard"><path project="obsr-e2e:base" repository="standard"/>
            <arch>x86_64</arch></repository></project>"#
        ))
        .send()
        .await?
        .error_for_status()?;
    if std::env::var("OBSR_E2E_PROTOCOL_MODE").as_deref() == Ok("old-dispatcher") {
        // The current worker is the only worker installed in the pinned stack.
        // Its configured value (2) is observed by rpmbuild itself.
        let srcmd5 = submit_probe(run, PROBE, 2, 0).await?;
        finish(run, PROBE, &srcmd5, Some(2), None, "legacy").await?;
        return Ok(());
    }

    run.allow_containers(&[PROJECT]).await?;
    let browser = Browser::login(run).await?;
    let result = old_worker(run, &browser).await;
    let logout = browser.logout().await;
    result.and(logout)
}

async fn old_worker(run: &mut Run, browser: &Browser) -> Result<()> {
    let oversize = submit(
        run,
        OVERSIZE,
        include_str!("../../../e2e/fixtures/sizing/protocol-oversize.spec"),
    )
    .await?;
    let learned_count = finish(run, OVERSIZE, &oversize, None, None, "learned").await?;
    let learned_job = learned_oversize(run, browser).await?;
    let learned_history = job_history(run, OVERSIZE, "before-switch").await?;

    run.exec(
        Command::new("bash")
            .arg(run.root.join("e2e/env.sh"))
            .args(["sizing-protocol-switch", &run.api]),
    )
    .await?;
    let first = submit_probe(run, HOLD, 1, HOLD_SECONDS).await?;
    let active = timeout(run.build_timeout, async {
        loop {
            let current = resources(run, browser, HOLD, "active").await?;
            if let Some(attempt) = current.current {
                ensure!(attempt.attempt == 1, "holder required multiple attempts");
                let grant = attempt.grant.context("holder has no fixed-slot grant")?;
                ensure!(
                    grant.jobs == 1,
                    "holder's fixed-slot grant did not use jobs=1"
                );
                ensure!(
                    grant.charged.disk_bytes == WORKSPACE_BYTES,
                    "holder's fixed-slot disk grant was {} bytes, expected {WORKSPACE_BYTES}",
                    grant.charged.disk_bytes
                );
                break Ok::<_, anyhow::Error>(attempt.job_id);
            }
            sleep(run.poll).await;
        }
    })
    .await
    .context("rev1 worker did not claim the holder RPM")??;

    run.request(
        Method::POST,
        &format!("/build/{PROJECT}?cmd=rebuild&package={OVERSIZE}&repository=standard&arch=x86_64"),
    )
    .send()
    .await?
    .error_for_status()?;
    let second = submit_probe(run, PROBE, 1, 0).await?;
    // Require the second RPM to be schedulable while the exact first attempt
    // occupies the worker; a missing worker alone cannot satisfy the oracle.
    timeout(Duration::from_secs(HOLD_SECONDS), async {
        let mut scheduled_since = None;
        loop {
            let queued = status(run, PROBE, "queued").await?;
            let oversize_queued = status(run, OVERSIZE, "occupied").await?;
            let probe = resources(run, browser, PROBE, "queued").await?;
            unclaimed_oversize(run, browser, "occupied", learned_job).await?;
            let holder = resources(run, browser, HOLD, "occupied").await?;
            ensure!(probe.current.is_none(), "one rev1 slot claimed two RPMs");
            ensure!(
                holder
                    .current
                    .is_some_and(|attempt| attempt.job_id == active && attempt.attempt == 1),
                "the occupied-slot check did not observe the original holder"
            );
            if queued.as_deref() == Some("scheduled")
                && oversize_queued.as_deref() == Some("scheduled")
            {
                if scheduled_since.get_or_insert_with(Instant::now).elapsed() >= OCCUPIED_INTERVAL {
                    break Ok::<_, anyhow::Error>(());
                }
            } else {
                scheduled_since = None;
            }
            sleep(run.poll).await;
        }
    })
    .await
    .context("did not observe both RPMs queued while the rev1 slot was occupied")??;

    finish(run, HOLD, &first, Some(1), None, "rev1").await?;
    finish(run, PROBE, &second, Some(1), None, "rev1").await?;
    for package in [HOLD, PROBE] {
        let after = resources(run, browser, package, "settled").await?;
        ensure!(
            after.current.is_none() && after.builds.is_empty() && after.profile.is_none(),
            "{package}: a rev1 build produced telemetry or learned a profile"
        );
    }
    let vacant = observe_vacant(run, browser, learned_job).await?;
    ensure!(
        job_history(run, OVERSIZE, "after-vacant").await? == learned_history,
        "{OVERSIZE}: a new attempt settled before the rev1 worker was replaced"
    );
    save(
        run,
        OVERSIZE,
        "slot-observations.txt",
        &format!(
            "Rebuild stayed scheduled without an active attempt for at least {}s with holder job \
             {active}, then for {}s with worker {WORKER} idle.\n",
            OCCUPIED_INTERVAL.as_secs(),
            vacant.as_secs()
        ),
    )?;

    run.exec(Command::new("bash").arg(run.root.join("e2e/env.sh")).args([
        "sizing",
        &run.api,
        "restore-worker",
    ]))
    .await?;
    finish(
        run,
        OVERSIZE,
        &oversize,
        None,
        Some(learned_count),
        "restored",
    )
    .await?;
    Ok(())
}

async fn learned_oversize(run: &Run, browser: &Browser) -> Result<i64> {
    timeout(run.build_timeout, async {
        loop {
            let learned = resources(run, browser, OVERSIZE, "learned").await?;
            if let Some(profile) = learned.profile {
                ensure!(
                    profile
                        .disk_bound
                        .is_some_and(|bound| bound > WORKSPACE_BYTES as f64),
                    "{OVERSIZE}: learned disk_bound {:?} must exceed {WORKSPACE_BYTES} bytes",
                    profile.disk_bound
                );
                let [build] = learned.builds.as_slice() else {
                    bail!("{OVERSIZE}: expected one completed build while learning");
                };
                ensure!(
                    build.attempt == 1
                        && build.disk_peak.is_some_and(|peak| peak >= ALLOCATION_BYTES),
                    "{OVERSIZE}: first attempt did not measure the allocated disk ballast"
                );
                return Ok(build.job_id);
            }
            sleep(run.poll).await;
        }
    })
    .await
    .context("oversize RPM did not produce a learned profile")?
}

async fn unclaimed_oversize(run: &Run, browser: &Browser, stage: &str, learned: i64) -> Result<()> {
    let queued = resources(run, browser, OVERSIZE, stage).await?;
    ensure!(
        queued.current.is_none(),
        "{OVERSIZE}: rev1 claimed the rebuild ({stage})"
    );
    ensure!(
        matches!(queued.builds.as_slice(), [build] if build.job_id == learned),
        "{OVERSIZE}: the completed builds changed before the worker was replaced ({stage})"
    );
    Ok(())
}

async fn observe_vacant(run: &mut Run, browser: &Browser, learned: i64) -> Result<Duration> {
    timeout(run.build_timeout, async {
        let mut vacant_since = None;
        loop {
            ensure!(
                status(run, OVERSIZE, "vacant").await?.as_deref() == Some("scheduled"),
                "{OVERSIZE}: the rebuild did not stay scheduled after the positive probes"
            );
            unclaimed_oversize(run, browser, "vacant", learned).await?;
            let xml = run.get("/build/_workerstatus").await?;
            save(run, OVERSIZE, "vacant-workerstatus.xml", &xml)?;
            let idle = Document::parse(&xml)?
                .root_element()
                .children()
                .any(|node| {
                    node.has_tag_name("idle") && node.attribute("workerid") == Some(WORKER)
                });
            if idle {
                let elapsed = vacant_since.get_or_insert_with(Instant::now).elapsed();
                if elapsed >= VACANT_INTERVAL {
                    return Ok(elapsed);
                }
            } else {
                ensure!(
                    vacant_since.is_none(),
                    "rev1 worker stopped being idle during the vacant interval"
                );
            }
            sleep(run.poll).await;
        }
    })
    .await
    .context("did not observe the oversize RPM queued while the rev1 slot was vacant")?
}

async fn submit_probe(run: &mut Run, package: &str, jobs: u32, hold: u64) -> Result<String> {
    let spec = format!(
        r#"Name: {package}
Version: 1.0
Release: 0
Summary: Fixed slot RPM probe
License: MIT
BuildArch: noarch

%description
Worker protocol compatibility probe.

%build
jobs="%{{?_smp_mflags}}"
case " $jobs " in
    *" -j{jobs} "*|*" -j {jobs} "*) ;;
    *) echo "Unexpected RPM build flags: $jobs"; exit 1 ;;
esac
printf '%s%s\n' 'OBSR protocol actual jobs: ' '{jobs}'
sleep {hold}

%install
install -d %{{buildroot}}%{{_datadir}}/{package}
echo protocol >%{{buildroot}}%{{_datadir}}/{package}/marker

%files
%{{_datadir}}/{package}/marker
"#
    );
    submit(run, package, &spec).await
}

async fn submit(run: &mut Run, package: &str, spec: &str) -> Result<String> {
    run.refresh().await?;
    let source = format!("/source/{PROJECT}/{package}");
    run.request(Method::PUT, &format!("{source}/_meta"))
        .header("Content-Type", "application/xml")
        .body(format!(
            r#"<package name="{package}" project="{PROJECT}"><title>{package}</title><description/></package>"#
        ))
        .send()
        .await?
        .error_for_status()?;
    run.request(Method::PUT, &format!("{source}/{package}.spec"))
        .header("Content-Type", "application/octet-stream")
        .body(spec.to_owned())
        .send()
        .await?
        .error_for_status()?;
    let directory = run.get(&source).await?;
    Document::parse(&directory)?
        .root_element()
        .attribute("srcmd5")
        .map(str::to_owned)
        .with_context(|| format!("{package}: no source revision after spec upload"))
}

async fn status(run: &mut Run, package: &str, stage: &str) -> Result<Option<String>> {
    run.refresh().await?;
    let xml = run.get(&format!("/build/{PROJECT}/_result")).await?;
    save(run, package, &format!("{stage}-result.xml"), &xml)?;
    let document = Document::parse(&xml)?;
    let result = document.descendants().find(|node| {
        node.has_tag_name("result")
            && node.attribute("repository") == Some("standard")
            && node.attribute("arch") == Some("x86_64")
    });
    Ok(result
        .and_then(|node| {
            node.children().find(|child| {
                child.has_tag_name("status") && child.attribute("package") == Some(package)
            })
        })
        .and_then(|child| child.attribute("code"))
        .map(str::to_owned))
}

async fn job_history(run: &Run, package: &str, stage: &str) -> Result<String> {
    let history = run
        .get(&format!("{BUILD}/_jobhistory?package={package}&limit=1"))
        .await?;
    save(run, package, &format!("{stage}-history.xml"), &history)?;
    Ok(history)
}

async fn finish(
    run: &mut Run,
    package: &str,
    srcmd5: &str,
    jobs: Option<u32>,
    previous: Option<u64>,
    stage: &str,
) -> Result<u64> {
    let bcnt = timeout(run.build_timeout, async {
        loop {
            if let Some(code @ ("succeeded" | "failed")) =
                status(run, package, stage).await?.as_deref()
            {
                let history = job_history(run, package, stage).await?;
                let document = Document::parse(&history)?;
                if let Some(job) = document.root_element().children().find(|node| {
                    node.has_tag_name("jobhist")
                        && node.attribute("package") == Some(package)
                        && node.attribute("srcmd5") == Some(srcmd5)
                        && node.attribute("code") == Some(code)
                }) {
                    let count = job
                        .attribute("bcnt")
                        .context("missing RPM build count")?
                        .parse()?;
                    if previous.is_none_or(|old| count > old) {
                        let log = run
                            .get(&format!("{BUILD}/{package}/_log?nostream=1"))
                            .await?;
                        save(run, package, &format!("{stage}-build.log"), &log)?;
                        ensure!(code == "succeeded", "{package}: RPM build {code}");
                        let marker = jobs.map_or_else(
                            || "OBSR protocol allocated 1280 MiB".to_owned(),
                            |jobs| format!("OBSR protocol actual jobs: {jobs}"),
                        );
                        ensure!(
                            log.lines().any(|line| line.ends_with(&marker)),
                            "{package}: successful RPM build did not emit {marker:?}"
                        );
                        break Ok::<_, anyhow::Error>(count);
                    }
                }
            }
            sleep(run.poll).await;
        }
    })
    .await
    .with_context(|| format!("{package}: timed out waiting for the {stage} build of {srcmd5}"))??;

    let binaries = run.get(&format!("{BUILD}/{package}")).await?;
    save(run, package, &format!("{stage}-binaries.xml"), &binaries)?;
    let prefix = format!("{package}-1.0-");
    let binary = Document::parse(&binaries)?
        .descendants()
        .filter(|node| node.has_tag_name("binary"))
        .filter_map(|node| node.attribute("filename"))
        .find(|name| {
            name.starts_with(&prefix) && name.ends_with(".noarch.rpm") && !name.contains('/')
        })
        .with_context(|| format!("{package}: real noarch RPM missing"))?
        .to_owned();
    let rpm = run
        .request(Method::GET, &format!("{BUILD}/{package}/{binary}"))
        .send()
        .await?
        .error_for_status()?
        .bytes()
        .await?;
    ensure!(
        rpm.starts_with(&[0xed, 0xab, 0xee, 0xdb]),
        "{package}: invalid RPM"
    );
    fs::write(run.artifacts.join(binary), rpm)?;
    Ok(bcnt)
}

#[derive(Deserialize)]
struct Resources {
    profile: Option<Profile>,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    current: Option<Attempt>,
    builds: Vec<Attempt>,
}

#[derive(Deserialize)]
struct Profile {
    disk_bound: Option<f64>,
}

#[derive(Deserialize)]
struct Attempt {
    job_id: i64,
    attempt: u32,
    grant: Option<Grant>,
    disk_peak: Option<u64>,
}

#[derive(Deserialize)]
struct Grant {
    jobs: u32,
    charged: Charge,
}

#[derive(Deserialize)]
struct Charge {
    disk_bytes: u64,
}

async fn resources(run: &Run, browser: &Browser, package: &str, stage: &str) -> Result<Resources> {
    let path = format!(
        "/ui-api/v1/projects/{PROJECT}/packages/{package}/repositories/standard/x86_64/resources"
    );
    let response = browser.request(Method::GET, &path).send().await?;
    let code = response.status();
    let body = response.text().await?;
    save(run, package, &format!("{stage}-resources.json"), &body)?;
    if !code.is_success() {
        bail!("{package}: resource snapshot returned {code}");
    }
    Ok(serde_json::from_str(&body)?)
}

fn save(run: &Run, package: &str, name: &str, content: &str) -> Result<()> {
    fs::write(
        run.artifacts.join(format!("{package}-{name}")),
        run.scrub(content),
    )?;
    Ok(())
}
