//! Gate Arch builds on paired, independently reopened repository publications.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, ensure};
use reqwest::Method;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader, Lines};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::time::timeout;

use super::seed::{BUILD_PATH, LockedPackage};
use crate::e2e::oracle::{self, Side};
use crate::e2e::{Run, exec};

const WATCH_SECONDS: u64 = 30;
const PVC_ROOT: &str = "/pvc";

#[derive(Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd)]
struct Identity {
    name: String,
    evr: String,
    arch: String,
}

impl Identity {
    fn locked(filename: &str) -> Result<Self> {
        let (package_version, arch) = filename
            .trim_end_matches(".pkg.tar.zst")
            .rsplit_once('-')
            .context("missing architecture")?;
        let (package, release) = package_version
            .rsplit_once('-')
            .context("missing release")?;
        let (name, version) = package.rsplit_once('-').context("missing version")?;
        Ok(Self {
            name: name.into(),
            evr: format!("{version}-{release}"),
            arch: arch.into(),
        })
    }
}

#[derive(Debug, Deserialize)]
struct Member {
    #[serde(flatten)]
    identity: Identity,
    requires: Vec<String>,
}

fn check_prefix<'a>(
    members: &'a [Member],
    prefix: &BTreeMap<Identity, &str>,
) -> Result<BTreeMap<&'a Identity, &'a [String]>> {
    let mut actual = BTreeMap::new();
    for member in members {
        ensure!(
            prefix.contains_key(&member.identity),
            "unexpected snapshot member {:?}",
            member.identity
        );
        ensure!(
            actual
                .insert(&member.identity, member.requires.as_slice())
                .is_none(),
            "duplicate snapshot member {:?}",
            member.identity
        );
    }
    ensure!(
        actual.len() == prefix.len(),
        "snapshot missing locked members: {:?}",
        prefix
            .iter()
            .filter(|(identity, _)| !actual.contains_key(identity))
            .map(|(_, filename)| filename)
            .collect::<Vec<_>>()
    );
    Ok(actual)
}

fn compare(
    upstream: &[Member],
    candidate: &[Member],
    prefix: &BTreeMap<Identity, &str>,
) -> Result<()> {
    let upstream = check_prefix(upstream, prefix).context("OBS readback")?;
    let candidate = check_prefix(candidate, prefix).context("OBSR readback")?;
    for ((package, expected), (_, actual)) in upstream.into_iter().zip(candidate) {
        ensure!(
            expected == actual,
            "ordered requires for {package:?}: OBS {expected:?}; OBSR {actual:?}"
        );
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
struct UpstreamVolume {
    container: String,
    directory: PathBuf,
}

#[derive(Debug, Deserialize)]
struct ObsrVolume {
    volume: String,
    subpath: String,
    repository: u64,
    root_identity: String,
    target_identity: String,
    staging_identity: String,
}

#[derive(Debug, Deserialize)]
struct Volumes {
    image: String,
    upstream: UpstreamVolume,
    obsr: ObsrVolume,
}

impl Volumes {
    fn parse(discovery: &str) -> Result<Self> {
        fn mount_name_byte(byte: u8) -> bool {
            byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-')
        }

        let volumes: Self =
            serde_json::from_str(discovery).context("invalid snapshot discovery")?;
        // Keep discovery values literal in Docker's comma-separated mount options.
        let name = volumes.obsr.volume.as_bytes();
        ensure!(
            name.first().is_some_and(u8::is_ascii_alphanumeric)
                && name.iter().copied().all(mount_name_byte),
            "invalid OBSR discovery volume name"
        );
        ensure!(
            volumes.obsr.subpath.split('/').all(|component| {
                !matches!(component, "" | "." | "..") && component.bytes().all(mount_name_byte)
            }),
            "invalid OBSR discovery volume subpath"
        );
        Ok(volumes)
    }
}

enum WatchVolume<'a> {
    Upstream(&'a UpstreamVolume),
    Obsr(&'a ObsrVolume),
}

fn bind(command: &mut Command, source: &Path, target: &str) {
    command.args([
        "--mount",
        &format!(
            "type=bind,source={},target={target},readonly",
            source.display()
        ),
    ]);
}

struct Watch {
    child: Child,
    requests: ChildStdin,
    responses: Lines<BufReader<ChildStdout>>,
    timeline: File,
    reports: PathBuf,
    side: Side,
}

impl Watch {
    async fn start(
        run: &Run,
        volume: WatchVolume<'_>,
        image: &str,
        reports: PathBuf,
    ) -> Result<Self> {
        fs::create_dir(&reports)?;
        let stderr = File::create(reports.join("watch.stderr"))?;
        let timeline = File::create(reports.join("timeline.jsonl"))?;
        let mut command = Command::new(&run.engine);
        command.args([
            "run",
            "--rm",
            "-i",
            "--pull=never",
            "--network=none",
            "--read-only",
            "--cap-drop=ALL",
        ]);
        let (side, directory) = match volume {
            WatchVolume::Upstream(volume) => {
                command.args([
                    "--cap-add=SYS_PTRACE",
                    "--cap-add=DAC_OVERRIDE",
                    "--pid",
                    &format!("container:{}", volume.container),
                ]);
                (
                    Side::Upstream,
                    Path::new("/proc/1/root").join(volume.directory.strip_prefix("/")?),
                )
            }
            WatchVolume::Obsr(volume) => {
                command.args([
                    "--cap-add=DAC_OVERRIDE",
                    "--mount",
                    &format!(
                        "type=volume,source={},target={PVC_ROOT},volume-subpath={},readonly,volume-nocopy",
                        volume.volume, volume.subpath
                    ),
                ]);
                (
                    Side::Obsr,
                    PathBuf::from(format!("{PVC_ROOT}/build/{}/x86_64", volume.repository)),
                )
            }
        };
        bind(
            &mut command,
            &run.root.join("e2e/arch-watch.py"),
            "/watch.py",
        );
        command.args([
            "--mount",
            &format!("type=bind,source={},target=/report", reports.display()),
            "--entrypoint",
            "python3",
            image,
            "-B",
            "/watch.py",
        ]);
        command.arg(directory);
        command.args([side.label(), "/report", &WATCH_SECONDS.to_string()]);
        if let WatchVolume::Obsr(volume) = volume {
            command.args([
                &volume.root_identity,
                &volume.target_identity,
                &volume.staging_identity,
            ]);
        }
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(stderr)
            .kill_on_drop(true)
            .spawn()?;
        let requests = child.stdin.take().context("watcher stdin not piped")?;
        let responses =
            BufReader::new(child.stdout.take().context("watcher stdout not piped")?).lines();
        let mut watch = Self {
            child,
            requests,
            responses,
            timeline,
            reports,
            side,
        };
        watch.reply().await.context("starting directory observer")?;
        Ok(watch)
    }

    fn record(&mut self, event: Value) -> Result<()> {
        let wall_ms = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis();
        writeln!(
            self.timeline,
            "{}",
            json!({"wall_ms": wall_ms, "event": event})
        )?;
        Ok(())
    }

    async fn reply(&mut self) -> Result<()> {
        let reply = timeout(
            Duration::from_secs(WATCH_SECONDS + 15),
            self.responses.next_line(),
        )
        .await
        .with_context(|| format!("{} watcher did not reply", self.side.label()))??
        .with_context(|| format!("{} watcher exited; see watch.stderr", self.side.label()))?;
        let reply: Value = serde_json::from_str(&reply).context("invalid observer reply")?;
        let success = reply["ok"] == true;
        let error = reply["error"].as_str().map(str::to_owned);
        self.record(reply)?;
        ensure!(
            success,
            "{} observer: {}",
            self.side.label(),
            error.as_deref().unwrap_or("failed without diagnostic")
        );
        Ok(())
    }

    async fn send(&mut self, op: &str) -> Result<()> {
        self.requests.write_all(op.as_bytes()).await?;
        self.requests.write_all(b"\n").await?;
        self.reply().await
    }

    async fn read_snapshot(&self, run: &Run, image: &str, stem: &str) -> Result<Vec<Member>> {
        let filename = format!("{stem}.solv");
        let mut command = match self.side {
            Side::Obsr => {
                let mut command = Command::new(
                    std::env::current_exe()?
                        .with_file_name("examples")
                        .join("arch-solv"),
                );
                command.arg(self.reports.join(&filename));
                command
            }
            Side::Upstream => {
                let mut command = Command::new(&run.engine);
                command.args([
                    "run",
                    "--rm",
                    "--pull=never",
                    "--network=none",
                    "--read-only",
                ]);
                bind(&mut command, &self.reports, "/report");
                bind(
                    &mut command,
                    &run.root.join("e2e/arch-upstream-solv.pl"),
                    "/decode.pl",
                );
                command.args(["--entrypoint", "perl", image, "/decode.pl"]);
                command.arg(Path::new("/report").join(&filename));
                command
            }
        };
        let output = exec::capture(&mut command, &run.private).await?;
        fs::write(self.reports.join(format!("{stem}.json")), &output.stdout)?;
        ensure!(
            output.status.success(),
            "{} decoding {filename}: {}",
            self.side.label(),
            String::from_utf8_lossy(&output.stderr).trim()
        );
        Ok(serde_json::from_slice(&output.stdout)?)
    }

    async fn check_empty(&self, run: &Run, image: &str) -> Result<()> {
        if self.reports.join("baseline.solv").try_exists()? {
            ensure!(
                self.read_snapshot(run, image, "baseline").await?.is_empty(),
                "{} base snapshot is not empty",
                self.side.label()
            );
        }
        Ok(())
    }

    async fn upload(
        &mut self,
        run: &Run,
        image: &str,
        step: usize,
        package: &LockedPackage<'_>,
        file: &Path,
    ) -> Result<Vec<Member>> {
        let wipe = step == 1;
        let suffix = if wipe { "?wipe=1" } else { "" };
        let path = format!("{BUILD_PATH}/{}{suffix}", package.filename);
        let body = fs::read(file)?;
        let request = match self.side {
            Side::Upstream => oracle::upstream(run, "Admin", Method::PUT, &path),
            Side::Obsr => run.admin_request(Method::PUT, &path),
        };
        self.send("begin").await?;
        self.record(json!({
            "put": path, "step": step, "wipe": wipe, "package_sha256": package.sha256(),
        }))?;
        let response = request
            .header("Content-Type", "application/octet-stream")
            .body(body)
            .send()
            .await;
        let response = match response {
            Ok(response) => response,
            Err(error) => {
                let _ = self.send("abort").await;
                return Err(error).with_context(|| format!("{} PUT {path}", self.side.label()));
            }
        };
        let status = response.status();
        self.record(json!({"status": status.as_u16()}))?;
        if !status.is_success() {
            let _ = self.send("abort").await;
            fs::write(
                self.reports.join(format!("step-{step}.http.txt")),
                run.scrub(&response.text().await?),
            )?;
            anyhow::bail!("{} PUT {path}: {status}", self.side.label());
        }
        self.send("capture").await?;
        let members = self
            .read_snapshot(run, image, &format!("step-{step}"))
            .await?;
        self.record(json!({"reopened": step, "members": members.len()}))?;
        self.send("end").await?;
        Ok(members)
    }

    async fn stop(mut self) -> Result<()> {
        self.send("stop").await?;
        ensure!(
            self.child.wait().await?.success(),
            "observer failed to stop"
        );
        Ok(())
    }
}

pub(super) async fn replay(
    run: &mut Run,
    packages: &[LockedPackage<'_>],
    files: &[PathBuf],
    reports: &Path,
) -> Result<()> {
    fs::create_dir(reports)?;
    let discovery = run
        .exec(
            Command::new("bash")
                .arg(run.root.join("e2e/arch-snapshot-env.sh"))
                .arg(&run.engine),
        )
        .await?;
    let volumes = Volumes::parse(&discovery)?;
    let image = volumes.image.as_str();
    let mut upstream = Watch::start(
        run,
        WatchVolume::Upstream(&volumes.upstream),
        image,
        reports.join("upstream"),
    )
    .await
    .context("OBS volume observer")?;
    let mut candidate = Watch::start(
        run,
        WatchVolume::Obsr(&volumes.obsr),
        image,
        reports.join("obsr"),
    )
    .await
    .context("OBSR volume observer")?;
    upstream.check_empty(run, image).await?;
    candidate.check_empty(run, image).await?;

    let mut prefix = BTreeMap::new();
    // Refresh before each upload pair: a full replay can exceed an Admin token lifetime.
    for (index, (package, file)) in packages.iter().zip(files).enumerate() {
        let step = index + 1;
        let result = async {
            run.login_admin().await?;
            prefix.insert(Identity::locked(package.filename)?, package.filename);
            let baseline = upstream.upload(run, image, step, package, file).await?;
            check_prefix(&baseline, &prefix).context("OBS readback")?;
            let obsr = candidate.upload(run, image, step, package, file).await?;
            compare(&baseline, &obsr, &prefix)
        }
        .await;
        if let Err(error) = result {
            let message = format!("seed step {step}, {}: {error:#}", package.filename);
            fs::write(reports.join("first-failure.txt"), run.scrub(&message))?;
            anyhow::bail!("{message}");
        }
    }
    upstream.stop().await?;
    candidate.stop().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn discovery(obsr: Value) -> String {
        json!({
            "image": "sha256:fixture",
            "upstream": {"container": "backend", "directory": "/srv/obs/build"},
            "obsr": obsr,
        })
        .to_string()
    }

    #[test]
    fn legacy_obsr_discovery_without_volume_proof_is_rejected() {
        let legacy = discovery(json!({
            "container": "kind-worker",
            "directory": "/var/local/obsr/build/42/x86_64",
        }));
        assert!(
            Volumes::parse(&legacy).is_err(),
            "accepted OBSR discovery without volume proof"
        );
    }

    #[test]
    fn obsr_discovery_rejects_mount_option_injection_and_escaping_subpaths() -> Result<()> {
        let proof = |volume: &str, subpath: &str| {
            discovery(json!({
                "volume": volume,
                "subpath": subpath,
                "repository": 42,
                "root_identity": "1:10",
                "target_identity": "1:11",
                "staging_identity": "1:12",
            }))
        };
        let name = "kind.vol-1_2";
        let nested = "local-path/pvc-1";
        Volumes::parse(&proof(name, nested))?;
        for (volume, subpath) in [
            ("", nested),
            ("/var/lib/docker", nested),
            ("kind,source=other", nested),
            (name, ""),
            (name, "/local-path/pvc-1"),
            (name, "."),
            (name, "local-path/../other-pvc"),
            (name, "local-path//pvc-1"),
            (name, "local-path/pvc-1,volume-subpath=other-pvc"),
        ] {
            assert!(
                Volumes::parse(&proof(volume, subpath)).is_err(),
                "accepted unsafe volume {volume:?} or subpath {subpath:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn membership_is_checked_against_the_locked_prefix() -> Result<()> {
        let file = "zlib-1:1.4-1-x86_64.pkg.tar.zst";
        let prefix = BTreeMap::from([(Identity::locked(file)?, file)]);
        let member = serde_json::from_str(
            r#"{"name":"zlib","evr":"1:1.4-1","arch":"x86_64","requires":[]}"#,
        )?;
        assert!(
            check_prefix(&[], &prefix).is_err(),
            "accepted stale snapshot"
        );
        assert!(
            check_prefix(&[member], &prefix).is_ok(),
            "rejected locked package"
        );
        let extras: Vec<Member> = serde_json::from_str(
            r#"[{"name":"zlib","evr":"1:1.4-1","arch":"x86_64","requires":[]},
                 {"name":"zlib","evr":"1:1.4-1","arch":"x86_64","requires":[]}]"#,
        )?;
        assert!(
            check_prefix(&extras, &prefix).is_err(),
            "accepted duplicate member"
        );
        Ok(())
    }

    #[test]
    fn requires_order_is_not_normalized() -> Result<()> {
        let file = "foo-tools-3-2-any.pkg.tar.zst";
        let prefix = BTreeMap::from([(Identity::locked(file)?, file)]);
        let upstream: Vec<Member> = serde_json::from_str(
            r#"[{"name":"foo-tools","evr":"3-2","arch":"any","requires":["x","y"]}]"#,
        )?;
        let candidate: Vec<Member> = serde_json::from_str(
            r#"[{"name":"foo-tools","evr":"3-2","arch":"any","requires":["y","x"]}]"#,
        )?;
        let error = compare(&upstream, &candidate, &prefix).unwrap_err();
        assert!(error.to_string().contains("ordered requires"), "{error:#}");
        Ok(())
    }
}
