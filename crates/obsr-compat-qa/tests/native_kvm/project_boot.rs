//! Offline replay of operator captures from one authorized RFC-0010 staging run.
//!
//! `manifest.json` version 2 has `rows`, `debian_update`, and `missing_initrd`.
//! Every file reference is `{ "path": "relative/file", "sha256": "..." }`.
//! A target is `{ project, repository, package, arch }`, with `arch: "x86_64"`;
//! Debian binary architecture is `amd64`. Record actual paths and bytes, not
//! projections of `osc` responses. References bind the supplied files, not the
//! identity of the operator, authenticity of the staging server, or completeness
//! of the host observation. Capture successive snapshots before replacing them.
//!
//! - Each of `rpm`, `debian`, `arch`, `alpine` has `{format,target,worker}`.
//!   `worker` has `run` (`job.attempt.lease_generation`), raw worker `log`
//!   (tracing text or JSON lines), `guest` (osc build.log), `result`, `buildinfo`,
//!   `buildconfig`, `binaries` (osc captures), `argv` (raw /proc/PID/cmdline),
//!   `artifact` (a produced native package from binaries.xml), `object` (the
//!   selected bootstrap package bytes), `release` (known kernel uname -r), and
//!   `trace` (ordered success observation, below). Both build logs use the probe
//!   line `qa-native-kvm: package=NAME release=REL run=RUN`, with the guest's
//!   `uname -r` and `obsr.run` from `/proc/cmdline`.
//!   Only the Debian row adds `local:{run,argv,log,artifact,trace}`: the QEMU
//!   `obsr.local=build` run, its raw cmdline, merged osc output (including its
//!   `local_run` banner), produced .deb, and success observation.
//! - Each success `trace` is a JSON array of `{target,run,sequence,event}`.
//!   Record in order `{"launch":{"argv_sha256":"..."}}`, `"control_authenticated"`,
//!   `"log_authenticated"`, `"artifact_authenticated"`, `"started"`,
//!   `{"guest_log":{"marker":"..."}}`, `{"artifact_verified":{"filename":"...",
//!   "size":N,"sha256":"..."}}`, and one final success. For workers this is
//!   `{"worker_succeeded":{"log_sha256":"...","guest_sha256":"...",
//!   "result_sha256":"...","binaries_sha256":"..."}}`; for osc it is
//!   `{"local_succeeded":{"log_sha256":"..."}}`. Use positive, increasing
//!   sequence numbers for the same run and target throughout.
//!   Observe the host's successful lane authentications, accepted Build phase,
//!   log marker on the log lane, and verified output on the artifact lane.
//!   Record worker success only on durable committed settlement of that lease;
//!   bind the raw worker/guest logs and osc XML captured for that settlement
//!   before the target changes. The binary listing provides filename and size;
//!   the artifact-lane digest binds the actual downloaded bytes. Record local
//!   success on osc's successful exit with the verified artifact. Do not infer
//!   any of these observations from QEMU arguments or export protocol secrets.
//! - `debian_update` has the bootstrap `source` target, plus `before` and
//!   `recompiled` snapshots `{history,buildinfo,kernel_image:{name,artifact},
//!   captured_at}`. `history` is osc _jobhistory XML; `kernel_image` is the
//!   resolved versioned Linux image name and downloaded upstream .deb, not the
//!   linux-image-amd64 metapackage. `upload:{target,directory,captured_at}` refers
//!   to the upstream source upload and its raw commit response XML. The
//!   `published:{result,binaries,captured_at}` snapshot is of the bootstrap
//!   target. `worker` is the updated Debian consumer's new W receipt. Include its
//!   `consumer_before_history` and `consumer_after_history` XML (before and after
//!   the update) and `consumer_captured_at`. Capture times are Unix seconds.
//! - `missing_initrd` has `target`, `run`, worker `log`, osc `guest` build.log,
//!   `result`, `binaries`, `buildinfo`, `buildconfig`, the captured Debian `object`,
//!   and `trace` of bounded host observation from attempt entry through settlement.
//!   Replay inspects the object's data archive with `dpkg-deb`. Trace is a JSON
//!   array of `{target,run,sequence,event}` entries: report `begin`, any `launch`
//!   (QEMU or alternate execution backend), then `settled`, with increasing
//!   positive sequence numbers. Do not derive this trace from the selection log.

use std::{
    collections::{BTreeMap, HashSet},
    env, fs,
    io::Read,
    path::{Component, Path, PathBuf},
};

use anyhow::{Context as _, Result, ensure};
use roxmltree::{Document, Node};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest as _, Sha256};

use super::{evidence::sha256, hex_digest};

const KERNEL: &str = "kernel-obs-build";
const SELECTED: &str = "selected native KVM boot inputs";
const FAILED: &str = "native KVM attempt failed";
const PROBE: &str = "qa-native-kvm:";
const TEXT_LIMIT: u64 = 32 * 1024 * 1024;
const BINARY_LIMIT: u64 = 2 * 1024 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    version: u32,
    rows: Vec<Row>,
    debian_update: Update,
    missing_initrd: Missing,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Format {
    Rpm,
    Debian,
    Arch,
    Alpine,
}

impl Format {
    const fn proto(self) -> &'static str {
        match self {
            Self::Rpm => "RECIPE_FORMAT_RPM",
            Self::Debian => "RECIPE_FORMAT_DEBIAN",
            Self::Arch => "RECIPE_FORMAT_ARCH",
            Self::Alpine => "RECIPE_FORMAT_ALPINE",
        }
    }

    const fn arch(self) -> &'static str {
        match self {
            Self::Debian => "amd64",
            _ => "x86_64",
        }
    }

    const fn suffix(self) -> &'static str {
        match self {
            Self::Rpm => ".rpm",
            Self::Debian => ".deb",
            Self::Arch => ".pkg.tar.zst",
            Self::Alpine => ".apk",
        }
    }

    const fn magic(self) -> &'static [u8] {
        match self {
            Self::Rpm => b"\xed\xab\xee\xdb",
            Self::Debian => b"!<arch>\n",
            Self::Arch => b"\x28\xb5\x2f\xfd",
            Self::Alpine => b"\x1f\x8b",
        }
    }
}

#[derive(Debug, Deserialize, Eq, Hash, PartialEq)]
#[serde(deny_unknown_fields)]
struct Target {
    project: String,
    repository: String,
    package: String,
    arch: String,
}

impl Target {
    fn validate(&self) -> Result<()> {
        ensure!(
            self.arch == "x86_64"
                && [&self.project, &self.repository, &self.package]
                    .into_iter()
                    .all(|part| token(part)),
            "invalid x86_64 target {self:?}"
        );
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Capture {
    path: PathBuf,
    sha256: String,
}

impl Capture {
    fn path(&self, root: &Path) -> Result<PathBuf> {
        sha256(&self.sha256)?;
        ensure!(
            !self.path.as_os_str().is_empty()
                && self
                    .path
                    .components()
                    .all(|c| matches!(c, Component::Normal(_))),
            "capture path must be root relative: {}",
            self.path.display()
        );
        let path = root.join(&self.path);
        ensure!(
            path.canonicalize()
                .with_context(|| format!("capture {}", self.path.display()))?
                == path
                && path.metadata()?.is_file(),
            "capture must be a regular file without symlinks: {}",
            self.path.display()
        );
        Ok(path)
    }

    fn verify(&self, digest: &[u8]) -> Result<()> {
        ensure!(
            hex_digest(digest) == self.sha256,
            "SHA-256 mismatch for {}",
            self.path.display()
        );
        Ok(())
    }

    fn bytes(&self, root: &Path) -> Result<Vec<u8>> {
        let bytes = small_file(&self.path(root)?)?;
        self.verify(&Sha256::digest(&bytes))?;
        Ok(bytes)
    }

    fn text(&self, root: &Path) -> Result<String> {
        String::from_utf8(self.bytes(root)?)
            .with_context(|| format!("UTF-8 capture {}", self.path.display()))
    }

    fn binary(&self, root: &Path, format: Format) -> Result<(&str, u64)> {
        let filename = self
            .path
            .file_name()
            .and_then(|s| s.to_str())
            .context("missing binary filename")?;
        ensure!(
            token(filename) && filename.ends_with(format.suffix()),
            "expected {format:?} binary, got {filename}"
        );
        let mut file = fs::File::open(self.path(root)?)?.take(BINARY_LIMIT + 1);
        let mut digest = Sha256::new();
        let mut buffer = [0; 64 * 1024];
        let header = &mut buffer[..format.magic().len()];
        file.read_exact(header)
            .with_context(|| format!("read binary header {filename}"))?;
        ensure!(
            &*header == format.magic(),
            "wrong {format:?} binary format for {filename}"
        );
        digest.update(&*header);
        let mut size = header.len() as u64;
        loop {
            let count = file
                .read(&mut buffer)
                .with_context(|| format!("read binary {filename}"))?;
            if count == 0 {
                break;
            }
            digest.update(&buffer[..count]);
            size += count as u64;
        }
        ensure!(size <= BINARY_LIMIT, "oversized binary {filename}");
        self.verify(&digest.finalize())?;
        Ok((filename, size))
    }
}

fn small_file(path: &Path) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    fs::File::open(path)?
        .take(TEXT_LIMIT + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= TEXT_LIMIT,
        "oversized capture {}",
        path.display()
    );
    Ok(bytes)
}

fn token(value: &str) -> bool {
    !value.is_empty()
        && !matches!(value, "." | "..")
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.+-:~%^".contains(&b))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Row {
    format: Format,
    target: Target,
    worker: Worker,
    local: Option<Local>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Worker {
    run: String,
    log: Capture,
    guest: Capture,
    result: Capture,
    buildinfo: Capture,
    buildconfig: Capture,
    binaries: Capture,
    argv: Capture,
    artifact: Capture,
    object: Capture,
    release: String,
    trace: Capture,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Local {
    run: String,
    argv: Capture,
    log: Capture,
    artifact: Capture,
    trace: Capture,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SuccessObservation {
    target: Target,
    run: String,
    sequence: u64,
    event: SuccessEvent,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum SuccessEvent {
    Launch {
        argv_sha256: String,
    },
    ControlAuthenticated,
    LogAuthenticated,
    ArtifactAuthenticated,
    Started,
    GuestLog {
        marker: String,
    },
    ArtifactVerified {
        filename: String,
        size: u64,
        sha256: String,
    },
    WorkerSucceeded {
        log_sha256: String,
        guest_sha256: String,
        result_sha256: String,
        binaries_sha256: String,
    },
    LocalSucceeded {
        log_sha256: String,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Update {
    source: Target,
    before: Bootstrap,
    upload: Upload,
    recompiled: Bootstrap,
    published: Published,
    worker: Worker,
    consumer_before_history: Capture,
    consumer_after_history: Capture,
    consumer_captured_at: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Bootstrap {
    history: Capture,
    buildinfo: Capture,
    kernel_image: KernelImage,
    captured_at: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KernelImage {
    name: String,
    artifact: Capture,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Upload {
    target: Target,
    directory: Capture,
    captured_at: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Published {
    result: Capture,
    binaries: Capture,
    captured_at: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Missing {
    target: Target,
    run: String,
    log: Capture,
    guest: Capture,
    result: Capture,
    binaries: Capture,
    buildinfo: Capture,
    buildconfig: Capture,
    object: Capture,
    trace: Capture,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Observation {
    target: Target,
    run: String,
    sequence: u64,
    event: Event,
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Event {
    Begin,
    Launch,
    Settled,
}

type Fields = BTreeMap<String, String>;

fn event_fields(line: &str, event: &str) -> Result<Option<Fields>> {
    if !line.contains(event) {
        return Ok(None);
    }
    if line.trim_start().starts_with('{') {
        let json: Value =
            serde_json::from_str(line).context("invalid worker journal JSON event")?;
        let fields = json
            .get("fields")
            .and_then(Value::as_object)
            .context("missing tracing fields")?;
        if fields.get("message").and_then(Value::as_str) != Some(event) {
            return Ok(None);
        }
        return Ok(Some(
            fields
                .iter()
                .filter_map(|(key, value)| {
                    if let Some(value) = value.as_str() {
                        Some((key.clone(), value.to_owned()))
                    } else if value.is_number() {
                        Some((key.clone(), value.to_string()))
                    } else {
                        None
                    }
                })
                .collect(),
        ));
    }
    let (_, rest) = line.split_once(event).context("missing journal message")?;
    let mut fields = Fields::new();
    for item in rest.trim_start_matches(':').split_ascii_whitespace() {
        if let Some((key, value)) = item.split_once('=') {
            let value = value.trim_matches([',', '"']);
            ensure!(
                fields.insert(key.to_owned(), value.to_owned()).is_none(),
                "repeated tracing field {key}"
            );
        }
    }
    Ok(Some(fields))
}

fn exactly_one<T>(values: impl IntoIterator<Item = T>, what: &str) -> Result<T> {
    let mut values = values.into_iter();
    let value = values.next().with_context(|| format!("missing {what}"))?;
    ensure!(values.next().is_none(), "ambiguous {what}");
    Ok(value)
}

fn field<'a>(fields: &'a Fields, name: &str) -> Result<&'a str> {
    fields
        .get(name)
        .map(String::as_str)
        .with_context(|| format!("missing log field {name}"))
}

fn log_field(fields: &Fields, name: &str, expected: &str) -> Result<()> {
    ensure!(
        field(fields, name)? == expected,
        "wrong {name} in log (expected {expected})"
    );
    Ok(())
}

fn worker_run(run: &str) -> Result<[&str; 3]> {
    let mut parts = run.split('.');
    let [Some(job), Some(attempt), Some(lease), None] =
        [parts.next(), parts.next(), parts.next(), parts.next()]
    else {
        anyhow::bail!("expected job.attempt.lease_generation: {run}");
    };
    ensure!(
        [job, attempt, lease]
            .into_iter()
            .all(|part| part.parse::<u64>().is_ok_and(|n| n > 0) && !part.starts_with(['0', '+'])),
        "invalid worker attempt {run}"
    );
    Ok([job, attempt, lease])
}

fn matches_attempt(fields: &Fields, run: &str, parts: [&str; 3]) -> bool {
    fields.get("run").is_some_and(|value| value == run)
        || ["job_id", "attempt", "lease_generation"]
            .into_iter()
            .zip(parts)
            .all(|(name, part)| fields.get(name).is_some_and(|value| value == part))
}

fn log_target(fields: &Fields, target: &Target) -> Result<()> {
    for (name, value) in [
        ("target_project", &target.project),
        ("target_repository", &target.repository),
        ("target_arch", &target.arch),
    ] {
        log_field(fields, name, value)?;
    }
    Ok(())
}

fn matching_events(log: &str, message: &str, run: &str) -> Result<Vec<Fields>> {
    let parts = worker_run(run)?;
    let mut events = Vec::new();
    for line in log.lines() {
        if let Some(fields) = event_fields(line, message)?
            && matches_attempt(&fields, run, parts)
        {
            events.push(fields);
        }
    }
    Ok(events)
}

const SHARED: &[&str] = &[
    "source",
    "repository",
    "object",
    "format",
    "kernel",
    "final_initrd",
    "agent",
    "profile",
    "protocol_minor",
    "composition",
];

fn selection(fields: &Fields, format: Format, origin: &str, object: &str) -> Result<()> {
    for (name, value) in [
        ("source", "project"),
        ("format", format.proto()),
        ("repository", origin),
        ("object", object),
    ] {
        log_field(fields, name, value)?;
    }
    for name in ["kernel", "final_initrd", "profile", "agent", "composition"] {
        sha256(field(fields, name)?).with_context(|| format!("selected {name}"))?;
    }
    let _: u32 = field(fields, "protocol_minor")?
        .parse()
        .context("invalid selected protocol_minor")?;
    Ok(())
}

fn probe<'a>(log: &'a str, target: &Target, release: &str, run: &str) -> Result<(usize, &'a str)> {
    ensure!(token(release), "invalid expected kernel release");
    let (index, marker) = exactly_one(
        log.lines()
            .enumerate()
            .filter(|(_, line)| line.starts_with(PROBE)),
        "guest kernel release probe",
    )?;
    ensure!(
        marker
            == format!(
                "{PROBE} package={} release={release} run={run}",
                target.package
            ),
        "wrong guest kernel release probe: {marker}"
    );
    Ok((index, marker))
}

fn qemu(cmdline: &[u8], run: &str, local: bool) -> Result<()> {
    let argv = std::str::from_utf8(cmdline)?
        .strip_suffix('\0')
        .context("expected NUL-terminated /proc cmdline")?;
    let argv: Vec<_> = argv.split('\0').collect();
    ensure!(
        argv.first()
            .and_then(|arg| Path::new(arg).file_name())
            .and_then(|name| name.to_str())
            == Some("qemu-system-x86_64"),
        "expected qemu-system-x86_64 launch"
    );
    let values = |flag| {
        argv.windows(2)
            .filter(move |pair| pair[0] == flag)
            .map(|pair| pair[1])
    };
    for (flag, expected) in [
        ("-machine", "q35"),
        ("-accel", "kvm"),
        ("-cpu", "host"),
        ("-kernel", "/proc/self/fd/4"),
        ("-initrd", "/proc/self/fd/5"),
    ] {
        ensure!(
            exactly_one(values(flag), flag)? == expected,
            "QEMU {flag} must be {expected}"
        );
    }
    ensure!(
        !argv.iter().any(|arg| {
            let key = arg
                .trim_start_matches('-')
                .split('=')
                .next()
                .unwrap_or_default();
            arg.starts_with('-')
                && (matches!(key, "bios" | "pflash" | "readconfig" | "M")
                    || (matches!(
                        key,
                        "machine" | "accel" | "cpu" | "kernel" | "initrd" | "append"
                    ) && (arg.starts_with("--") || arg.contains('='))))
                || arg.contains("tcg")
                || arg.contains("pflash")
        }),
        "firmware or fallback QEMU option in direct-boot argv"
    );
    let device = exactly_one(
        values("-device").filter_map(|s| s.strip_prefix("vhost-vsock-pci,guest-cid=")),
        "vhost-vsock device",
    )?;
    ensure!(
        device.parse::<u32>().is_ok_and(|cid| cid > 2),
        "invalid guest vsock CID"
    );
    let append = exactly_one(values("-append"), "QEMU -append")?;
    let parameters = |name| {
        append.split_ascii_whitespace().filter_map(move |arg| {
            arg.split_once('=')
                .and_then(|(key, value)| (key == name).then_some(value))
        })
    };
    for (name, expected) in [
        ("rdinit", "/obsr/runner"),
        ("console", "ttyS0"),
        ("obsr.run", run),
    ] {
        ensure!(
            exactly_one(parameters(name), name)? == expected,
            "QEMU boot {name} does not match {expected}"
        );
    }
    let mut ports = HashSet::new();
    for port in exactly_one(parameters("obsr.vsock"), "QEMU vsock lanes")?.split(',') {
        ensure!(
            port.parse::<u32>()
                .is_ok_and(|port| port > 0 && ports.insert(port)),
            "duplicate or invalid vsock port"
        );
    }
    ensure!(ports.len() == 3, "expected three vsock lanes");
    let mut modes = append
        .split_ascii_whitespace()
        .filter(|arg| *arg == "obsr.local" || arg.starts_with("obsr.local="));
    let mode = modes.next();
    ensure!(
        mode == local.then_some("obsr.local=build") && modes.next().is_none(),
        "wrong local/worker QEMU boot mode"
    );
    Ok(())
}

fn success_trace(
    trace: &[u8],
    target: &Target,
    run: &str,
    argv: &Capture,
    marker: &str,
    product: (&str, u64),
    artifact: &Capture,
) -> Result<SuccessEvent> {
    use SuccessEvent::{
        ArtifactAuthenticated, ArtifactVerified, ControlAuthenticated, GuestLog, Launch,
        LogAuthenticated, Started,
    };

    let mut trace: Vec<SuccessObservation> =
        serde_json::from_slice(trace).context("parse success trace")?;
    ensure!(
        trace
            .iter()
            .all(|entry| entry.target == *target && entry.run == run),
        "success trace is for a different target or run"
    );
    ensure!(
        trace.first().is_some_and(|entry| entry.sequence > 0)
            && trace
                .windows(2)
                .all(|pair| pair[0].sequence < pair[1].sequence),
        "success trace observations are not in increasing sequence order"
    );
    let settlement = trace.pop().context("missing success settlement")?;
    let [launch, control, log, file, started, guest, output] = trace.as_slice() else {
        anyhow::bail!(
            "expected launch, three authenticated lanes, started build, guest log and verified artifact before success"
        );
    };
    ensure!(
        matches!(&launch.event, Launch { argv_sha256 } if *argv_sha256 == argv.sha256),
        "observed launch does not match the captured QEMU argv"
    );
    ensure!(
        matches!(control.event, ControlAuthenticated)
            && matches!(log.event, LogAuthenticated)
            && matches!(file.event, ArtifactAuthenticated),
        "expected authenticated control, log and artifact lanes before build start"
    );
    ensure!(
        matches!(started.event, Started),
        "missing observed build start"
    );
    ensure!(
        matches!(&guest.event, GuestLog { marker: observed } if observed == marker),
        "authenticated guest log does not match the captured probe"
    );
    ensure!(
        matches!(&output.event, ArtifactVerified { filename, size, sha256 }
            if (filename.as_str(), *size) == product && *sha256 == artifact.sha256),
        "verified artifact does not match the captured package"
    );
    Ok(settlement.event)
}

fn element<'a, 'b>(parent: Node<'a, 'b>, name: &str) -> impl Iterator<Item = Node<'a, 'b>> {
    parent
        .children()
        .filter(move |node| node.has_tag_name(name))
}

fn xml(document: &Document<'_>, name: &str) -> Result<()> {
    ensure!(
        document.root_element().has_tag_name(name),
        "expected <{name}> capture"
    );
    Ok(())
}

fn target_attributes(node: Node<'_, '_>, target: &Target) -> bool {
    node.attribute("project") == Some(&target.project)
        && node.attribute("repository") == Some(&target.repository)
}

fn result(
    root: &Path,
    capture: &Capture,
    target: &Target,
    code: &str,
    published: bool,
) -> Result<()> {
    let text = capture.text(root)?;
    let document = Document::parse(&text)?;
    xml(&document, "resultlist")?;
    let repo = exactly_one(
        element(document.root_element(), "result").filter(|&node| {
            target_attributes(node, target) && node.attribute("arch") == Some(&target.arch)
        }),
        "result for exact target repository and architecture",
    )?;
    let status = exactly_one(
        element(repo, "status").filter(|node| node.attribute("package") == Some(&target.package)),
        "target package status",
    )?;
    ensure!(
        status.attribute("code") == Some(code),
        "expected {code} for {}",
        target.package
    );
    if published {
        let state = repo.attribute("code").or_else(|| repo.attribute("state"));
        ensure!(
            state == Some("published")
                && repo
                    .attribute("state")
                    .is_none_or(|state| state == "published")
                && matches!(repo.attribute("dirty"), None | Some("false" | "0")),
            "bootstrap repository not clean and published"
        );
    }
    Ok(())
}

fn inventory(
    root: &Path,
    capture: &Capture,
    target: &Target,
    product: Option<(&str, u64)>,
) -> Result<()> {
    let text = capture.text(root)?;
    let document = Document::parse(&text)?;
    xml(&document, "binarylist")?;
    let list = document.root_element();
    ensure!(
        list.attribute("package")
            .is_none_or(|pkg| pkg == target.package),
        "binary inventory names a different package"
    );
    let mut binaries = element(list, "binary");
    if let Some((name, size)) = product {
        let binary = exactly_one(
            binaries.filter(|node| node.attribute("filename") == Some(name)),
            "captured binary in osc inventory",
        )?;
        ensure!(
            binary
                .attribute("size")
                .is_some_and(|raw| raw.parse::<u64>() == Ok(size)),
            "binary size does not match osc inventory for {name}"
        );
    } else {
        ensure!(
            binaries.next().is_none(),
            "failed build must not expose binaries"
        );
    }
    Ok(())
}

fn dependency<'a, 'b>(
    document: &'a Document<'b>,
    target: &Target,
    name: &str,
    arch: &str,
) -> Result<Node<'a, 'b>> {
    xml(document, "buildinfo")?;
    let build = document.root_element();
    ensure!(
        target_attributes(build, target)
            && build.attribute("package") == Some(&target.package)
            && exactly_one(element(build, "arch"), "buildinfo arch")?.text() == Some(&target.arch),
        "buildinfo is not for {target:?}"
    );
    let dep = exactly_one(
        element(build, "bdep").filter(|node| node.attribute("name") == Some(name)),
        "resolved build dependency",
    )?;
    ensure!(
        dep.attribute("arch") == Some(arch)
            && dep
                .attribute("repoarch")
                .is_none_or(|arch| arch == target.arch),
        "wrong resolved binary or repository architecture for {name}; expected {arch} in {}",
        target.arch
    );
    Ok(dep)
}

fn attr<'a>(node: Node<'a, '_>, name: &str) -> Result<&'a str> {
    node.attribute(name)
        .filter(|value| !value.is_empty())
        .with_context(|| format!("missing XML attribute {name}"))
}

fn dependency_binary(dep: Node<'_, '_>, format: Format, name: &str, filename: &str) -> Result<()> {
    if let Some(binary) = dep
        .attribute("binary")
        .filter(|binary| binary.ends_with(format.suffix()))
    {
        ensure!(
            filename == binary,
            "{filename} is not the resolved {name} binary {binary}"
        );
    } else if format == Format::Debian {
        let version = attr(dep, "version")?;
        let release = dep.attribute("release").filter(|value| !value.is_empty());
        let version = release.map_or_else(|| version.to_owned(), |rel| format!("{version}-{rel}"));
        ensure!(
            filename == format!("{name}_{version}_amd64.deb"),
            "{filename} is not the resolved Debian binary {name} {version}"
        );
    } else {
        ensure!(
            filename
                .strip_prefix(name)
                .is_some_and(|rest| rest.starts_with('-') || rest.starts_with('_')),
            "wrong boot package filename {filename}"
        );
    }
    Ok(())
}

fn config_has_kernel(text: &str) -> bool {
    text.lines().any(|line| {
        line.trim_start()
            .split_once(':')
            .is_some_and(|(key, values)| {
                key == "VMinstall"
                    && values.split('#').next().is_some_and(|values| {
                        values.split_ascii_whitespace().any(|value| value == KERNEL)
                    })
            })
    })
}

fn boot_dependency(
    text: &str,
    target: &Target,
    format: Format,
    object: &str,
    tracked: bool,
) -> Result<String> {
    let document = Document::parse(text)?;
    let dep = dependency(&document, target, KERNEL, format.arch())?;
    ensure!(
        dep.attribute("vminstall") == Some("1"),
        "kernel-obs-build is not a selected VMinstall input"
    );
    ensure!(
        !tracked || dep.attribute("notmeta") != Some("1"),
        "Debian kernel-obs-build is not tracked for rebuilds"
    );
    dependency_binary(dep, format, KERNEL, object)?;
    Ok(format!(
        "{}/{}",
        attr(dep, "project")?,
        attr(dep, "repository")?
    ))
}

fn worker(root: &Path, receipt: &Worker, target: &Target, format: Format) -> Result<Fields> {
    let (object, _) = receipt.object.binary(root, format)?;
    let origin = boot_dependency(
        &receipt.buildinfo.text(root)?,
        target,
        format,
        object,
        format == Format::Debian,
    )?;
    ensure!(
        config_has_kernel(&receipt.buildconfig.text(root)?),
        "consumer buildconfig does not select VMinstall kernel-obs-build"
    );
    let journal = receipt.log.text(root)?;
    let selected = exactly_one(
        matching_events(&journal, SELECTED, &receipt.run)?,
        "worker boot selection for attempt",
    )?;
    log_field(&selected, "run", &receipt.run)?;
    log_target(&selected, target)?;
    selection(&selected, format, &origin, &receipt.object.sha256)?;
    for (name, expected) in [
        ("isa", "x86_64"),
        ("machine", "q35"),
        ("transport", "af-vsock-3lane-v1"),
        ("stage", "Select"),
    ] {
        log_field(&selected, name, expected)?;
    }
    for name in ["initrd", "overlay"] {
        sha256(field(&selected, name)?).with_context(|| format!("selected {name}"))?;
    }
    ensure!(
        matching_events(&journal, FAILED, &receipt.run)?.is_empty(),
        "successful worker attempt also reports failure"
    );
    qemu(&receipt.argv.bytes(root)?, &receipt.run, false)?;
    let guest = receipt.guest.text(root)?;
    let (_, marker) = probe(&guest, target, &receipt.release, &receipt.run)?;
    result(root, &receipt.result, target, "succeeded", false)?;
    let product = receipt.artifact.binary(root, format)?;
    inventory(root, &receipt.binaries, target, Some(product))?;
    let settled = success_trace(
        &receipt.trace.bytes(root)?,
        target,
        &receipt.run,
        &receipt.argv,
        marker,
        product,
        &receipt.artifact,
    )?;
    ensure!(
        matches!(settled, SuccessEvent::WorkerSucceeded {
            log_sha256, guest_sha256, result_sha256, binaries_sha256,
        } if log_sha256 == receipt.log.sha256
            && guest_sha256 == receipt.guest.sha256
            && result_sha256 == receipt.result.sha256
            && binaries_sha256 == receipt.binaries.sha256),
        "worker succeeded settlement does not bind the captured logs and XML"
    );
    Ok(selected)
}

fn local(root: &Path, receipt: &Local, row: &Row, selected: &Fields) -> Result<()> {
    ensure!(
        token(&receipt.run) && receipt.run != row.worker.run,
        "invalid local QEMU run ID"
    );
    let log = receipt.log.text(root)?;
    let local = exactly_one(
        log.lines()
            .filter_map(|line| event_fields(line, SELECTED).transpose())
            .collect::<Result<Vec<_>>>()?,
        "osc boot selection",
    )?;
    for name in SHARED {
        ensure!(
            field(&local, name)? == field(selected, name)?,
            "Debian worker/osc selection differs in {name}"
        );
    }
    qemu(&receipt.argv.bytes(root)?, &receipt.run, true)?;
    let (probe_line, marker) = probe(&log, &row.target, &row.worker.release, &receipt.run)?;
    let (banner_line, banner) = exactly_one(
        log.lines()
            .enumerate()
            .filter_map(|(index, line)| line.strip_prefix("local_run=").map(|s| (index, s))),
        "osc native build run banner",
    )?;
    let mut banner = banner.split_ascii_whitespace();
    ensure!(
        banner_line < probe_line
            && banner.next() == Some(receipt.run.as_str())
            && banner.next() == Some("engine=native-Kvm"),
        "osc build banner does not match the local KVM run before the probe"
    );
    let product = receipt.artifact.binary(root, Format::Debian)?;
    let settled = success_trace(
        &receipt.trace.bytes(root)?,
        &row.target,
        &receipt.run,
        &receipt.argv,
        marker,
        product,
        &receipt.artifact,
    )?;
    ensure!(
        matches!(settled, SuccessEvent::LocalSucceeded { log_sha256 }
            if log_sha256 == receipt.log.sha256),
        "local succeeded settlement does not bind the captured osc log"
    );
    Ok(())
}

#[derive(PartialEq, Eq)]
struct Build {
    source: String,
    ready: u64,
    end: u64,
    count: u64,
    reason: String,
}

fn history(root: &Path, capture: &Capture, target: &Target) -> Result<Build> {
    let text = capture.text(root)?;
    let document = Document::parse(&text)?;
    xml(&document, "jobhistlist")?;
    let mut builds = Vec::new();
    for job in element(document.root_element(), "jobhist").filter(|job| {
        job.attribute("package") == Some(&target.package)
            && job.attribute("arch").is_none_or(|arch| arch == target.arch)
            && job
                .attribute("repository")
                .is_none_or(|repo| repo == target.repository)
    }) {
        let end = attr(job, "endtime")?.parse::<u64>()?;
        builds.push((end, job));
    }
    let end = builds
        .iter()
        .map(|(end, _)| *end)
        .max()
        .context("no job history for target")?;
    let (_, job) = exactly_one(
        builds.into_iter().filter(|(time, _)| *time == end),
        "latest job history entry",
    )?;
    ensure!(
        job.attribute("code") == Some("succeeded"),
        "latest history does not report successful compilation"
    );
    let ready = attr(job, "readytime")?.parse::<u64>()?;
    let count = attr(job, "bcnt")?.parse::<u64>()?;
    ensure!(
        ready > 0 && ready <= end && count > 0,
        "invalid job history timeline or build counter"
    );
    Ok(Build {
        source: attr(job, "srcmd5")?.to_owned(),
        ready,
        end,
        count,
        reason: attr(job, "reason")?.to_owned(),
    })
}

fn automatic(previous: &Build, next: &Build, not_before: u64, captured_at: u64) -> Result<()> {
    ensure!(
        previous.source == next.source
            && next.reason == "meta change"
            && previous.end < next.end
            && previous.end <= next.ready
            && not_before <= next.ready
            && next.end <= captured_at
            && previous.count < next.count,
        "expected a new successful automatic meta change build with unchanged recipe source"
    );
    Ok(())
}

fn kernel_image(
    root: &Path,
    snapshot: &Bootstrap,
    source: &Target,
    upload: &Target,
) -> Result<String> {
    let image = &snapshot.kernel_image;
    ensure!(
        image.name.starts_with("linux-image-") && image.name != "linux-image-amd64",
        "capture the expanded Linux image, not its metapackage"
    );
    let (file, _) = image.artifact.binary(root, Format::Debian)?;
    let text = snapshot.buildinfo.text(root)?;
    let document = Document::parse(&text)?;
    let dep = dependency(&document, source, &image.name, "amd64")?;
    ensure!(
        dep.attribute("notmeta") != Some("1") && dep.attribute("noinstall") != Some("1"),
        "expanded Linux image is not an installed, tracked dependency"
    );
    ensure!(
        target_attributes(dep, upload)
            && dep
                .attribute("package")
                .is_none_or(|package| package == upload.package),
        "expanded Linux image is not from the upstream update path"
    );
    ensure!(
        !element(document.root_element(), "bdep")
            .any(|dep| dep.attribute("name") == Some(KERNEL)
                && dep.attribute("vminstall") == Some("1")),
        "bootstrap build must not need kernel-obs-build in VMinstall"
    );
    dependency_binary(dep, Format::Debian, &image.name, file)?;
    let header = attr(dep, "hdrmd5")?;
    ensure!(
        header.len() == 32 && header.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid expanded Linux image header digest"
    );
    Ok(header.to_owned())
}

fn update(root: &Path, capture: &Update, row: &Row, selected: &Fields) -> Result<()> {
    let source = &capture.source;
    source.validate()?;
    capture.upload.target.validate()?;
    ensure!(
        source.package == KERNEL && source != &row.target && source != &capture.upload.target,
        "expected distinct bootstrap and upstream source targets"
    );
    let origin = format!("{}/{}", source.project, source.repository);
    log_field(selected, "repository", &origin)?;
    let times = [
        capture.before.captured_at,
        capture.upload.captured_at,
        capture.recompiled.captured_at,
        capture.published.captured_at,
        capture.consumer_captured_at,
    ];
    ensure!(
        times[0] > 0 && times.windows(2).all(|pair| pair[0] < pair[1]),
        "Debian update captures are not in before/upload/recompile/publish/consumer order"
    );
    let commit = capture.upload.directory.text(root)?;
    let document = Document::parse(&commit)?;
    xml(&document, "directory")?;
    let directory = document.root_element();
    ensure!(
        attr(directory, "name")? == capture.upload.target.package,
        "upload receipt is not for the upstream kernel source"
    );
    attr(directory, "rev")?;
    attr(directory, "srcmd5")?;
    let before = history(root, &capture.before.history, source)?;
    let after = history(root, &capture.recompiled.history, source)?;
    ensure!(
        before.end <= times[0],
        "bootstrap baseline was captured before it finished"
    );
    automatic(&before, &after, times[1], times[2])?;
    let old_image = kernel_image(root, &capture.before, source, &capture.upload.target)?;
    let new_image = kernel_image(root, &capture.recompiled, source, &capture.upload.target)?;
    ensure!(
        old_image != new_image
            && capture.before.kernel_image.artifact.sha256
                != capture.recompiled.kernel_image.artifact.sha256,
        "Debian kernel image input did not change in expanded buildinfo and downloaded bytes"
    );

    let receipt = &capture.worker;
    let updated = worker(root, receipt, &row.target, Format::Debian)?;
    log_field(&updated, "repository", &origin)?;
    result(root, &capture.published.result, source, "succeeded", true)?;
    inventory(
        root,
        &capture.published.binaries,
        source,
        Some(receipt.object.binary(root, Format::Debian)?),
    )?;
    for name in ["object", "kernel", "composition"] {
        ensure!(
            field(selected, name)? != field(&updated, name)?,
            "Debian update did not change selected {name}"
        );
    }
    ensure!(
        receipt.run != row.worker.run && receipt.release != row.worker.release,
        "Debian update reused the previous run or guest kernel release"
    );
    let consumer_before = history(root, &capture.consumer_before_history, &row.target)?;
    let consumer_after = history(root, &capture.consumer_after_history, &row.target)?;
    ensure!(
        consumer_before.end <= times[0],
        "consumer baseline does not precede update"
    );
    automatic(&consumer_before, &consumer_after, after.end, times[4])?;
    Ok(())
}

fn verify_missing_initrd(path: &Path) -> Result<()> {
    use std::{
        io,
        process::{Command, Stdio},
    };

    // dpkg-deb understands Debian's supported data.tar compressions. Stream
    // its tar output; do not unpack entries or trust a separate listing.
    let mut child = Command::new("dpkg-deb")
        .arg("--fsys-tarfile")
        .arg("--")
        .arg(path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .context("start dpkg-deb to inspect the captured Debian object")?;
    let inspected = (|| -> Result<()> {
        let mut data = child
            .stdout
            .take()
            .context("missing dpkg-deb stdout")?
            .take(BINARY_LIMIT + 1);
        let mut archive = tar::Archive::new(&mut data);
        let mut kernel = false;
        for entry in archive.entries()? {
            let entry = entry?;
            let name = entry.path_bytes();
            let name = name.strip_prefix(b"./").unwrap_or(&name);
            match name.strip_suffix(b"/").unwrap_or(name) {
                b".build.initrd.kvm" => {
                    anyhow::bail!("captured Debian object contains a root initrd")
                }
                b".build.kernel.kvm" => {
                    ensure!(
                        !kernel
                            && !name.ends_with(b"/")
                            && entry.header().entry_type().is_file()
                            && entry.size() > 0,
                        "captured Debian object needs exactly one regular nonempty root kernel"
                    );
                    kernel = true;
                }
                _ => {}
            }
        }
        ensure!(kernel, "captured Debian object lacks the root kernel");
        io::copy(&mut data, &mut io::sink())?;
        ensure!(data.limit() > 0, "oversized Debian data archive");
        Ok(())
    })();
    if inspected.is_err() {
        let _ = child.kill();
    }
    let status = child.wait();
    inspected?;
    ensure!(
        status?.success(),
        "dpkg-deb could not read captured Debian object"
    );
    Ok(())
}

fn missing(root: &Path, receipt: &Missing) -> Result<()> {
    let target = &receipt.target;
    let (filename, _) = receipt.object.binary(root, Format::Debian)?;
    boot_dependency(
        &receipt.buildinfo.text(root)?,
        target,
        Format::Debian,
        filename,
        false,
    )?;
    ensure!(
        config_has_kernel(&receipt.buildconfig.text(root)?),
        "missing-initrd project does not select VMinstall kernel-obs-build"
    );
    verify_missing_initrd(&receipt.object.path(root)?)?;
    let log = receipt.log.text(root)?;
    ensure!(
        matching_events(&log, SELECTED, &receipt.run)?.is_empty(),
        "missing-initrd attempt selected a boot input or fallback"
    );
    let failure = exactly_one(
        matching_events(&log, FAILED, &receipt.run)?,
        "worker failure for missing-initrd attempt",
    )?;
    log_target(&failure, target)?;
    ensure!(
        matches!(field(&failure, "stage")?, "Some(Input)" | "Input"),
        "missing-initrd attempt did not fail at project boot input"
    );
    log_field(&failure, "authority", "project")?;
    log_field(&failure, "outcome", "Failed")?;
    let guest = receipt.guest.text(root)?;
    ensure!(
        guest.contains("native KVM Some(Input):")
            && guest.contains("matching initrd")
            && !guest.lines().any(|line| line.starts_with(PROBE)),
        "missing-initrd build log lacks the diagnostic or contains guest success"
    );
    result(root, &receipt.result, target, "failed", false)?;
    inventory(root, &receipt.binaries, target, None)?;
    let trace: Vec<Observation> = serde_json::from_slice(&receipt.trace.bytes(root)?)?;
    ensure!(
        trace
            .iter()
            .all(|entry| entry.target == *target && entry.run == receipt.run),
        "host observation is for a different missing-initrd attempt"
    );
    ensure!(
        matches!(trace.as_slice(), [begin, end] if begin.event == Event::Begin && end.event == Event::Settled
        && begin.sequence > 0 && begin.sequence < end.sequence),
        "missing-initrd host observation is not bounded begin-to-settlement without launch/fallback"
    );
    Ok(())
}

fn validate(root: &Path) -> Result<()> {
    let root = root
        .canonicalize()
        .context("project boot evidence directory")?;
    ensure!(root.is_dir(), "project boot evidence must be a directory");
    let data =
        small_file(&root.join("manifest.json")).context("open project boot manifest.json")?;
    let manifest: Manifest =
        serde_json::from_slice(&data).context("parse project boot manifest.json")?;
    ensure!(
        manifest.version == 2,
        "unsupported project boot manifest version"
    );
    let mut formats = HashSet::new();
    let mut targets = HashSet::new();
    let mut runs = HashSet::new();
    for row in &manifest.rows {
        row.target.validate()?;
        ensure!(
            formats.insert(row.format),
            "repeated format row {:?}",
            row.format
        );
        ensure!(
            targets.insert(&row.target),
            "repeated consumer target {:?}",
            row.target
        );
        ensure!(
            runs.insert(&row.worker.run),
            "repeated worker run {}",
            row.worker.run
        );
        ensure!(
            row.local.is_some() == (row.format == Format::Debian),
            "only and always the Debian row must have an osc local run"
        );
    }
    ensure!(
        formats.len() == 4,
        "expected four explicit RPM, Debian, Arch and Alpine rows"
    );
    manifest.missing_initrd.target.validate()?;
    ensure!(
        targets.insert(&manifest.missing_initrd.target),
        "missing-initrd target must be separate from successful consumer targets"
    );
    ensure!(
        runs.insert(&manifest.debian_update.worker.run)
            && runs.insert(&manifest.missing_initrd.run),
        "update and missing-initrd require distinct worker runs"
    );
    for row in &manifest.rows {
        let selected = worker(&root, &row.worker, &row.target, row.format)
            .with_context(|| format!("{:?} staging worker", row.format))?;
        if let Some(receipt) = &row.local {
            local(&root, receipt, row, &selected).context("Debian osc local")?;
            update(&root, &manifest.debian_update, row, &selected)
                .context("Debian upstream update")?;
        }
    }
    missing(&root, &manifest.missing_initrd).context("missing initrd")?;
    Ok(())
}

#[test]
#[ignore = "requires operator captures from authorized RFC-0010 staging"]
fn live_project_boot_evidence() -> Result<()> {
    let path = env::var_os("OBSR_QA_PROJECT_BOOT_EVIDENCE")
        .context("set OBSR_QA_PROJECT_BOOT_EVIDENCE to the capture directory")?;
    validate(Path::new(&path))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn capture(root: &Path, path: &str, bytes: impl AsRef<[u8]>) -> Value {
        let bytes = bytes.as_ref();
        let file = root.join(path);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, bytes).unwrap();
        json!({"path":path,"sha256":hex_digest(&Sha256::digest(bytes))})
    }

    fn target(project: &str, package: &str) -> Value {
        json!({"project":project,"repository":"standard","package":package,"arch":"x86_64"})
    }

    fn string<'a>(value: &'a Value, key: &str) -> &'a str {
        value[key].as_str().unwrap()
    }

    fn result_xml(target: &Value, code: &str) -> String {
        let project = string(target, "project");
        let package = string(target, "package");
        format!(
            "<resultlist><result project='{project}' repository='standard' arch='x86_64' code='published'><status package='{package}' code='{code}'/></result></resultlist>"
        )
    }

    fn buildinfo(target: &Value, dependency: &str) -> String {
        let project = string(target, "project");
        let package = string(target, "package");
        format!(
            "<buildinfo project='{project}' repository='standard' package='{package}'><arch>x86_64</arch>{dependency}</buildinfo>"
        )
    }

    fn qemu_capture(run: &str, local: bool) -> String {
        let mode = if local { " obsr.local=build" } else { "" };
        format!(
            "/usr/bin/qemu-system-x86_64\0-machine\0q35\0-accel\0kvm\0-cpu\0host\0\
             -kernel\0/proc/self/fd/4\0-initrd\0/proc/self/fd/5\0-device\0vhost-vsock-pci,guest-cid=9\0\
             -append\0rdinit=/obsr/runner console=ttyS0 obsr.run={run} obsr.vsock=11,12,13{mode}\0"
        )
    }

    fn native(format: Format, payload: &str) -> Vec<u8> {
        [format.magic(), payload.as_bytes()].concat()
    }

    fn debian_boot(entries: &[(&str, tar::EntryType, &[u8])]) -> Result<Vec<u8>> {
        use std::io::Write as _;

        let mut archive = tar::Builder::new(Vec::new());
        for &(name, kind, payload) in entries {
            let mut header = tar::Header::new_ustar();
            header.set_entry_type(kind);
            header.set_size(payload.len() as u64);
            header.set_mode(0o644);
            if kind.is_symlink() {
                header.set_link_name("other-kernel")?;
            }
            archive.append_data(&mut header, name, payload)?;
        }
        let data = archive.into_inner()?;
        let mut control = tar::Builder::new(Vec::new());
        let package = b"Package: kernel-obs-build\nVersion: 1-1\nArchitecture: amd64\nDescription: QA boot fixture\n";
        let mut header = tar::Header::new_ustar();
        header.set_size(package.len() as u64);
        header.set_mode(0o644);
        control.append_data(&mut header, "control", &package[..])?;
        let control = control.into_inner()?;
        let mut deb = b"!<arch>\n".to_vec();
        for (name, member) in [
            ("debian-binary", &b"2.0\n"[..]),
            ("control.tar", &control),
            ("data.tar", &data),
        ] {
            writeln!(
                deb,
                "{name:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`",
                0,
                0,
                0,
                100644,
                member.len()
            )?;
            deb.extend_from_slice(member);
            if member.len() % 2 != 0 {
                deb.push(b'\n');
            }
        }
        Ok(deb)
    }

    const BOOT_KERNEL: (&str, tar::EntryType, &[u8]) = (
        ".build.kernel.kvm",
        tar::EntryType::Regular,
        b"kernel fixture",
    );
    const BOOT_INITRD: (&str, tar::EntryType, &[u8]) = (
        ".build.initrd.kvm",
        tar::EntryType::Regular,
        b"initrd fixture",
    );

    fn binaries(name: &str, size: usize) -> String {
        format!("<binarylist><binary filename='{name}' size='{size}'/></binarylist>")
    }

    fn config(root: &Path) -> Value {
        capture(root, "buildconfig", "VMinstall: kernel-obs-build\n")
    }

    fn success_observations(
        target: &Value,
        receipt: &Value,
        marker: &str,
        filename: &str,
        size: usize,
        settled: Value,
    ) -> Value {
        let events = [
            json!({"launch":{"argv_sha256":receipt["argv"]["sha256"]}}),
            json!("control_authenticated"),
            json!("log_authenticated"),
            json!("artifact_authenticated"),
            json!("started"),
            json!({"guest_log":{"marker":marker}}),
            json!({"artifact_verified":{
                "filename":filename,"size":size,"sha256":receipt["artifact"]["sha256"]
            }}),
            settled,
        ];
        Value::Array(
            events
                .into_iter()
                .enumerate()
                .map(|(index, event)| {
                    json!({"target":target,"run":receipt["run"],"sequence":index+1,"event":event})
                })
                .collect(),
        )
    }

    fn worker_fixture(
        root: &Path,
        label: &str,
        target: &Value,
        format: Format,
        release: &str,
    ) -> (Value, Value) {
        let suffix = format.suffix();
        let arch = format.arch();
        let recipe = format.proto();
        let project = string(target, "project");
        let package = string(target, "package");
        let run = format!("{label}.1.1");
        let file = format!("{KERNEL}-{label}{suffix}");
        let artifact = format!("{package}-{label}{suffix}");
        let boot_bytes = native(format, release);
        let artifact_bytes = native(format, label);
        let object = capture(root, &format!("{label}/{file}"), &boot_bytes);
        let hash = string(&object, "sha256");
        let agent = "a".repeat(64);
        let profile = "b".repeat(64);
        let common = format!(
            "source=project repository=Boot/standard format={recipe} object={hash} kernel={hash} final_initrd={hash} agent={agent} profile={profile} protocol_minor=3 composition={hash}"
        );
        let marker = format!("{PROBE} package={package} release={release} run={run}");
        let journal = format!(
            "{SELECTED} {common} run=\"{run}\" target_project=\"{project}\" target_repository=\"standard\" target_arch=\"x86_64\" stage=Select isa=\"x86_64\" machine=\"q35\" transport=\"af-vsock-3lane-v1\" initrd={hash} overlay={hash}\n"
        );
        let info = buildinfo(
            target,
            &format!(
                "<bdep name='{KERNEL}' vminstall='1' arch='{arch}' project='Boot' repository='standard' binary='{file}'/>"
            ),
        );
        let put = |path, text: &str| capture(root, &format!("{label}/{path}"), text);
        let mut worker = json!({
            "run":run, "release":release, "object":object,
            "log":put("worker.log",&journal), "guest":put("build.log",&format!("{marker}\n")),
            "result":put("result.xml",&result_xml(target,"succeeded")),
            "buildinfo":put("buildinfo.xml",&info), "buildconfig":config(root),
            "argv":put("argv",&qemu_capture(&run,false)),
            "artifact":capture(root,&format!("{label}/artifacts/{artifact}"), &artifact_bytes),
            "binaries":put("binaries.xml",&binaries(&artifact,artifact_bytes.len()))
        });
        let trace = success_observations(
            target,
            &worker,
            &marker,
            &artifact,
            artifact_bytes.len(),
            json!({"worker_succeeded":{
                "log_sha256":worker["log"]["sha256"],"guest_sha256":worker["guest"]["sha256"],
                "result_sha256":worker["result"]["sha256"],"binaries_sha256":worker["binaries"]["sha256"]
            }}),
        );
        worker["trace"] = put("worker.trace.json", &trace.to_string());
        let local_run = "local-run";
        let local_marker = format!("{PROBE} package={package} release={release} run={local_run}");
        let local_log = format!(
            "{SELECTED}: {common}\nlocal_run={local_run} engine=native-Kvm recipe_check_source=buildinfo\n{local_marker}\n"
        );
        let mut local = json!({
            "run":local_run,
            "log":put("local.log",&local_log),
            "argv":put("local.argv",&qemu_capture(local_run,true)),
            "artifact":capture(root,&format!("{label}/local/{artifact}"), &artifact_bytes)
        });
        let trace = success_observations(
            target,
            &local,
            &local_marker,
            &artifact,
            artifact_bytes.len(),
            json!({"local_succeeded":{"log_sha256":local["log"]["sha256"]}}),
        );
        local["trace"] = put("local.trace.json", &trace.to_string());
        (worker, local)
    }

    fn baseline_history(package: &str, ready: u64, end: u64, count: u64, reason: &str) -> String {
        format!(
            "<jobhistlist><jobhist package='{package}' code='succeeded' readytime='{ready}' endtime='{end}' bcnt='{count}' srcmd5='ee000000000000000000000000000000' reason='{reason}'/></jobhistlist>"
        )
    }

    fn bootstrap(root: &Path, source: &Value, updated: bool) -> Value {
        let (image, label, header, ready, end, count, reason, time) = if updated {
            (
                "linux-image-2-fixture",
                "after",
                "a",
                120,
                140,
                2,
                "meta change",
                150,
            )
        } else {
            (
                "linux-image-1-fixture",
                "before",
                "b",
                30,
                40,
                1,
                "new build",
                100,
            )
        };
        let binary = format!("{image}_1_amd64.deb");
        let header = header.repeat(32);
        let info = buildinfo(
            source,
            &format!(
                "<bdep name='{image}' arch='amd64' project='Upstream' repository='standard' package='linux' binary='{binary}' hdrmd5='{header}'/>"
            ),
        );
        json!({
            "captured_at":time,
            "history":capture(root,&format!("{label}/history.xml"),baseline_history(KERNEL,ready,end,count,reason)),
            "buildinfo":capture(root,&format!("{label}/buildinfo.xml"),info),
            "kernel_image":{"name":image,"artifact":capture(root,&format!("{label}/{binary}"),native(Format::Debian,image))}
        })
    }

    fn fixture(root: &Path) -> Value {
        let mut rows = Vec::new();
        let debian = target("Consumer", "probe-debian");
        for (label, format, name) in [
            ("1", Format::Rpm, "rpm"),
            ("2", Format::Debian, "debian"),
            ("3", Format::Arch, "arch"),
            ("4", Format::Alpine, "alpine"),
        ] {
            let target = target("Consumer", &format!("probe-{name}"));
            let (worker, local) = worker_fixture(root, label, &target, format, "1.0-fixture");
            let mut row = json!({"format":name,"target":target,"worker":worker});
            if format == Format::Debian {
                row["local"] = local;
            }
            rows.push(row);
        }
        let source = target("Boot", KERNEL);
        let (worker, _) = worker_fixture(root, "5", &debian, Format::Debian, "2.0-fixture");
        let new_object = root.join(string(&worker["object"], "path"));
        let published = binaries(
            new_object.file_name().unwrap().to_str().unwrap(),
            fs::metadata(&new_object).unwrap().len().try_into().unwrap(),
        );
        let failure = target("Consumer", "missing-initrd");
        let failed_log = json!({"fields":{
            "message":FAILED,"job_id":6,"attempt":1,"lease_generation":1,
            "target_project":"Consumer","target_repository":"standard","target_arch":"x86_64",
            "stage":"Some(Input)","authority":"project","outcome":"Failed"
        }});
        let failed_info = buildinfo(
            &failure,
            &format!(
                "<bdep name='{KERNEL}' vminstall='1' arch='amd64' project='Broken' repository='standard' binary='{KERNEL}-bad.deb'/>"
            ),
        );
        json!({
            "version":2,"rows":rows,
            "debian_update":{
                "source":source,
                "before":bootstrap(root,&source,false),
                "upload":{"target":target("Upstream","linux"),"captured_at":110,
                    "directory":capture(root,"upload.xml","<directory name='linux' rev='2' srcmd5='e2070000000000000000000000000000'/>")},
                "recompiled":bootstrap(root,&source,true),
                "published":{"captured_at":160,
                    "result":capture(root,"published/result.xml",result_xml(&source,"succeeded")),
                    "binaries":capture(root,"published/binaries.xml",published)},
                "worker":worker,
                "consumer_before_history":capture(root,"consumer-before.xml",baseline_history("probe-debian",60,80,1,"new build")),
                "consumer_after_history":capture(root,"consumer-after.xml",baseline_history("probe-debian",165,180,2,"meta change")),
                "consumer_captured_at":190
            },
            "missing_initrd":{
                "target":failure,"run":"6.1.1",
                "log":capture(root,"bad/worker.log",failed_log.to_string()),
                "guest":capture(root,"bad/build.log","native KVM Some(Input): project boot package must contain a nonempty kernel and matching initrd\n"),
                "result":capture(root,"bad/result.xml",result_xml(&failure,"failed")),
                "binaries":capture(root,"bad/binaries.xml","<binarylist/>"),
                "buildinfo":capture(root,"bad/buildinfo.xml",failed_info),
                "buildconfig":config(root),
                "object":capture(root,"bad/kernel-obs-build-bad.deb",debian_boot(&[BOOT_KERNEL]).unwrap()),
                "trace":capture(root,"bad/trace.json",json!([
                    {"target":failure,"run":"6.1.1","sequence":1,"event":"begin"},
                    {"target":failure,"run":"6.1.1","sequence":3,"event":"settled"}
                ]).to_string())
            }
        })
    }

    fn replay(root: &Path, manifest: &Value) -> Result<()> {
        fs::write(root.join("manifest.json"), serde_json::to_vec(manifest)?)?;
        validate(root)
    }

    #[test]
    fn replays_all_four_project_boot_rows_and_debian_update() -> Result<()> {
        let root = tempfile::tempdir()?;
        replay(root.path(), &fixture(root.path()))
    }

    #[test]
    fn rejects_success_without_all_lanes_or_ordered_settlement() -> Result<()> {
        let root = tempfile::tempdir()?;
        let root = root.path();
        let mut manifest = fixture(root);
        for (row, kind) in [(0, "worker"), (1, "local")] {
            let reference = manifest["rows"][row][kind]["trace"].clone();
            let original: Value =
                serde_json::from_slice(&fs::read(root.join(string(&reference, "path")))?)?;
            let mut trace = original.clone();
            trace.as_array_mut().unwrap().remove(3);
            manifest["rows"][row][kind]["trace"] =
                capture(root, "missing-lane.json", trace.to_string());
            let error = replay(root, &manifest).unwrap_err();
            assert!(format!("{error:#}").contains("three authenticated lanes"));

            let mut trace = original;
            trace[7]["sequence"] = trace[5]["sequence"].clone();
            manifest["rows"][row][kind]["trace"] =
                capture(root, "misordered-success.json", trace.to_string());
            let error = replay(root, &manifest).unwrap_err();
            assert!(format!("{error:#}").contains("not in increasing sequence order"));
            manifest["rows"][row][kind]["trace"] = reference;
        }
        Ok(())
    }

    #[test]
    fn rejects_cross_run_success_evidence_and_rehashed_output() -> Result<()> {
        let root = tempfile::tempdir()?;
        let root = root.path();
        let mut manifest = fixture(root);
        let worker = &manifest["rows"][1]["worker"];
        let previous_trace = worker["trace"].clone();
        let previous_run = string(worker, "run").to_owned();
        let update = &mut manifest["debian_update"]["worker"];
        let original_trace = std::mem::replace(&mut update["trace"], previous_trace);
        let error = replay(root, &manifest).unwrap_err();
        assert!(format!("{error:#}").contains("success trace is for a different target or run"));

        let update = &mut manifest["debian_update"]["worker"];
        update["trace"] = original_trace;
        let guest = fs::read_to_string(root.join(string(&update["guest"], "path")))?;
        let other_guest = guest.replace(
            &format!("run={}", string(update, "run")),
            &format!("run={previous_run}"),
        );
        let original_guest = std::mem::replace(
            &mut update["guest"],
            capture(root, "other.log", other_guest),
        );
        let error = replay(root, &manifest).unwrap_err();
        assert!(format!("{error:#}").contains("wrong guest kernel release probe"));

        let update = &mut manifest["debian_update"]["worker"];
        update["guest"] = original_guest;
        let reference = &update["binaries"];
        let mut listing = fs::read(root.join(string(reference, "path")))?;
        listing.push(b'\n');
        let original_inventory =
            std::mem::replace(&mut update["binaries"], capture(root, "other.xml", listing));
        let error = replay(root, &manifest).unwrap_err();
        assert!(
            format!("{error:#}").contains("settlement does not bind the captured logs and XML")
        );

        let update = &mut manifest["debian_update"]["worker"];
        update["binaries"] = original_inventory;
        let path = Path::new(string(&update["artifact"], "path"));
        let mut product = fs::read(root.join(path))?;
        *product.last_mut().unwrap() ^= 1;
        let path = format!("other/{}", path.file_name().unwrap().to_str().unwrap());
        update["artifact"] = capture(root, &path, product);
        let error = replay(root, &manifest).unwrap_err();
        assert!(
            format!("{error:#}").contains("verified artifact does not match the captured package")
        );
        Ok(())
    }

    #[test]
    fn rejects_local_install_only_even_with_rehashed_capture() -> Result<()> {
        let root = tempfile::tempdir()?;
        let root = root.path();
        let mut manifest = fixture(root);
        let cmdline = qemu_capture("local-run", true);
        let local = &manifest["rows"][1]["local"];
        let mut trace: Value =
            serde_json::from_slice(&fs::read(root.join(string(&local["trace"], "path")))?)?;
        for wrong_mode in ["install", "enter", "build obsr.local=install"] {
            let local = &mut manifest["rows"][1]["local"];
            local["argv"] = capture(
                root,
                "wrong-local-argv",
                cmdline.replace("obsr.local=build", &format!("obsr.local={wrong_mode}")),
            );
            trace[0]["event"]["launch"]["argv_sha256"] = local["argv"]["sha256"].clone();
            local["trace"] = capture(root, "wrong-local-trace.json", trace.to_string());
            let error = replay(root, &manifest).unwrap_err();
            assert!(format!("{error:#}").contains("wrong local/worker QEMU boot mode"));
        }
        Ok(())
    }

    #[test]
    fn rejects_rehashed_wrong_worker_recipe_and_cross_run_qemu() -> Result<()> {
        let root = tempfile::tempdir()?;
        let root = root.path();
        let mut manifest = fixture(root);
        let worker = &mut manifest["rows"][2]["worker"];
        let log = fs::read_to_string(root.join(string(&worker["log"], "path")))?;
        let wrong = log.replace("RECIPE_FORMAT_ARCH", "RECIPE_FORMAT_RPM");
        let original = worker["log"].clone();
        worker["log"] = capture(root, "wrong-recipe.log", wrong);
        let error = replay(root, &manifest).unwrap_err();
        assert!(format!("{error:#}").contains("wrong format in log"));
        manifest["rows"][2]["worker"]["log"] = original;
        manifest["rows"][2]["worker"]["argv"] =
            capture(root, "wrong-argv", qemu_capture("4.1.1", false));
        let error = replay(root, &manifest).unwrap_err();
        assert!(format!("{error:#}").contains("QEMU boot obsr.run does not match 3.1.1"));
        Ok(())
    }

    #[test]
    fn rejects_rehashed_wrong_native_package_and_local_boot_divergence() -> Result<()> {
        let root = tempfile::tempdir()?;
        let root = root.path();
        let mut manifest = fixture(root);
        let log = &manifest["rows"][1]["local"]["log"];
        let line = fs::read_to_string(root.join(string(log, "path")))?;
        let object = string(&manifest["rows"][1]["worker"]["object"], "sha256");
        let wrong = line.replace(
            &format!("composition={object}"),
            &format!("composition={}", "f".repeat(64)),
        );
        manifest["rows"][1]["local"]["log"] = capture(root, "wrong-local.log", wrong);
        let error = replay(root, &manifest).unwrap_err();
        assert!(format!("{error:#}").contains("worker/osc selection differs in composition"));
        let mut manifest = fixture(root);
        manifest["rows"][0]["worker"]["artifact"] =
            capture(root, "forged.rpm", native(Format::Debian, "not an RPM"));
        let error = replay(root, &manifest).unwrap_err();
        assert!(format!("{error:#}").contains("wrong Rpm binary format"));
        Ok(())
    }

    #[test]
    fn rejects_manual_debian_rebuild_and_missing_initrd_fallback() -> Result<()> {
        let root = tempfile::tempdir()?;
        let root = root.path();
        let mut manifest = fixture(root);
        let after = manifest["debian_update"]["consumer_after_history"].clone();
        manifest["debian_update"]["consumer_after_history"] = capture(
            root,
            "manual.xml",
            baseline_history("probe-debian", 165, 180, 2, "rebuild"),
        );
        let error = replay(root, &manifest).unwrap_err();
        assert!(format!("{error:#}").contains("automatic meta change"));
        manifest["debian_update"]["consumer_after_history"] = after;
        let target = &manifest["missing_initrd"]["target"];
        let trace = json!([
            {"target":target,"run":"6.1.1","sequence":1,"event":"begin"},
            {"target":target,"run":"6.1.1","sequence":2,"event":"launch"},
            {"target":target,"run":"6.1.1","sequence":3,"event":"settled"}
        ]);
        manifest["missing_initrd"]["trace"] = capture(root, "fallback.json", trace.to_string());
        let error = replay(root, &manifest).unwrap_err();
        assert!(format!("{error:#}").contains("without launch/fallback"));
        Ok(())
    }

    #[test]
    fn rejects_capture_tampering_before_comparing_guest_release() -> Result<()> {
        let root = tempfile::tempdir()?;
        let manifest = fixture(root.path());
        fs::write(
            root.path().join("2/build.log"),
            "qa-native-kvm: package=probe-debian release=9.9-fixture\n",
        )?;
        let error = replay(root.path(), &manifest).unwrap_err();
        assert!(format!("{error:#}").contains("SHA-256 mismatch for 2/build.log"));
        Ok(())
    }

    #[test]
    fn rejects_complete_replacement_for_missing_initrd_even_with_updated_digest() -> Result<()> {
        let root = tempfile::tempdir()?;
        let root = root.path();
        let mut manifest = fixture(root);
        manifest["missing_initrd"]["object"] = capture(
            root,
            "bad/kernel-obs-build-bad.deb",
            debian_boot(&[BOOT_KERNEL, BOOT_INITRD])?,
        );
        let error = replay(root, &manifest).unwrap_err();
        assert!(format!("{error:#}").contains("captured Debian object contains a root initrd"));
        Ok(())
    }

    #[test]
    fn rejects_duplicate_empty_or_nonregular_kernel_in_missing_initrd_object() -> Result<()> {
        let root = tempfile::tempdir()?;
        let object = root.path().join("boot.deb");
        for entries in [
            &[BOOT_KERNEL, BOOT_KERNEL][..],
            &[(BOOT_KERNEL.0, tar::EntryType::Regular, &b""[..])],
            &[(BOOT_KERNEL.0, tar::EntryType::Symlink, &b""[..])],
        ] {
            fs::write(&object, debian_boot(entries)?)?;
            let error = verify_missing_initrd(&object).unwrap_err();
            assert!(format!("{error:#}").contains("exactly one regular nonempty root kernel"));
        }
        Ok(())
    }
}
