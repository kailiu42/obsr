use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::Read as _,
    num::NonZeroU64,
    path::Path,
};

use anyhow::{Context as _, Result, bail, ensure};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};

use super::{BuildCell, Matrix, evidence_file, read_json};
use crate::checksum::lowercase_hex;

#[path = "builds_debian.rs"]
mod debian;
#[cfg(test)]
#[path = "builds_replay.rs"]
mod replay_tests;

const ENTER: &str = "OBSR_CHECK_POLICY_FIXTURE_ENTER";
const FAIL: &str = "OBSR_CHECK_POLICY_FIXTURE_FAIL";
const PASS: &str = "OBSR_CHECK_POLICY_FIXTURE_PASS";
const PROBE: &str = "obsr-check-probe";
const DEBIAN_DECLARATION: &str = "obsr-check-probe_1.0.dsc";
const DEBIAN_ARCHIVE: &str = "obsr-check-probe_1.0.tar.xz";
const PAYLOAD: &[u8] = include_bytes!("../../../e2e/check/recipes/obsr-check-probe");
const MAX_TEXT_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EvidenceFile {
    name: String,
    bytes: u64,
    sha256: String,
}

impl EvidenceFile {
    fn open(&self, scope: &Scope<'_>) -> Result<File> {
        ensure!(
            !self.name.is_empty()
                && !self.name.starts_with('.')
                && !self.name.contains(['/', '\\']),
            "invalid build evidence filename: {:?}",
            self.name
        );
        let file = evidence_file(scope.root, &format!("{}/{}", scope.dir, self.name))?;
        ensure!(
            self.bytes > 0 && file.metadata()?.len() == self.bytes && sha(&self.sha256),
            "invalid evidence size or SHA-256 for {}",
            self.name
        );
        Ok(file)
    }

    fn verify(&self, scope: &Scope<'_>) -> Result<()> {
        let mut file = self.open(scope)?;
        let mut hash = Sha256::new();
        let mut buffer = [0; 16 * 1024];
        let mut actual = 0;
        loop {
            let n = file.read(&mut buffer)?;
            if n == 0 {
                break;
            }
            hash.update(&buffer[..n]);
            actual += n as u64;
        }
        ensure!(
            actual == self.bytes && lowercase_hex(&hash.finalize()) == self.sha256,
            "evidence digest mismatch for {}",
            self.name
        );
        Ok(())
    }

    fn content(&self, scope: &Scope<'_>) -> Result<Vec<u8>> {
        ensure!(
            self.bytes <= MAX_TEXT_BYTES,
            "{} exceeds text limit",
            self.name
        );
        let mut bytes = Vec::new();
        self.open(scope)?
            .take(self.bytes + 1)
            .read_to_end(&mut bytes)?;
        ensure!(
            bytes.len() as u64 == self.bytes
                && lowercase_hex(&Sha256::digest(&bytes)) == self.sha256,
            "evidence digest mismatch for {}",
            self.name
        );
        Ok(bytes)
    }

    fn text(&self, scope: &Scope<'_>) -> Result<String> {
        String::from_utf8(self.content(scope)?).with_context(|| format!("non-UTF8 {}", self.name))
    }
}

fn sha(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        && value.bytes().any(|byte| byte != b'0')
}

struct Scope<'a> {
    root: &'a Path,
    dir: String,
}

impl<'a> Scope<'a> {
    fn child(&self, name: &str) -> Self {
        Self {
            root: self.root,
            dir: format!("{}/{name}", self.dir),
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Boundary {
    ProcessEof,
    TerminalLogEof,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Capture {
    id: String,
    first_byte: u64,
    end_byte: u64,
    boundary: Boundary,
    file: EvidenceFile,
}

impl Capture {
    fn read(&self, scope: &Scope<'_>, id: &str, process: bool) -> Result<String> {
        ensure!(
            self.id == id
                && self.first_byte == 0
                && self.end_byte == self.file.bytes
                && matches!(self.boundary, Boundary::ProcessEof) == process,
            "misattributed or incomplete log for {id}"
        );
        // Native tools can emit non-UTF8 diagnostics. Lossy decoding cannot
        // create an ASCII marker that was not already present in the bytes.
        let bytes = self.file.content(scope)?;
        Ok(String::from_utf8(bytes)
            .unwrap_or_else(|error| String::from_utf8_lossy(error.as_bytes()).into_owned()))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Artifact {
    file: EvidenceFile,
    payload: Option<EvidenceFile>,
}

impl Artifact {
    fn verify(&self, scope: &Scope<'_>, format: &str) -> Result<bool> {
        let name = &self.file.name;
        let magic: &[u8] = match format {
            "rpm" if name.ends_with(".rpm") => b"\xed\xab\xee\xdb",
            "debian" | "yocto" if name.ends_with(".deb") => b"!<arch>\n",
            "arch" if name.ends_with(".pkg.tar.zst") => b"\x28\xb5\x2f\xfd",
            "arch" if name.ends_with(".pkg.tar.xz") => b"\xfd7zXZ\0",
            "arch" if name.ends_with(".pkg.tar.gz") => b"\x1f\x8b",
            "alpine" if name.ends_with(".apk") => b"\x1f\x8b",
            _ => {
                ensure!(self.payload.is_none(), "payload from non-package {name}");
                self.file.verify(scope)?;
                return Ok(false);
            }
        };
        let mut header = [0; 8];
        self.file
            .open(scope)?
            .read_exact(&mut header[..magic.len()])?;
        ensure!(
            header.starts_with(magic) && self.file.bytes > 64,
            "not a binary package: {name}"
        );
        self.file.verify(scope)?;
        if let Some(payload) = &self.payload {
            let expected = if format == "yocto" {
                PTEST_PAYLOAD
            } else {
                PAYLOAD
            };
            ensure!(
                payload.name != *name && payload.content(scope)? == expected,
                "wrong extracted payload from {name}"
            );
        }
        Ok(true)
    }
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Outcome {
    Succeeded,
    Failed,
    Rejected,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Attempt {
    case: String,
    id: String,
    arch: String,
    backend: Option<String>,
    outcome: Outcome,
    log: Capture,
    inputs: Vec<EvidenceFile>,
    artifacts: Vec<Artifact>,
    buildinfo: Option<EvidenceFile>,
    command: Option<Vec<String>>,
}

impl Attempt {
    fn check_origin(
        &self,
        cell: &BuildCell,
        ids: &mut BTreeSet<String>,
        executed: bool,
    ) -> Result<()> {
        ensure!(
            !self.id.trim().is_empty() && ids.insert(self.id.clone()),
            "missing or repeated build/job ID {:?}",
            self.id
        );
        let backend = executed.then_some(cell.backend.as_str());
        ensure!(
            self.arch == cell.arch && self.backend.as_deref() == backend,
            "attempt {} used the wrong arch/backend (or unexpectedly executed)",
            self.id
        );
        Ok(())
    }

    fn verify_inputs(&self, scope: &Scope<'_>) -> Result<BTreeMap<&str, &str>> {
        ensure!(!self.inputs.is_empty(), "missing fixture inputs");
        let mut files = BTreeMap::new();
        for file in &self.inputs {
            file.verify(scope)?;
            ensure!(
                files
                    .insert(file.name.as_str(), file.sha256.as_str())
                    .is_none(),
                "duplicate source input {}",
                file.name
            );
        }
        Ok(files)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pair {
    before: EvidenceFile,
    after: EvidenceFile,
}

impl Pair {
    fn unchanged(&self, scope: &Scope<'_>) -> Result<()> {
        self.before.verify(scope)?;
        self.after.verify(scope)?;
        ensure!(
            self.before.name != self.after.name && self.before.sha256 == self.after.sha256,
            "local override persisted a change (or reused the before file)"
        );
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Persistence {
    meta: Pair,
    local_settings: Pair,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Ordinary {
    cell: String,
    project: String,
    repository: String,
    tool_version: String,
    attempts: Vec<Attempt>,
    override_off: Option<Persistence>,
    override_on: Option<Persistence>,
}

#[derive(Clone, Copy)]
enum Marker {
    Absent,
    Fail,
    Pass,
}

fn line(log: &str, expected: &str) -> bool {
    log.lines().any(|line| line.trim_ascii_end() == expected)
}

fn markers(log: &str, expected: Marker) -> Result<()> {
    if matches!(expected, Marker::Absent) {
        ensure!(
            [ENTER, FAIL, PASS]
                .into_iter()
                .all(|marker| !log.contains(marker)),
            "disabled or test-free attempt retained a fixture test marker"
        );
        return Ok(());
    }
    ensure!(
        line(log, ENTER)
            && line(log, FAIL) == matches!(expected, Marker::Fail)
            && line(log, PASS) == matches!(expected, Marker::Pass),
        "fixture test marker disagrees with the expected execution"
    );
    Ok(())
}

struct OrdinaryCase {
    name: &'static str,
    snapshot: bool,
    effective: bool,
    marker: Marker,
    outcome: Outcome,
    flags: &'static [&'static str],
}

impl OrdinaryCase {
    const fn build(name: &'static str, enabled: bool, marker: Marker, outcome: Outcome) -> Self {
        Self {
            name,
            snapshot: enabled,
            effective: enabled,
            marker,
            outcome,
            flags: &[],
        }
    }
}

fn cases(cell: &BuildCell) -> Vec<OrdinaryCase> {
    use Marker::{Absent, Fail, Pass};
    use Outcome::{Failed, Rejected, Succeeded};

    let mut cases = vec![
        OrdinaryCase::build("enabled-fail", true, Fail, Failed),
        OrdinaryCase::build("disabled", false, Absent, Succeeded),
        OrdinaryCase::build("enabled-pass", true, Pass, Succeeded),
        OrdinaryCase::build("no-test", true, Absent, Succeeded),
        OrdinaryCase::build("bad-digest", false, Absent, Failed),
    ];
    match cell.format.as_str() {
        "rpm" => cases.push(OrdinaryCase::build("bad-postcheck", false, Absent, Failed)),
        "debian" => cases.push(OrdinaryCase::build("ignore-nocheck", false, Fail, Failed)),
        "alpine" => cases.extend([
            OrdinaryCase::build("checkroot-fail", true, Fail, Failed),
            OrdinaryCase::build("checkroot-disabled", false, Absent, Succeeded),
            OrdinaryCase::build("checkroot-pass", true, Pass, Succeeded),
        ]),
        _ => {}
    }
    if cell.mode == "local" {
        cases.extend([
            OrdinaryCase {
                flags: &["--nocheck"],
                snapshot: true,
                ..OrdinaryCase::build("override-off", false, Absent, Succeeded)
            },
            OrdinaryCase::build("follow-after-override-off", true, Fail, Failed),
            OrdinaryCase {
                flags: &["--check"],
                snapshot: false,
                ..OrdinaryCase::build("override-on", true, Fail, Failed)
            },
            OrdinaryCase::build("follow-after-override-on", false, Absent, Succeeded),
            OrdinaryCase {
                flags: &["--offline"],
                ..OrdinaryCase::build("offline", false, Absent, Succeeded)
            },
            OrdinaryCase::build("online-unavailable", false, Absent, Rejected),
            OrdinaryCase {
                flags: &["--check", "--nocheck"],
                ..OrdinaryCase::build("conflicting-flags", false, Absent, Rejected)
            },
            OrdinaryCase {
                flags: &["--engine", "legacy", "--nocheck"],
                ..OrdinaryCase::build("legacy-disabled", false, Absent, Rejected)
            },
        ]);
    }
    cases
}

fn buildinfo(xml: &str, cell: &BuildCell, evidence: &Ordinary, expected: bool) -> Result<bool> {
    let doc = roxmltree::Document::parse(xml).context("parse captured buildinfo")?;
    let root = doc.root_element();
    ensure!(root.has_tag_name("buildinfo"), "expected buildinfo XML");
    let field = |name: &str| {
        root.attribute(name).or_else(|| {
            root.children()
                .find(|node| node.has_tag_name(name))
                .and_then(|n| n.text())
        })
    };
    ensure!(
        field("project") == Some(evidence.project.as_str())
            && field("repository") == Some(evidence.repository.as_str())
            && field("package") == Some(PROBE)
            && field("arch") == Some(cell.arch.as_str()),
        "buildinfo belongs to another target"
    );
    let mut check = root.children().filter(|node| node.has_tag_name("check"));
    ensure!(
        check.next().and_then(|node| node.text()) == Some(if expected { "1" } else { "0" })
            && check.next().is_none(),
        "wrong frozen or cached check value in buildinfo"
    );
    Ok(root.children().any(|node| {
        node.has_tag_name("bdep") && node.attribute("name") == Some("obsr-check-testdep")
    }))
}

fn local_command(attempt: &Attempt, case: &OrdinaryCase, log: &str) -> Result<()> {
    let command = attempt.command.as_ref().context("missing local osc argv")?;
    ensure!(
        command
            .first()
            .and_then(|arg| Path::new(arg).file_name())
            .and_then(|name| name.to_str())
            == Some("osc")
            && command.iter().any(|arg| arg == "build"),
        "expected an osc build command"
    );
    for flag in ["--check", "--nocheck", "--offline", "--engine", "legacy"] {
        ensure!(
            command.iter().filter(|arg| arg.as_str() == flag).count()
                == usize::from(case.flags.contains(&flag)),
            "incorrect local argument {flag}"
        );
    }
    if case.outcome == Outcome::Rejected {
        let diagnostic = match case.name {
            "conflicting-flags" => ["--check", "--nocheck"].map(|part| log.contains(part)),
            "legacy-disabled" => ["--engine legacy has been retired", "--engine native"]
                .map(|part| log.contains(part)),
            "online-unavailable" => {
                ["Connection refused", "error sending request"].map(|part| log.contains(part))
            }
            _ => bail!("missing rejection expectation"),
        };
        ensure!(
            diagnostic.into_iter().all(|found| found),
            "unexpected CLI failure"
        );
        ensure!(
            !log.contains("Recipe checks: "),
            "unexpected policy selection on rejected CLI run"
        );
    } else {
        let source = match case.name {
            "offline" => "offline lock",
            "override-on" | "override-off" => "override",
            _ => "online buildinfo",
        };
        ensure!(
            line(
                log,
                &format!("Recipe checks: {} ({source})", case.effective)
            ),
            "wrong local policy or input source"
        );
    }
    Ok(())
}

fn source_digest_failure(cell: &BuildCell, log: &str, inputs: &[EvidenceFile]) -> bool {
    let lines = || log.lines().map(str::trim_ascii);
    match (cell.format.as_str(), cell.mode.as_str()) {
        ("debian", _) => lines().any(|line| {
            line.rsplit_once(": ").is_some_and(|(context, cause)| {
                matches!(
                    cause,
                    "declared MD5 does not match"
                        | "declared SHA-1 does not match"
                        | "declared SHA-256 does not match"
                ) && context
                    .rsplit(": ")
                    .next()
                    .and_then(|context| context.strip_prefix("verifying Debian artifact "))
                    == Some(DEBIAN_ARCHIVE)
            })
        }),
        ("rpm", "server") => line(
            log,
            "obsr-worker: input preparation failed: source file MD5 differs from the input manifest",
        ),
        ("rpm", "local") => lines().any(|line| {
            line.rsplit(": ")
                .next()
                .and_then(|cause| cause.strip_prefix("source "))
                .and_then(|cause| cause.strip_suffix(" MD5 mismatch"))
                .is_some_and(|source| {
                    // The native runner prints the numbered source object ID.
                    source.parse::<NonZeroU64>().is_ok()
                        || inputs.iter().any(|file| file.name == source)
                })
        }),
        ("arch", _) => {
            line(log, "==> Validating source files with sha256sums...")
                && lines().any(|line| line == "run-check ... FAILED")
                && line(
                    log,
                    "==> ERROR: One or more files did not pass the validity check!",
                )
        }
        ("alpine", _) => {
            line(log, "run-check: FAILED")
                && [
                    "sha512sum: WARNING: 1 computed checksum did NOT match",
                    "sha512sum: WARNING: 1 of 1 computed checksums did NOT match",
                ]
                .into_iter()
                .any(|warning| line(log, warning))
        }
        _ => false,
    }
}

fn ordinary_attempt(
    scope: &Scope<'_>,
    cell: &BuildCell,
    evidence: &Ordinary,
    case: &OrdinaryCase,
    attempt: &Attempt,
    ids: &mut BTreeSet<String>,
) -> Result<()> {
    let local = cell.mode == "local";
    let executed = case.outcome != Outcome::Rejected;
    attempt.check_origin(cell, ids, executed)?;
    ensure!(
        attempt.outcome == case.outcome,
        "unexpected result for {}",
        case.name
    );
    let log = attempt.log.read(scope, &attempt.id, local)?;
    markers(&log, case.marker)?;
    if local {
        local_command(attempt, case, &log)?;
    } else {
        ensure!(
            attempt.command.is_none(),
            "server job reported a local command"
        );
    }
    if executed {
        let info = attempt
            .buildinfo
            .as_ref()
            .context("missing correlated buildinfo")?
            .text(scope)?;
        let dep = buildinfo(&info, cell, evidence, case.snapshot)?;
        if cell.format == "rpm" {
            ensure!(dep, "RPM conditional test dependency disappeared");
        }
    } else {
        ensure!(
            attempt.buildinfo.is_none(),
            "rejected CLI run should not have buildinfo"
        );
    }

    if case.name == "bad-digest" {
        ensure!(
            source_digest_failure(cell, &log, &attempt.inputs),
            "missing source integrity failure"
        );
    } else if executed {
        let enabled = case.effective;
        let state = if enabled { "enabled" } else { "disabled" };
        let action = match (cell.format.as_str(), enabled) {
            ("alpine", true) => "obsr_check-tool-decides",
            ("alpine", false) => "skip-obsr_check",
            (_, true) => "tool-decides",
            ("debian", false) => "DEB_BUILD_OPTIONS:nocheck",
            (_, false) => "--nocheck",
        };
        ensure!(
            line(
                &log,
                &format!(
                    "recipe_checks={state} format={} action={action}",
                    cell.format
                )
            ) && log
                .lines()
                .filter(|line| line.starts_with("recipe_checks="))
                .count()
                == 1,
            "missing native tool policy observation"
        );
        if cell.format == "debian" {
            debian::ordinary_options(&log, enabled)?;
        }
        if cell.format == "rpm" {
            ensure!(
                line(&log, "OBSR_CHECK_POLICY_RPM_DEP_USED")
                    && !line(&log, "OBSR_CHECK_POLICY_RPM_DEP_OMITTED"),
                "conditional RPM dependency was not installed and used"
            );
        }
        if cell.format == "alpine" {
            let root = matches!(case.name, "checkroot-fail" | "checkroot-pass");
            let runs = !matches!(case.marker, Marker::Absent);
            ensure!(
                line(&log, "OBSR_CHECK_POLICY_UID=0") == (root && runs)
                    && line(&log, "OBSR_CHECK_POLICY_UID=nonroot") == (!root && runs),
                "Alpine check did not preserve the expected checkroot mode"
            );
        }
        if case.name == "bad-postcheck" {
            ensure!(
                line(&log, "OBSR_CHECK_POLICY_POSTCHECK_FAIL")
                    && log.contains("RPM postcheck check failed"),
                "fatal postcheck was not exercised"
            );
        }
    }

    let mut names = BTreeSet::new();
    let mut package = false;
    for artifact in &attempt.artifacts {
        ensure!(
            names.insert(&artifact.file.name),
            "duplicate artifact {}",
            artifact.file.name
        );
        let binary = artifact.verify(scope, &cell.format)?;
        if artifact.payload.is_some() {
            ensure!(
                binary
                    && artifact.file.name.starts_with(PROBE)
                    && !artifact.file.name.ends_with(".src.rpm"),
                "not the fixture's binary artifact"
            );
            package = true;
        }
    }
    if case.outcome == Outcome::Succeeded {
        ensure!(
            package,
            "missing validated binary artifact and extracted payload"
        );
    } else {
        ensure!(
            attempt.artifacts.is_empty(),
            "unsuccessful attempt reported published artifacts"
        );
    }
    Ok(())
}

fn fixture_inputs(scope: &Scope<'_>, attempt: &Attempt, cell: &BuildCell) -> Result<()> {
    const CHECK: &str = include_str!("../../../e2e/check/recipes/run-check");
    let name = attempt.case.as_str();
    let result = if matches!(name, "enabled-pass" | "checkroot-pass") {
        "pass"
    } else {
        "fail"
    };
    let user = if name.starts_with("checkroot-") {
        "root"
    } else {
        "nonroot"
    };
    let mut script = CHECK.replace("@RESULT@", result).replace("@ROOT@", user);
    if name == "bad-digest" && matches!(cell.format.as_str(), "arch" | "alpine") {
        script.push_str("\n# wrong source digest\n");
    }
    for (filename, bytes) in [(PROBE, PAYLOAD), ("run-check", script.as_bytes())] {
        let file = attempt
            .inputs
            .iter()
            .find(|file| file.name == filename)
            .with_context(|| format!("missing captured fixture source {filename}"))?;
        ensure!(
            lowercase_hex(&Sha256::digest(bytes)) == file.sha256,
            "unexpected fixture source bytes in {}/{}",
            scope.dir,
            filename
        );
    }
    let required: &[&str] = match cell.format.as_str() {
        "rpm" => &["obsr-check-probe.spec"],
        "arch" => &["PKGBUILD"],
        "alpine" => &["APKBUILD"],
        "debian" => &[DEBIAN_DECLARATION, DEBIAN_ARCHIVE],
        _ => bail!("unknown ordinary fixture format"),
    };
    ensure!(
        required
            .iter()
            .all(|name| attempt.inputs.iter().any(|file| file.name == *name)),
        "missing recipe declaration or source archive"
    );
    Ok(())
}

fn debian_digest_declaration(good: &str, bad: &str, archive_sha256: &str) -> Result<()> {
    fn archive_pin(declaration: &str) -> Option<(&str, &str, &str)> {
        let (prefix, entry) = declaration.split_once("\nChecksums-Sha256:\n ")?;
        let (digest, suffix) = entry.split_once(' ')?;
        Some((prefix, digest, suffix))
    }

    let (prefix, digest, suffix) = archive_pin(good).context("missing baseline Debian SHA-256")?;
    let (bad_prefix, bad_digest, bad_suffix) =
        archive_pin(bad).context("missing bad-digest Debian SHA-256")?;
    ensure!(
        digest == archive_sha256
            && sha(bad_digest)
            && bad_digest != digest
            && prefix == bad_prefix
            && suffix == bad_suffix,
        "Debian bad-digest must change only the declared archive SHA-256"
    );
    Ok(())
}

fn verify_ordinary(scope: &Scope<'_>, cell: &BuildCell, ids: &mut BTreeSet<String>) -> Result<()> {
    let evidence: Ordinary = read_json(scope.root, &format!("{}/evidence.json", scope.dir))?;
    ensure!(
        evidence.cell == cell.id()
            && evidence.tool_version == cell.version
            && !evidence.project.trim().is_empty()
            && !evidence.repository.trim().is_empty(),
        "ordinary evidence target/tool version mismatch"
    );
    let plans = cases(cell);
    ensure!(
        plans.len() == evidence.attempts.len(),
        "wrong number of ordinary attempts"
    );
    let mut seen = BTreeMap::new();
    for attempt in &evidence.attempts {
        let case = plans
            .iter()
            .find(|case| case.name == attempt.case)
            .with_context(|| format!("unexpected attempt {}", attempt.case))?;
        let case_scope = scope.child(case.name);
        (|| -> Result<()> {
            ordinary_attempt(&case_scope, cell, &evidence, case, attempt, ids)?;
            let inputs = if case.outcome == Outcome::Rejected {
                ensure!(
                    attempt.inputs.is_empty(),
                    "rejected attempt consumed sources"
                );
                BTreeMap::new()
            } else {
                fixture_inputs(&case_scope, attempt, cell)?;
                attempt.verify_inputs(&case_scope)?
            };
            ensure!(
                seen.insert(case.name, inputs).is_none(),
                "duplicate attempt"
            );
            Ok(())
        })()
        .with_context(|| format!("{} ({})", case.name, attempt.id))?;
    }
    let fail = &seen["enabled-fail"];
    let disable = &seen["disabled"];
    let pass = &seen["enabled-pass"];
    ensure!(
        fail == disable && fail != pass,
        "toggle attempts did not use failing/passing revisions"
    );
    ensure!(
        &seen["no-test"] != fail && &seen["no-test"] != pass,
        "no-test attempt did not use its separate fixture"
    );
    if cell.format == "rpm" {
        ensure!(
            &seen["bad-postcheck"] == fail,
            "postcheck run differed in its recipe inputs"
        );
    } else if cell.format == "debian" {
        ensure!(
            &seen["ignore-nocheck"] != fail,
            "nonconforming rules did not change"
        );
        let bad = &seen["bad-digest"];
        ensure!(
            fail.iter()
                .filter(|(name, _)| **name != DEBIAN_DECLARATION)
                .eq(bad.iter().filter(|(name, _)| **name != DEBIAN_DECLARATION)),
            "Debian bad-digest changed the source archive or other fixture inputs"
        );
        let declaration = |case| {
            evidence
                .attempts
                .iter()
                .find(|attempt| attempt.case == case)
                .and_then(|attempt| {
                    attempt
                        .inputs
                        .iter()
                        .find(|file| file.name == DEBIAN_DECLARATION)
                })
                .context("missing Debian source declaration")?
                .text(&scope.child(case))
        };
        debian_digest_declaration(
            &declaration("enabled-fail")?,
            &declaration("bad-digest")?,
            fail[DEBIAN_ARCHIVE],
        )?;
        debian::verify_configured(&scope.child("debian-configured"), pass, ids)?;
    }
    if cell.format == "alpine" {
        ensure!(
            seen["checkroot-fail"] == seen["checkroot-disabled"]
                && seen["checkroot-fail"] != seen["checkroot-pass"],
            "checkroot attempts did not use failing/passing revisions"
        );
    }
    if cell.mode == "local" {
        for name in [
            "override-off",
            "follow-after-override-off",
            "override-on",
            "follow-after-override-on",
            "offline",
        ] {
            ensure!(
                &seen[name] == fail,
                "{name} did not use the failing fixture"
            );
        }
        for (name, captures) in [
            ("override-off", evidence.override_off.as_ref()),
            ("override-on", evidence.override_on.as_ref()),
        ] {
            let captures = captures.context("missing local no-persistence evidence")?;
            let scope = scope.child(name);
            captures.meta.unchanged(&scope)?;
            captures.local_settings.unchanged(&scope)?;
        }
    } else {
        ensure!(
            evidence.override_off.is_none() && evidence.override_on.is_none(),
            "server build supplied local persistence evidence"
        );
    }
    Ok(())
}

const A: &str = "obsr-check-a";
const B: &str = "obsr-check-b";
const NATIVE: &str = "obsr-check-a:native";
const ROOT_UNIT: &str = "obsr-check-root";
const PRODUCER: &str = "obsr-check-artifact";
const PTEST_PAYLOAD: &[u8] =
    include_bytes!("../../../e2e/check/recipes/yocto/recipes-qa/probes/run-ptest");

#[derive(Clone, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(deny_unknown_fields)]
struct TaskKey {
    unit: String,
    task: String,
}

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum TaskResult {
    Executed,
    Failed,
    PolicySkip,
    NativeNoexec,
    Setscene,
    NotRun,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Task {
    key: TaskKey,
    logical: String,
    deps: BTreeSet<TaskKey>,
    taskhash: String,
    unihash: String,
    result: TaskResult,
    output: Option<Capture>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Queue {
    id: String,
    tasks: Vec<Task>,
    cache: Vec<CacheRestore>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CacheRestore {
    key: TaskKey,
    unihash: String,
    request: String,
    response: u16,
}

#[derive(Deserialize)]
struct Frozen {
    mode: String,
    units: Vec<String>,
    targets: Vec<String>,
    #[serde(default)]
    check_disabled_units: Vec<String>,
    #[serde(default)]
    ignore_sstate: Vec<String>,
}

#[derive(Deserialize)]
struct Receipt {
    schema_version: u32,
    units: Vec<Unit>,
    artifacts: Vec<Deployment>,
}

#[derive(Deserialize)]
struct Unit {
    unit: String,
    status: UnitStatus,
}

#[derive(Deserialize)]
#[serde(tag = "code", rename_all = "snake_case")]
enum UnitStatus {
    Succeeded { actual_signature: String },
    Failed { actual_signature: String },
    Blocked { dependency: String },
}

#[derive(Deserialize)]
struct Deployment {
    unit: String,
    path: String,
    sha256: String,
    size: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Native {
    id: String,
    command: Vec<String>,
    log: Capture,
    queue: EvidenceFile,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct YoctoAttempt {
    attempt: Attempt,
    frozen: EvidenceFile,
    queue: Option<EvidenceFile>,
    receipt: Option<EvidenceFile>,
    native: Option<Native>,
    #[serde(default)]
    unit_logs: BTreeMap<String, Capture>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Toggle {
    source_job: String,
    rebuild_job: String,
    change_event: u64,
    consumed_event: u64,
    quick_event: u64,
    full_event: u64,
    before: EvidenceFile,
    after: EvidenceFile,
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct JobState {
    check_enabled: bool,
    jobs: BTreeSet<String>,
    plan_sha256: String,
    successful_signatures: BTreeMap<String, String>,
    artifacts: BTreeMap<String, String>,
    publications: BTreeSet<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Yocto {
    cell: String,
    bitbake_version: String,
    attempts: Vec<YoctoAttempt>,
    toggle: Toggle,
}

fn decode<T: serde::de::DeserializeOwned>(file: &EvidenceFile, scope: &Scope<'_>) -> Result<T> {
    serde_json::from_slice(&file.content(scope)?).with_context(|| format!("decode {}", file.name))
}

fn yocto_fixture(case: &str, inputs: &BTreeMap<&str, &str>) -> Result<()> {
    const BASE: &str = "qa-base.inc";
    const BASE_BYTES: &[u8] = include_bytes!("../../../e2e/check/recipes/yocto/conf/qa-base.inc");
    let (name, bytes): (&str, &[u8]) = match case {
        "a-disabled" | "manual-fail" => (
            "qa-a-fail.inc",
            include_bytes!("../../../e2e/check/recipes/yocto/conf/qa-a-fail.inc"),
        ),
        "b-disabled" => (
            "qa-b-fail.inc",
            include_bytes!("../../../e2e/check/recipes/yocto/conf/qa-b-fail.inc"),
        ),
        "bad-qa" => (
            "qa-bad-qa.inc",
            include_bytes!("../../../e2e/check/recipes/yocto/conf/qa-bad-qa.inc"),
        ),
        _ => (BASE, BASE_BYTES),
    };
    for (name, bytes) in [
        (BASE, BASE_BYTES),
        (name, bytes),
        ("run-ptest", PTEST_PAYLOAD),
    ] {
        ensure!(
            inputs
                .get(name)
                .is_some_and(|actual| *actual == lowercase_hex(&Sha256::digest(bytes))),
            "missing or incorrect Yocto fixture input {name}"
        );
    }
    Ok(())
}

type Graph<'a> = BTreeMap<&'a TaskKey, &'a Task>;

impl Queue {
    fn graph(&self, id: &str) -> Result<Graph<'_>> {
        ensure!(
            self.id == id,
            "BitBake runqueue belongs to a different attempt"
        );
        let mut graph = BTreeMap::new();
        for task in &self.tasks {
            ensure!(
                !task.key.unit.is_empty()
                    && task.key.task.starts_with("do_")
                    && !task.logical.is_empty()
                    && sha(&task.taskhash)
                    && sha(&task.unihash)
                    && graph.insert(&task.key, task).is_none(),
                "invalid, unsigned or repeated BitBake task"
            );
        }
        ensure!(
            graph
                .values()
                .all(|task| task.deps.iter().all(|dep| graph.contains_key(dep))),
            "BitBake task dependency was absent from the captured closure"
        );
        Ok(graph)
    }
}

fn task<'a>(graph: &Graph<'a>, unit: &str, name: &str) -> Result<&'a Task> {
    graph
        .values()
        .copied()
        .find(|task| task.key.unit == unit && task.key.task == name)
        .with_context(|| format!("BitBake closure missing {unit}:{name}"))
}

fn same_graph(left: &Graph<'_>, right: &Graph<'_>) -> bool {
    left.len() == right.len()
        && left.iter().all(|(key, task)| {
            right
                .get(*key)
                .is_some_and(|other| task.deps == other.deps && task.logical == other.logical)
        })
}

type Shape = BTreeMap<TaskKey, (String, BTreeSet<TaskKey>)>;

fn closure(graph: &Graph<'_>, disabled: &[&str]) -> Result<()> {
    let root = task(graph, ROOT_UNIT, "do_obsr_report")?;
    let mut seen = BTreeSet::new();
    let mut frontier = vec![&root.key];
    while let Some(key) = frontier.pop() {
        if seen.insert(key) {
            frontier.extend(graph[key].deps.iter());
        }
    }
    for (unit, name, logical) in [
        (A, "do_check", A),
        (A, "do_ptest", A),
        (A, "do_package_qa", A),
        (A, "do_package_write_deb", A),
        (B, "do_test", B),
        (NATIVE, "do_check", A),
    ] {
        let probe = task(graph, unit, name)?;
        ensure!(
            seen.contains(&probe.key) && probe.logical == logical,
            "wrong closure or logical-package/variant mapping for {unit}:{name}"
        );
    }
    ensure!(
        root.deps
            .iter()
            .any(|dep| dep.unit == A && dep.task == "do_obsr_report")
            && !graph.keys().any(|key| key.unit == "obsr-check-alt"),
        "wrong virtual provider"
    );
    ensure!(
        graph
            .values()
            .filter(|task| task.result == TaskResult::PolicySkip)
            .all(|task| {
                disabled.contains(&task.key.unit.as_str())
                    && matches!(task.key.task.as_str(), "do_check" | "do_test" | "do_ptest")
            }),
        "policy suppressed an enabled unit or a non-test task"
    );
    Ok(())
}

fn check_task(
    graph: &Graph<'_>,
    scope: &Scope<'_>,
    id: &str,
    unit: &str,
    name: &str,
    result: TaskResult,
) -> Result<()> {
    let item = task(graph, unit, name)?;
    ensure!(
        item.result == result,
        "unexpected disposition for {unit}:{name}"
    );
    let pn = if unit == NATIVE {
        "obsr-check-a-native"
    } else {
        unit
    };
    let skipped = matches!(result, TaskResult::PolicySkip | TaskResult::NativeNoexec);
    if skipped {
        ensure!(
            item.output.is_none(),
            "suppressed {unit}:{name} emitted task output"
        );
        return Ok(());
    }
    let output = item
        .output
        .as_ref()
        .context("missing complete BitBake task output")?
        .read(scope, id, true)?;
    if name == "do_ptest" {
        ensure!(
            line(&output, &format!("OBSR_YOCTO_PTEST_EXEC {pn}")),
            "ptest did not execute"
        );
    } else {
        ensure!(
            line(&output, &format!("OBSR_YOCTO_ENTER {pn}"))
                && line(&output, &format!("OBSR_YOCTO_FAIL {pn}"))
                    == (result == TaskResult::Failed),
            "wrong execution marker for {unit}:{name}"
        );
        if name == "do_check" {
            ensure!(
                line(&output, &format!("OBSR_YOCTO_PRE {pn}"))
                    && line(&output, &format!("OBSR_YOCTO_POST {pn}"))
                        == (result == TaskResult::Executed),
                "wrong pre/post function activity for {unit}:{name}"
            );
        }
    }
    Ok(())
}

fn check_inverse(
    graph: &Graph<'_>,
    scope: &Scope<'_>,
    id: &str,
    disabled: &[&str],
    skip: TaskResult,
    logs: &CheckLogs<'_>,
) -> Result<()> {
    for (unit, name) in [
        (A, "do_check"),
        (A, "do_ptest"),
        (B, "do_test"),
        (NATIVE, "do_check"),
        (NATIVE, "do_ptest"),
    ] {
        let off = disabled.contains(&unit);
        check_task(
            graph,
            scope,
            id,
            unit,
            name,
            if off { skip } else { TaskResult::Executed },
        )?;
        if off {
            if skip == TaskResult::PolicySkip {
                logs.suppression(unit, name)?;
            }
            let pn = if unit == NATIVE {
                "obsr-check-a-native"
            } else {
                unit
            };
            for marker in ["ENTER", "FAIL", "PRE", "POST", "PTEST_EXEC"] {
                ensure!(
                    !line(logs.job, &format!("OBSR_YOCTO_{marker} {pn}")),
                    "suppressed Yocto fixture executed in the complete job log"
                );
            }
        }
    }
    Ok(())
}

struct CheckLogs<'a> {
    job: &'a str,
    units: BTreeMap<&'a str, String>,
}

impl CheckLogs<'_> {
    fn suppression(&self, unit: &str, name: &str) -> Result<()> {
        let present = if let Some(log) = self.units.get(unit) {
            line(log, &format!("[{name}] skipped_by_policy"))
        } else {
            line(
                self.job,
                &format!("OBSR check policy: [{unit}:{name}] skipped_by_policy"),
            )
        };
        ensure!(
            present,
            "missing worker log for policy-suppressed {unit}:{name}"
        );
        Ok(())
    }
}

fn check_cache(queue: &Queue, graph: &Graph<'_>, warm: bool) -> Result<()> {
    let deploy = task(graph, ROOT_UNIT, "do_deploy")?;
    let expected = if warm {
        TaskResult::Setscene
    } else {
        TaskResult::Executed
    };
    ensure!(
        deploy.result == expected,
        "wrong deployment task cache disposition"
    );
    let mut restored = BTreeSet::new();
    for item in &queue.cache {
        let observed = graph
            .get(&item.key)
            .context("cache restore outside the BitBake closure")?;
        ensure!(
            observed.unihash == item.unihash
                && item.request.contains(&item.unihash)
                && (item.response == 200 || item.response == 206)
                && observed.result == TaskResult::Setscene
                && restored.insert(&item.key),
            "sstate restore does not match the observed task/unihash or setscene result"
        );
    }
    ensure!(
        restored.contains(&deploy.key) == warm,
        "missing or unexpected sstate restore"
    );
    ensure!(warm || restored.is_empty(), "cold run restored sstate");
    Ok(())
}

fn check_receipt(
    receipt: &Receipt,
    frozen: &Frozen,
    graph: &Graph<'_>,
    scope: &Scope<'_>,
    attempt: &Attempt,
) -> Result<()> {
    ensure!(
        receipt.schema_version == 1,
        "unexpected deployed Yocto receipt schema"
    );
    let expected: BTreeSet<_> = frozen.units.iter().map(String::as_str).collect();
    let observed: BTreeSet<_> = receipt
        .units
        .iter()
        .map(|unit| unit.unit.as_str())
        .collect();
    ensure!(
        expected == observed
            && observed.len() == receipt.units.len()
            && expected.len() == frozen.units.len()
            && expected.contains(ROOT_UNIT),
        "receipt unit set differs from the frozen assignment"
    );
    let mut succeeded = BTreeSet::new();
    for item in &receipt.units {
        let signature =
            match &item.status {
                UnitStatus::Succeeded { actual_signature } => {
                    succeeded.insert(item.unit.as_str());
                    Some(actual_signature)
                }
                UnitStatus::Failed { actual_signature } => Some(actual_signature),
                UnitStatus::Blocked { dependency } => {
                    ensure!(
                        graph.values().any(|task| task.key.unit == *dependency
                            && task.result == TaskResult::Failed),
                        "receipt blocker not seen failing"
                    );
                    None
                }
            };
        if let Some(signature) = signature {
            let hashes: BTreeMap<_, _> = graph
                .values()
                .filter(|task| task.key.unit == item.unit)
                .map(|task| (&task.key.task, &task.unihash))
                .collect();
            // The public receipt identifies an ordered list of task/unihash pairs.
            let ordered: Vec<_> = hashes.into_iter().collect();
            ensure!(
                !ordered.is_empty()
                    && lowercase_hex(&Sha256::digest(serde_json::to_vec(&ordered)?)) == *signature,
                "receipt actual signature for {} differs from captured final unihashes",
                item.unit
            );
        }
    }
    ensure!(
        (succeeded == expected) == (attempt.outcome == Outcome::Succeeded),
        "unit receipt does not support the job result"
    );
    let mut files = BTreeMap::new();
    for artifact in &attempt.artifacts {
        artifact.verify(scope, "yocto")?;
        ensure!(
            files
                .insert(artifact.file.name.as_str(), artifact)
                .is_none(),
            "duplicate Yocto artifact"
        );
    }
    let mut deployments = BTreeSet::new();
    let mut root_deployment = false;
    for item in &receipt.artifacts {
        let path = Path::new(&item.path);
        ensure!(
            path.components()
                .all(|part| matches!(part, std::path::Component::Normal(_)))
                && deployments.insert(&item.path)
                && succeeded.contains(item.unit.as_str()),
            "uncorrelated or duplicate Yocto artifact receipt"
        );
        let name = path
            .file_name()
            .and_then(|part| part.to_str())
            .context("invalid deployment name")?;
        let artifact = files.get(name).context("missing receipt artifact bytes")?;
        ensure!(
            artifact.file.bytes == item.size && artifact.file.sha256 == item.sha256,
            "Yocto receipt artifact hash or size mismatch"
        );
        if item.unit == ROOT_UNIT && name == "obsr-check-root.txt" {
            ensure!(
                artifact.file.content(scope)? == b"obsr-check-root deployment\n",
                "wrong root deployment payload"
            );
            root_deployment = true;
        }
    }
    if attempt.outcome == Outcome::Succeeded {
        ensure!(root_deployment, "missing root deployment artifact");
        ensure!(
            attempt.artifacts.iter().any(|artifact| artifact
                .file
                .name
                .starts_with("obsr-check-a-ptest_")
                && artifact.file.name.ends_with(".deb")
                && artifact.payload.is_some()),
            "ptest was disabled as a payload instead of an independent execution task"
        );
    }
    Ok(())
}

fn verify_yocto(scope: &Scope<'_>, cell: &BuildCell, ids: &mut BTreeSet<String>) -> Result<()> {
    let evidence: Yocto = read_json(scope.root, &format!("{}/evidence.json", scope.dir))?;
    let bitbake = if cell.version == "kirkstone" {
        "2.0"
    } else {
        "2.8"
    };
    ensure!(
        evidence.cell == cell.id()
            && (evidence.bitbake_version == bitbake
                || evidence
                    .bitbake_version
                    .strip_prefix(bitbake)
                    .is_some_and(|patch| {
                        patch
                            .strip_prefix('.')
                            .is_some_and(|n| !n.is_empty() && n.bytes().all(|c| c.is_ascii_digit()))
                    })),
        "Yocto evidence cell or BitBake version mismatch"
    );
    let mut cases = BTreeSet::from([
        "a-disabled",
        "b-disabled",
        "enabled-pass",
        "manual-fail",
        "bad-qa",
        "explicit-conflict",
        "output-conflict",
    ]);
    let mut coalesced: Option<Shape> = None;
    let mut baseline = None;
    let mut rebuild = None;
    for observation in &evidence.attempts {
        let attempt = &observation.attempt;
        let name = attempt.case.as_str();
        ensure!(
            cases.remove(name),
            "unexpected or duplicate Yocto case {name}"
        );
        let scope = scope.child(name);
        let frozen: Frozen = decode(&observation.frozen, &scope)?;
        let (disabled, outcome) = match name {
            "a-disabled" | "bad-qa" => (
                &[A, NATIVE][..],
                if name == "bad-qa" {
                    Outcome::Failed
                } else {
                    Outcome::Succeeded
                },
            ),
            "b-disabled" => (&[B][..], Outcome::Succeeded),
            "enabled-pass" => (&[][..], Outcome::Succeeded),
            "manual-fail" => (&[][..], Outcome::Failed),
            "explicit-conflict" => (&[A][..], Outcome::Failed),
            "output-conflict" => (&[PRODUCER][..], Outcome::Failed),
            _ => bail!("unexpected Yocto scenario"),
        };
        ensure!(
            attempt.command.is_none()
                && attempt.buildinfo.is_none()
                && attempt.outcome == outcome
                && frozen.mode == cell.wave
                && frozen.check_disabled_units == disabled,
            "wrong frozen unit policy or outcome for {name}"
        );
        attempt.check_origin(cell, ids, true)?;
        let log = attempt.log.read(&scope, &attempt.id, false)?;
        let inputs = attempt.verify_inputs(&scope)?;
        yocto_fixture(name, &inputs)?;
        if name == "explicit-conflict" || name == "output-conflict" {
            let (target, diagnostic) = if name == "explicit-conflict" {
                (
                    "virtual/obsr-policy-a:check",
                    "check policy conflicts with explicitly requested obsr-check-a:do_check",
                )
            } else {
                (
                    "obsr-check-artifact:deploy",
                    "check policy cannot skip output-producing obsr-check-artifact:do_check",
                )
            };
            ensure!(
                frozen.targets == [target]
                    && log.contains(diagnostic)
                    && !log.contains("OBSR_YOCTO_ENTER ")
                    && attempt.artifacts.is_empty()
                    && observation.native.is_none(),
                "missing or incorrect Yocto policy conflict: {name}"
            );
            continue;
        }
        ensure!(
            frozen
                .targets
                .iter()
                .any(|target| target == "obsr-check-root:obsr_report"),
            "Yocto job omitted the common closure target"
        );
        if cell.wave == "precise" {
            ensure!(
                frozen.units == [ROOT_UNIT],
                "precise job did not use one report root"
            );
        }
        let queue: Queue = decode(
            observation
                .queue
                .as_ref()
                .context("missing BitBake runqueue")?,
            &scope,
        )?;
        let graph = queue.graph(&attempt.id)?;
        closure(&graph, disabled)?;
        let receipt: Receipt = decode(
            observation
                .receipt
                .as_ref()
                .context("missing worker receipt")?,
            &scope,
        )?;
        check_receipt(&receipt, &frozen, &graph, &scope, attempt)?;
        let mut unit_logs = BTreeMap::new();
        for (unit, capture) in &observation.unit_logs {
            ensure!(
                frozen.units.contains(unit),
                "unit log outside the frozen report set"
            );
            unit_logs.insert(unit.as_str(), capture.read(&scope, &attempt.id, false)?);
        }
        let logs = CheckLogs {
            job: &log,
            units: unit_logs,
        };
        if matches!(name, "a-disabled" | "b-disabled" | "enabled-pass") {
            ensure!(
                frozen.ignore_sstate.is_empty(),
                "regular job forced a cache bypass"
            );
            let warm = cell.cache == "warm";
            check_cache(&queue, &graph, warm)?;
            check_inverse(
                &graph,
                &scope,
                &attempt.id,
                disabled,
                TaskResult::PolicySkip,
                &logs,
            )?;
            let qa = task(&graph, A, "do_package_qa")?;
            ensure!(
                qa.result == TaskResult::Executed || (warm && qa.result == TaskResult::Setscene),
                "package QA was neither executed nor restored by native sstate"
            );
            if let Some(shape) = &coalesced {
                ensure!(
                    shape.len() == graph.len()
                        && graph.iter().all(|(key, task)| {
                            shape.get(*key).is_some_and(|(owner, deps)| {
                                *owner == task.logical && *deps == task.deps
                            })
                        }),
                    "inverse and enabled runs did not use the same task graph"
                );
            } else {
                coalesced = Some(
                    graph
                        .iter()
                        .map(|(key, task)| {
                            ((*key).clone(), (task.logical.clone(), task.deps.clone()))
                        })
                        .collect(),
                );
            }

            let native = observation
                .native
                .as_ref()
                .context("missing independent native BitBake run")?;
            ensure!(
                !native.id.trim().is_empty()
                    && ids.insert(native.id.clone())
                    && native
                        .command
                        .first()
                        .and_then(|program| Path::new(program).file_name())
                        .and_then(|program| program.to_str())
                        == Some("bitbake")
                    && native
                        .command
                        .iter()
                        .any(|arg| arg == "obsr-check-root:obsr_report"),
                "native comparison was not an independent BitBake invocation"
            );
            let native_scope = scope.child("native");
            let native_log = native.log.read(&native_scope, &native.id, true)?;
            let native_queue: Queue = decode(&native.queue, &native_scope)?;
            let native_graph = native_queue.graph(&native.id)?;
            ensure!(
                same_graph(&graph, &native_graph),
                "native BitBake used a different graph"
            );
            check_cache(&native_queue, &native_graph, warm)?;
            check_inverse(
                &native_graph,
                &native_scope,
                &native.id,
                disabled,
                TaskResult::NativeNoexec,
                &CheckLogs {
                    job: &native_log,
                    units: BTreeMap::new(),
                },
            )?;
            ensure!(
                !native_log.contains("skipped_by_policy"),
                "native control used OBSR suppression"
            );
        } else {
            ensure!(
                observation.native.is_none(),
                "unexpected native control for {name}"
            );
        }
        match name {
            "a-disabled" => {
                let signature = receipt
                    .units
                    .into_iter()
                    .find_map(|unit| match unit.status {
                        UnitStatus::Succeeded { actual_signature } if unit.unit == ROOT_UNIT => {
                            Some(actual_signature)
                        }
                        _ => None,
                    })
                    .context("missing successful root receipt")?;
                baseline = Some((attempt, inputs, signature));
            }
            "manual-fail" => {
                ensure!(
                    frozen
                        .ignore_sstate
                        .iter()
                        .any(|pn| pn == A || pn == ROOT_UNIT),
                    "manual rebuild did not bypass the cache for the tested target"
                );
                check_task(
                    &graph,
                    &scope,
                    &attempt.id,
                    A,
                    "do_check",
                    TaskResult::Failed,
                )?;
                rebuild = Some((attempt, inputs));
            }
            "bad-qa" => {
                check_task(
                    &graph,
                    &scope,
                    &attempt.id,
                    A,
                    "do_check",
                    TaskResult::PolicySkip,
                )?;
                logs.suppression(A, "do_check")?;
                let qa = task(&graph, A, "do_package_qa")?;
                let output = qa
                    .output
                    .as_ref()
                    .context("missing package QA task output")?
                    .read(&scope, &attempt.id, true)?;
                ensure!(
                    qa.result == TaskResult::Failed && output.contains("OBSR_YOCTO_BAD_QA"),
                    "policy masked a fatal package QA failure"
                );
            }
            _ => {}
        }
    }
    ensure!(cases.is_empty(), "missing Yocto scenarios {cases:?}");
    let (base, inputs, signature) = baseline.context("missing successful disabled build")?;
    let (manual, manual_inputs) = rebuild.context("missing marked manual rebuild failure")?;
    ensure!(
        inputs == manual_inputs,
        "manual rebuild changed recipe inputs"
    );
    verify_toggle(
        &scope.child("toggle"),
        &evidence.toggle,
        base,
        manual,
        &signature,
    )
}

fn verify_toggle(
    scope: &Scope<'_>,
    toggle: &Toggle,
    base: &Attempt,
    manual: &Attempt,
    signature: &str,
) -> Result<()> {
    ensure!(
        toggle.source_job == base.id
            && toggle.rebuild_job == manual.id
            && toggle.change_event > 0
            && toggle.consumed_event >= toggle.change_event
            && toggle.quick_event >= toggle.change_event
            && toggle.full_event >= toggle.change_event
            && toggle.before.name != toggle.after.name,
        "toggle evidence is uncorrelated or evaluation did not reach the change event"
    );
    let mut before: JobState = decode(&toggle.before, scope)?;
    let after: JobState = decode(&toggle.after, scope)?;
    let root_artifact = base
        .artifacts
        .iter()
        .find(|artifact| artifact.file.name == "obsr-check-root.txt")
        .context("missing baseline root artifact")?;
    ensure!(
        !before.check_enabled
            && after.check_enabled
            && before.jobs.contains(&base.id)
            && !before.jobs.contains(&manual.id)
            && sha(&before.plan_sha256)
            && !before.artifacts.is_empty()
            && before.artifacts.values().all(|digest| sha(digest))
            && before.artifacts.get(&root_artifact.file.name) == Some(&root_artifact.file.sha256)
            && before
                .successful_signatures
                .get(ROOT_UNIT)
                .map(String::as_str)
                == Some(signature),
        "missing successful baseline or confirmed enable write"
    );
    before.check_enabled = true;
    ensure!(
        before == after,
        "policy-only change altered jobs, plan, artifacts or publications"
    );
    Ok(())
}

pub(super) fn verify(root: &Path, matrix: &Matrix) -> Result<()> {
    let mut ids = BTreeSet::new();
    for cell in &matrix.builds {
        let id = cell.id();
        let scope = Scope {
            root,
            dir: format!("builds/{id}"),
        };
        let result = if cell.format == "yocto" {
            verify_yocto(&scope, cell, &mut ids)
        } else {
            verify_ordinary(&scope, cell, &mut ids)
        };
        result.with_context(|| format!("build matrix cell {id}"))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn marker_on_a_shell_trace_is_not_proof_of_execution() {
        let trace = format!("+ echo {ENTER}\n+ echo {FAIL}\n");
        assert!(markers(&trace, Marker::Fail).is_err());
        assert!(markers(&trace, Marker::Absent).is_err());
        let raw = format!("{trace}{ENTER}\n{FAIL}\n");
        assert!(markers(&raw, Marker::Fail).is_ok());
        assert!(markers(&raw, Marker::Absent).is_err());
    }

    #[test]
    fn skip_requires_the_job_log_from_first_byte_to_terminal_end() -> Result<()> {
        let root = tempfile::tempdir()?;
        let scope = Scope {
            root: root.path(),
            dir: "attempt".into(),
        };
        std::fs::create_dir(root.path().join("attempt"))?;
        let bytes = b"first line\nlast line\n";
        let path = root.path().join("attempt/output.log");
        std::fs::write(&path, bytes)?;
        let mut capture = Capture {
            id: "job-1".into(),
            first_byte: 0,
            end_byte: bytes.len() as u64,
            boundary: Boundary::TerminalLogEof,
            file: EvidenceFile {
                name: "output.log".into(),
                bytes: bytes.len() as u64,
                sha256: lowercase_hex(&Sha256::digest(bytes)),
            },
        };
        assert_eq!(capture.read(&scope, "job-1", false)?.as_bytes(), bytes);
        assert!(capture.read(&scope, "job-2", false).is_err());
        assert!(capture.read(&scope, "job-1", true).is_err());
        capture.first_byte = 1;
        assert!(capture.read(&scope, "job-1", false).is_err());
        capture.first_byte = 0;
        std::fs::write(path, b"last line\n")?;
        assert!(capture.read(&scope, "job-1", false).is_err());
        Ok(())
    }
}
