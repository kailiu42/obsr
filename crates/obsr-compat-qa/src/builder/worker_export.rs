//! Assemble a capture-ready run from committed worker bytes and controller evidence.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, Metadata};
use std::io::{self, BufRead as _, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context as _, Result, bail, ensure};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

use super::report::Resources;

const BUILDENV: &str = "_buildenv";
const STATISTICS: &str = "_statistics";
const LOG: &str = "logfile";
const SUBMITTED: &str = "submitted";
const COMMIT: &str = "worker-commit.json";
const LEDGER: &str = "resource-ledger.json";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    version: u8,
    job_id: i64,
    attempt: u32,
    files: Vec<ManifestFile>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Confirmation {
    version: u8,
    job_id: i64,
    attempt: u32,
    files: Vec<ManifestFile>,
    committed: bool,
    outcome: String,
}

#[derive(Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
struct ManifestFile {
    name: String,
    size: u64,
    sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Ledger {
    job_id: i64,
    attempt: u32,
    resources: Resources,
}

/// Publish a complete raw run for `builder capture` without replacing existing evidence.
pub(super) fn export(archive: &Path, confirmed: &Path, run: &Path, out: &Path) -> Result<()> {
    let confirmed = checked_argument(confirmed, false)?;
    let receipt = fs::read(&confirmed).with_context(|| format!("read {}", confirmed.display()))?;
    let confirmation: Confirmation =
        serde_json::from_slice(&receipt).context("invalid worker commit receipt")?;
    ensure!(
        confirmation.committed && confirmation.outcome == "succeeded",
        "receipt does not confirm a succeeded worker commit"
    );
    let identity = (confirmation.job_id, confirmation.attempt);
    ensure!(
        confirmation.version == 1 && identity.0 > 0 && identity.1 > 0,
        "invalid worker commit version or attempt identity"
    );
    let expected = inventory(&confirmation.files)?;
    let archive = checked_argument(archive, true)?;
    let job = archive.join(identity.0.to_string());
    directory(&job)?;
    let attempt = job.join(identity.1.to_string());
    directory(&attempt)?;
    let manifest: Manifest = read_json(&attempt.join("manifest.json"))?;
    ensure!(
        manifest.version == confirmation.version && (manifest.job_id, manifest.attempt) == identity,
        "archive manifest version or attempt does not match worker commit receipt"
    );
    let mut files = inventory(&manifest.files)?;
    ensure!(
        expected == files,
        "archive inventory does not match worker commit receipt"
    );
    let submitted_bytes = expected
        .values()
        .try_fold(0_u64, |total, file| total.checked_add(file.size))
        .context("submitted file sizes exceed the resource ledger range")?;
    for entry in fs::read_dir(&attempt)? {
        let name = entry?.file_name();
        ensure!(
            name == "manifest.json" || name == "files",
            "unexpected entry in archive attempt: {name:?}"
        );
    }
    let archived = attempt.join("files");
    directory(&archived)?;
    let run = checked_argument(run, true)?;
    let name = out
        .file_name()
        .context("output must name a new directory")?;
    let parent = out
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .canonicalize()
        .context("output parent must be an existing directory")?;
    ensure!(
        !parent.starts_with(run.canonicalize()?) && !parent.starts_with(archive.canonicalize()?),
        "output cannot be inside the prepared run or worker archive"
    );
    let out = parent.join(name);
    absent(&out)?;
    let staging = tempfile::tempdir_in(parent)?;
    let bundle = staging.path().join("run");
    fs::create_dir(&bundle)?;
    copy_prepared(
        &run,
        &bundle,
        &[SUBMITTED, COMMIT, "buildenv.xml", "run.json"],
    )?;
    let _: Value = read_json(&bundle.join("provenance.json"))?;
    let observation: Value = read_json(&bundle.join("observation.json"))?;
    ensure!(
        observation
            .pointer("/result/status")
            .and_then(Value::as_str)
            == Some("succeeded"),
        "observation result differs from the committed worker outcome"
    );
    validate_resources(&bundle, &observation, identity, submitted_bytes)?;
    let install = observation
        .pointer("/install/evidence")
        .and_then(Value::as_str)
        .context("missing observation.install.evidence")?;
    validate_relative(install)?;
    let install = File::open(regular_file(&bundle.join(install))?)?;
    File::create_new(bundle.join(COMMIT))?.write_all(&receipt)?;
    let submitted = bundle.join(SUBMITTED);
    fs::create_dir(&submitted)?;
    copy_archive(&archived, &submitted, Path::new(""), &mut files)?;
    ensure!(
        files.is_empty(),
        "archive is missing files: {:?}",
        files.keys()
    );

    validate_xml(&submitted, &observation, identity.0)?;
    alias(&bundle, BUILDENV, "buildenv.xml")?;
    let log = observation
        .pointer("/log/evidence")
        .and_then(Value::as_str)
        .context("missing observation.log.evidence")?;
    alias(&bundle, LOG, log)?;
    let primary = alias_packages(&bundle, &observation, &expected)?;
    validate_install_subject(
        install,
        primary
            .iter()
            .map(|file| (file.name.as_str(), file.sha256.as_str())),
    )?;

    publish(&bundle, &out)
}

pub(super) fn publish(staged: &Path, out: &Path) -> Result<()> {
    // Standard rename can replace an empty directory created since the first check.
    // Staging in the same directory makes GNU mv's no-clobber move a single rename.
    let status = Command::new("mv")
        .args(["--no-clobber", "--no-target-directory", "--"])
        .arg(staged)
        .arg(out)
        .status()
        .context("publish run export with mv")?;
    ensure!(
        status.success(),
        "publish {}: mv exited {status}",
        out.display()
    );
    ensure!(
        !staged.try_exists()?,
        "output already exists: {}",
        out.display()
    );
    Ok(())
}

fn inventory(files: &[ManifestFile]) -> Result<BTreeMap<&str, &ManifestFile>> {
    let mut inventory = BTreeMap::new();
    for file in files {
        validate_relative(&file.name)?;
        ensure!(
            file.sha256.len() == 64
                && file
                    .sha256
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
            "invalid archive SHA-256 for {:?}",
            file.name
        );
        ensure!(
            inventory.insert(file.name.as_str(), file).is_none(),
            "duplicate manifest path {:?}",
            file.name
        );
    }
    Ok(inventory)
}

fn validate_relative(path: &str) -> Result<()> {
    ensure!(
        !path.contains('\\')
            && !path.chars().any(char::is_control)
            && path.split('/').all(|part| !matches!(part, "" | "." | "..")),
        "unsafe relative evidence path {path:?}"
    );
    Ok(())
}

fn metadata(path: &Path) -> Result<Metadata> {
    fs::symlink_metadata(path).with_context(|| format!("inspect {}", path.display()))
}

pub(super) fn checked_argument(path: &Path, is_directory: bool) -> Result<PathBuf> {
    let mut components = path.components().peekable();
    let mut current = PathBuf::new();
    ensure!(components.peek().is_some(), "missing evidence path");
    while let Some(component) = components.next() {
        current.push(component.as_os_str());
        if components.peek().is_some() || is_directory {
            directory(&current)?;
        } else {
            regular_file(&current)?;
        }
    }
    Ok(current)
}

fn regular_file(path: &Path) -> Result<&Path> {
    ensure!(
        metadata(path)?.is_file(),
        "not a regular file: {}",
        path.display()
    );
    Ok(path)
}

fn directory(path: &Path) -> Result<()> {
    ensure!(
        metadata(path)?.is_dir(),
        "not a directory: {}",
        path.display()
    );
    Ok(())
}

pub(super) fn absent(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(_) => bail!("output already exists: {}", path.display()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("inspect {}", path.display())),
    }
}

fn read_json<T: DeserializeOwned>(path: &Path) -> Result<T> {
    let file = File::open(regular_file(path)?)?;
    serde_json::from_reader(io::BufReader::new(file))
        .with_context(|| format!("invalid {}", path.display()))
}

pub(super) fn copy_prepared(run: &Path, output: &Path, reserved: &[&str]) -> Result<()> {
    for entry in fs::read_dir(run)? {
        let entry = entry?;
        let name = entry.file_name();
        ensure!(
            !name.to_str().is_some_and(|name| reserved.contains(&name)),
            "prepared run collides with generated evidence: {name:?}"
        );
        let destination = output.join(name);
        let kind = entry.file_type()?;
        if kind.is_dir() {
            fs::create_dir(&destination)?;
            copy_prepared(&entry.path(), &destination, &[])?;
        } else {
            ensure!(
                kind.is_file(),
                "not a regular file: {}",
                entry.path().display()
            );
            fs::copy(entry.path(), destination)?;
        }
    }
    Ok(())
}

fn copy_archive(
    input: &Path,
    output: &Path,
    relative: &Path,
    pending: &mut BTreeMap<&str, &ManifestFile>,
) -> Result<bool> {
    let mut found = false;
    for entry in fs::read_dir(input.join(relative))? {
        let entry = entry?;
        let path = relative.join(entry.file_name());
        let name = path.to_str().context("archive path must be UTF-8")?;
        let kind = entry.file_type()?;
        let destination = output.join(&path);
        if kind.is_dir() {
            fs::create_dir(&destination)?;
            ensure!(
                copy_archive(input, output, &path, pending)?,
                "unexpected empty archive directory {name:?}"
            );
        } else {
            ensure!(kind.is_file(), "not a regular archive file: {name:?}");
            let expected = pending
                .remove(name)
                .with_context(|| format!("unexpected archive file {name:?}"))?;
            let source = File::open(entry.path())?;
            ensure!(
                source.metadata()?.len() == expected.size,
                "archive size mismatch for {name:?}"
            );
            let copied = io::copy(
                &mut source.take(expected.size.saturating_add(1)),
                &mut File::create_new(&destination)?,
            )?;
            ensure!(
                copied == expected.size,
                "archive size mismatch for {name:?}"
            );
            ensure!(
                sha256(File::open(destination)?)? == expected.sha256,
                "archive SHA-256 mismatch for {name:?}"
            );
        }
        found = true;
    }
    Ok(found)
}

fn sha256(file: File) -> Result<String> {
    let result = Command::new("sha256sum")
        .stdin(Stdio::from(file))
        .output()
        .context("run sha256sum")?;
    ensure!(
        result.status.success(),
        "sha256sum exited {}",
        result.status
    );
    Ok(std::str::from_utf8(&result.stdout)?
        .split_ascii_whitespace()
        .next()
        .context("sha256sum did not return a digest")?
        .to_owned())
}

fn validate_resources(
    bundle: &Path,
    observation: &Value,
    identity: (i64, u32),
    submitted_bytes: u64,
) -> Result<()> {
    let ledger: Ledger = read_json(&bundle.join(LEDGER))?;
    ensure!(
        (ledger.job_id, ledger.attempt) == identity,
        "resource ledger attempt differs from worker commit receipt"
    );
    let values = observation
        .get("resources")
        .context("missing observation.resources")?;
    // Decoding the measured ledger through Resources requires every v1 field.
    ensure!(
        serde_json::to_value(ledger.resources)? == *values,
        "resource ledger measurements differ from observation.resources"
    );
    ensure!(
        ledger.resources.staging_bytes >= submitted_bytes,
        "measured staging bytes {} are below {} confirmed submitted bytes",
        ledger.resources.staging_bytes,
        submitted_bytes
    );
    Ok(())
}

fn validate_xml(submitted: &Path, observation: &Value, job_id: i64) -> Result<()> {
    let buildenv =
        fs::read_to_string(submitted.join(BUILDENV)).context("read submitted _buildenv")?;
    let env = roxmltree::Document::parse(&buildenv).context("invalid submitted _buildenv XML")?;
    let root = env.root_element();
    ensure!(
        root.has_tag_name("buildinfo") && root.children().any(|child| child.is_element()),
        "submitted _buildenv must contain buildinfo observations"
    );
    ensure!(
        observation.get("buildenv").and_then(Value::as_str) == Some(buildenv.as_str()),
        "observation.buildenv differs from submitted _buildenv"
    );

    let statistics =
        fs::read_to_string(submitted.join(STATISTICS)).context("read submitted _statistics")?;
    let stats =
        roxmltree::Document::parse(&statistics).context("invalid submitted _statistics XML")?;
    let root = stats.root_element();
    ensure!(
        root.has_tag_name("buildstatistics"),
        "submitted _statistics must contain buildstatistics"
    );
    let time = child(child(child(root, "times")?, "total")?, "time")?;
    ensure!(
        time.attribute("unit") == Some("s")
            && time
                .text()
                .is_some_and(|value| value.parse::<u64>().is_ok()),
        "invalid submitted _statistics total time"
    );
    let job = child(child(root, "info")?, "jobid")?;
    ensure!(
        job.text().and_then(|value| value.parse::<i64>().ok()) == Some(job_id),
        "submitted _statistics jobid differs from worker commit receipt"
    );
    Ok(())
}

fn child<'a, 'input>(
    node: roxmltree::Node<'a, 'input>,
    tag: &str,
) -> Result<roxmltree::Node<'a, 'input>> {
    let mut matches = node.children().filter(|child| child.has_tag_name(tag));
    let element = matches
        .next()
        .with_context(|| format!("submitted _statistics missing {tag}"))?;
    ensure!(
        matches.next().is_none(),
        "duplicate _statistics element {tag}"
    );
    Ok(element)
}

fn alias_packages<'a>(
    bundle: &Path,
    observation: &Value,
    inventory: &BTreeMap<&str, &'a ManifestFile>,
) -> Result<Vec<&'a ManifestFile>> {
    let packages = observation
        .get("packages")
        .and_then(Value::as_object)
        .context("missing observation.packages")?;
    let mut used = BTreeSet::new();
    let mut primary = Vec::new();
    for (path, package) in packages {
        validate_relative(path)?;
        let name = if let Some(name) = path.strip_prefix("submitted/") {
            inventory
                .get_key_value(name)
                .map(|(&name, _)| name)
                .with_context(|| format!("package has no submitted file: {path:?}"))?
        } else if let Some((&name, _)) = inventory.get_key_value(path.as_str()) {
            name
        } else {
            let expected_basename = basename(path);
            let mut matches = inventory
                .keys()
                .copied()
                .filter(|name| basename(name) == expected_basename);
            let name = matches
                .next()
                .with_context(|| format!("package has no submitted file: {path:?}"))?;
            ensure!(
                matches.next().is_none(),
                "ambiguous submitted package {path:?}"
            );
            name
        };
        ensure!(
            !matches!(name, BUILDENV | STATISTICS | LOG | "meta") && used.insert(name),
            "reserved or repeated submitted package file: {name:?}"
        );
        alias(bundle, name, path)?;
        if package.get("kind").and_then(Value::as_str) == Some("main") {
            primary.push(inventory[name]);
        }
    }
    Ok(primary)
}

pub(super) fn validate_install_subject<'a>(
    install: File,
    primary: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> Result<()> {
    let mut lines = io::BufReader::new(install).lines();
    let header = lines
        .next()
        .transpose()?
        .context("missing install receipt header")?;
    let filename = header
        .strip_prefix("image=")
        .and_then(|line| line.split_once(" network=none filename="))
        .map(|(_, filename)| filename)
        .context("invalid install receipt header")?;
    let checksum = lines
        .next()
        .transpose()?
        .context("missing install package checksum")?;
    let (digest, installed) = checksum
        .split_once("  ")
        .context("invalid install package checksum")?;
    ensure!(
        basename(installed) == filename
            && primary
                .into_iter()
                .any(|(name, expected)| basename(name) == filename && expected == digest),
        "install package does not match a primary package and SHA-256"
    );
    Ok(())
}

fn basename(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn alias(bundle: &Path, name: &str, relative: &str) -> Result<()> {
    validate_relative(relative)?;
    let source = bundle.join(SUBMITTED).join(name);
    regular_file(&source)?;
    if let Some(submitted) = relative.strip_prefix("submitted/") {
        ensure!(
            submitted == name,
            "alias collides with submitted evidence: {relative:?}"
        );
        return Ok(());
    }
    ensure!(
        relative.split('/').next() != Some("run.json"),
        "alias collides with capture evidence: {relative:?}"
    );
    let destination = bundle.join(relative);
    if let Some(parent) = destination.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::hard_link(source, destination)
        .with_context(|| format!("create worker evidence alias {relative:?} without overwriting"))
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use serde_json::json;

    use super::*;

    const ENV_XML: &str =
        "<?xml version=\"1.0\"?>\n<buildinfo>\n  <arch>x86_64</arch>\n</buildinfo>\n";
    const STATS_XML: &str = "<buildstatistics><times><total><time unit=\"s\">1</time></total></times>\
        <info><jobid>42</jobid></info></buildstatistics>";
    const PACKAGE: &str = "patch-1-1.x86_64.rpm";
    const NAMES: [&str; 4] = [BUILDENV, STATISTICS, LOG, PACKAGE];

    struct Fixture {
        _temp: tempfile::TempDir,
        archive: PathBuf,
        attempt: PathBuf,
        confirmed: PathBuf,
        run: PathBuf,
        out: PathBuf,
    }

    impl Fixture {
        fn new() -> Result<Self> {
            let temp = tempfile::tempdir()?;
            let archive = temp.path().join("archive");
            let attempt = archive.join("42/7");
            let files = attempt.join("files");
            let confirmed = temp.path().join("confirmed.json");
            let run = temp.path().join("prepared");
            let out = temp.path().join("out");
            fs::create_dir_all(&files)?;
            fs::write(files.join(BUILDENV), ENV_XML)?;
            fs::write(files.join(STATISTICS), STATS_XML)?;
            fs::write(files.join(LOG), b"original worker log\n")?;
            fs::write(files.join(PACKAGE), b"test RPM bytes\n")?;
            fs::create_dir_all(run.join("inputs"))?;
            fs::write(run.join("inputs/recipe"), b"test recipe\n")?;
            fs::write(run.join("provenance.json"), b"{\"schema_version\":1}")?;
            let resources = json!({
                "setup_ms": 100, "main_ms": 700, "post_ms": 200, "total_ms": 1000,
                "peak_memory_bytes": 80, "root_bytes": 90, "staging_bytes": 512,
                "host_bytes": 200, "jobs": 2
            });
            write_json(
                &run.join(LEDGER),
                &json!({"job_id": 42, "attempt": 7, "resources": resources}),
            )?;
            write_json(
                &run.join("observation.json"),
                &json!({
                    "result": {"status": "succeeded"},
                    "buildenv": ENV_XML,
                    "statistics": {"total": {"unit":"s", "value":1, "missing":false}},
                    "log": {"evidence": "evidence/build.log"},
                    "install": {"evidence": "install.log"},
                    "packages": { (format!("packages/{PACKAGE}")): {"kind": "main"} },
                    "resources": resources
                }),
            )?;
            let digest = sha256(File::open(files.join(PACKAGE))?)?;
            fs::write(
                run.join("install.log"),
                format!(
                    "image=sha256:{} network=none filename={PACKAGE}\n\
                     {digest}  /archive/42/7/files/{PACKAGE}\n",
                    "0".repeat(64)
                ),
            )?;
            let fixture = Self {
                _temp: temp,
                archive,
                attempt,
                confirmed,
                run,
                out,
            };
            fixture.record_manifest()?;
            Ok(fixture)
        }

        fn record_manifest(&self) -> Result<()> {
            let mut files = Vec::new();
            for name in NAMES {
                let file = File::open(self.attempt.join("files").join(name))?;
                files.push(json!({
                    "name": name,
                    "size": file.metadata()?.len(),
                    "sha256": sha256(file)?
                }));
            }
            let mut manifest = json!({"version": 1, "job_id": 42, "attempt": 7, "files": files});
            write_json(&self.attempt.join("manifest.json"), &manifest)?;
            manifest["files"]
                .as_array_mut()
                .context("fixture files")?
                .reverse();
            manifest["committed"] = json!(true);
            manifest["outcome"] = json!("succeeded");
            write_json(&self.confirmed, &manifest)
        }

        fn export(&self) -> Result<()> {
            export(&self.archive, &self.confirmed, &self.run, &self.out)
        }

        fn rejects(&self, reason: &str) {
            let error = self.export().expect_err(reason);
            assert!(format!("{error:#}").contains(reason), "{error:#}");
            assert!(!self.out.exists(), "failed export published output");
        }
    }

    fn write_json(path: &Path, value: &Value) -> Result<()> {
        fs::write(path, serde_json::to_vec(value)?)?;
        Ok(())
    }

    fn mutate(path: &Path, change: impl FnOnce(&mut Value)) -> Result<()> {
        let mut value = read_json(path)?;
        change(&mut value);
        write_json(path, &value)
    }

    #[test]
    fn publishes_original_bytes_and_rejects_replacement() -> Result<()> {
        let fixture = Fixture::new()?;
        fixture.export()?;
        assert_eq!(
            fs::read(fixture.out.join("buildenv.xml"))?,
            ENV_XML.as_bytes()
        );
        assert_eq!(
            fs::read(fixture.out.join("submitted/_statistics"))?,
            STATS_XML.as_bytes()
        );
        assert_eq!(
            fs::read(fixture.out.join("evidence/build.log"))?,
            b"original worker log\n"
        );
        assert_eq!(
            fs::read(fixture.out.join("packages").join(PACKAGE))?,
            b"test RPM bytes\n"
        );
        assert_eq!(
            fs::read(fixture.out.join("inputs/recipe"))?,
            b"test recipe\n"
        );
        assert_eq!(
            fs::read(fixture.out.join(COMMIT))?,
            fs::read(&fixture.confirmed)?
        );
        let error = fixture
            .export()
            .expect_err("existing output must be protected");
        assert!(
            error.to_string().contains("output already exists"),
            "{error:#}"
        );
        Ok(())
    }

    #[test]
    fn rejects_wrong_attempt_or_unconfirmed_commit() -> Result<()> {
        let fixture = Fixture::new()?;
        mutate(&fixture.confirmed, |receipt| {
            receipt["committed"] = json!(false)
        })?;
        fixture.rejects("does not confirm");
        mutate(&fixture.confirmed, |receipt| {
            receipt["committed"] = json!(true);
            receipt["outcome"] = json!("unchanged");
        })?;
        fixture.rejects("does not confirm");
        fixture.record_manifest()?;
        mutate(&fixture.attempt.join("manifest.json"), |manifest| {
            manifest["attempt"] = json!(6);
        })?;
        fixture.rejects("attempt does not match");
        Ok(())
    }

    #[test]
    fn rejects_missing_extra_duplicate_and_tampered_archive_files() -> Result<()> {
        let fixture = Fixture::new()?;
        let files = fixture.attempt.join("files");
        fs::remove_file(files.join(LOG))?;
        fixture.rejects("archive is missing files");
        fs::write(files.join(LOG), b"forged content!!!!!\n")?;
        fixture.rejects("archive SHA-256 mismatch");
        fs::write(files.join(LOG), b"short\n")?;
        fixture.rejects("archive size mismatch");
        fs::write(files.join(LOG), b"original worker log\n")?;
        fs::write(files.join("unknown"), b"extra\n")?;
        fixture.rejects("unexpected archive file");
        fs::remove_file(files.join("unknown"))?;
        mutate(&fixture.confirmed, |receipt| {
            let files = receipt["files"].as_array_mut().expect("fixture files");
            files.push(files[0].clone());
        })?;
        fixture.rejects("duplicate manifest path");
        Ok(())
    }

    #[test]
    fn rejects_links_and_evidence_collisions() -> Result<()> {
        let fixture = Fixture::new()?;
        let path = fixture.attempt.join("files").join(LOG);
        fs::remove_file(&path)?;
        symlink(fixture.run.join("install.log"), &path)?;
        fixture.rejects("not a regular archive file");
        fs::remove_file(&path)?;
        fs::write(&path, b"original worker log\n")?;
        symlink(&path, fixture.run.join("unsafe.log"))?;
        fixture.rejects("not a regular file");
        fs::remove_file(fixture.run.join("unsafe.log"))?;
        fs::write(fixture.run.join("buildenv.xml"), ENV_XML)?;
        fixture.rejects("collides with generated evidence");
        Ok(())
    }

    #[test]
    fn rejects_invalid_worker_xml_even_if_confirmed() -> Result<()> {
        let fixture = Fixture::new()?;
        let files = fixture.attempt.join("files");
        fs::write(files.join(BUILDENV), "<buildinfo>")?;
        fixture.record_manifest()?;
        fixture.rejects("invalid submitted _buildenv XML");
        fs::write(files.join(BUILDENV), ENV_XML)?;
        fs::write(files.join(STATISTICS), "<buildstatistics>")?;
        fixture.record_manifest()?;
        fixture.rejects("invalid submitted _statistics XML");
        fs::write(files.join(STATISTICS), STATS_XML.replace(">42<", ">41<"))?;
        fixture.record_manifest()?;
        fixture.rejects("_statistics jobid differs");
        fs::write(files.join(STATISTICS), STATS_XML)?;
        fixture.record_manifest()?;
        mutate(&fixture.run.join("observation.json"), |observation| {
            observation["buildenv"] = json!(ENV_XML.trim());
        })?;
        fixture.rejects("observation.buildenv differs");
        Ok(())
    }

    #[test]
    fn rejects_matching_ledger_and_observation_below_submitted_size() -> Result<()> {
        let fixture = Fixture::new()?;
        let confirmed: Confirmation = read_json(&fixture.confirmed)?;
        let total: u64 = confirmed.files.iter().map(|file| file.size).sum();
        for path in ["resource-ledger.json", "observation.json"] {
            mutate(&fixture.run.join(path), |document| {
                document["resources"]["staging_bytes"] = json!(total - 1);
            })?;
        }
        fixture.rejects("confirmed submitted bytes");
        for path in ["resource-ledger.json", "observation.json"] {
            mutate(&fixture.run.join(path), |document| {
                document["resources"]["staging_bytes"] = json!(total);
            })?;
        }
        fixture.export()?;
        Ok(())
    }

    #[test]
    fn rejects_overflowing_confirmed_file_sizes() -> Result<()> {
        let fixture = Fixture::new()?;
        for receipt in [&fixture.confirmed, &fixture.attempt.join("manifest.json")] {
            mutate(receipt, |document| {
                document["files"]
                    .as_array_mut()
                    .expect("fixture files")
                    .iter_mut()
                    .find(|file| file["name"] == PACKAGE)
                    .expect("fixture package")["size"] = json!(u64::MAX);
            })?;
        }
        fixture.rejects("submitted file sizes exceed the resource ledger range");
        Ok(())
    }

    #[test]
    fn rejects_missing_resources_wrong_attempt_and_resource_disagreement() -> Result<()> {
        let fixture = Fixture::new()?;
        let ledger = fixture.run.join(LEDGER);
        mutate(&ledger, |value| value["attempt"] = json!(6))?;
        fixture.rejects("resource ledger attempt differs");
        mutate(&ledger, |value| {
            value["attempt"] = json!(7);
            value["resources"]["staging_bytes"] = json!(999);
        })?;
        fixture.rejects("measurements differ");
        mutate(&ledger, |value| {
            value["resources"]
                .as_object_mut()
                .expect("fixture resources")
                .remove("root_bytes");
        })?;
        fixture.rejects("missing field `root_bytes`");
        fs::remove_file(&ledger)?;
        fixture.rejects(LEDGER);
        Ok(())
    }

    #[test]
    fn rejects_installation_of_a_different_package_digest() -> Result<()> {
        let fixture = Fixture::new()?;
        fs::write(
            fixture.run.join("install.log"),
            format!(
                "image=sha256:{digest} network=none filename={PACKAGE}\n\
                 {digest}  /archive/42/7/files/{PACKAGE}\n",
                digest = "0".repeat(64)
            ),
        )?;
        fixture.rejects("install package does not match");
        Ok(())
    }
}
