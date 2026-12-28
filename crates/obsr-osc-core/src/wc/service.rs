//! Ordered execution and transactional publication of local source services.

mod podman;

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, Metadata};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use obsr_model::service::{
    MAX_SERVICE_BYTES, ServiceMode, ServicePlan, ServiceProgram, ServiceSelection, ServiceStep,
};
use obsr_model::xml::{Services, directory::DirectoryItem};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tokio::time::{self, Instant};

use super::{PackageWc, WcError, files_xml, validate_local_name};
use crate::remote::Remote;

// The same upper bounds as the source-service controller.
const MAX_STEPS: usize = 16;
const MAX_FILES: usize = 4096;
const INPUT_BYTES: u64 = 512 << 20;
const OUTPUT_BYTES: u64 = 1 << 30;
const RUN_TIME: Duration = Duration::from_secs(900);
const LOCK_WAIT: Duration = Duration::from_secs(10);

/// Run the selected source services from a package and its inherited project definitions.
///
/// # Errors
///
/// Returns an error if the plan, sandbox, or working copy is unsafe, or if a step fails.
/// No service output is published until all steps succeed.
pub async fn run_local(
    remote: &Remote<'_>,
    package: &PackageWc,
    selection: ServiceSelection,
    single: Option<&str>,
    output: impl FnMut(&str),
) -> Result<(), WcError> {
    execute(remote, package, selection, single, BTreeSet::new(), output).await
}

/// Run local services after fetching server-generated files with `-S`.
///
/// # Errors
///
/// Returns an error for an invalid checkout, plan, or local service failure.
pub async fn run_local_with_server_results(
    remote: &Remote<'_>,
    package: &PackageWc,
    output: impl FnMut(&str),
) -> Result<(), WcError> {
    let server_files = package
        .store
        .files()?
        .items
        .into_iter()
        .filter_map(|item| match item {
            DirectoryItem::Entry(entry) => {
                entry.name.filter(|name| files_xml::is_service_file(name))
            }
            _ => None,
        })
        .collect();
    execute(
        remote,
        package,
        ServiceSelection::Local,
        None,
        server_files,
        output,
    )
    .await
}

async fn execute(
    remote: &Remote<'_>,
    package: &PackageWc,
    selection: ServiceSelection,
    single: Option<&str>,
    keep_generated: BTreeSet<String>,
    mut output: impl FnMut(&str),
) -> Result<(), WcError> {
    let root = package.store.root();
    let project = package
        .store
        .project()?
        .ok_or_else(|| invalid("missing _project"))?;
    let name = package
        .store
        .package()?
        .ok_or_else(|| invalid("missing _package"))?;
    if name.starts_with('_') {
        return Ok(());
    }
    let definition = read_definition(root)?;
    let mut steps = definition
        .as_deref()
        .map(Services::parse)
        .transpose()
        .map_err(invalid)?
        .map_or_else(Vec::new, |services| services.into_plan().into_steps());
    let definition_hash: Option<Fingerprint> = definition.map(|bytes| Sha256::digest(bytes).into());
    steps.extend(remote.project_services(&project, &name).await?.into_steps());
    if let Some(single) = single
        && !steps.iter().any(|step| step.name.as_str() == single)
    {
        steps.push(ServiceStep {
            name: single.parse().map_err(invalid)?,
            mode: ServiceMode::Default,
            params: Vec::new(),
        });
    }
    let plan = ServicePlan::new(steps).map_err(invalid)?;
    let steps = select(&plan, selection, single, &disabled_programs()?)?;
    if steps.is_empty() {
        return Ok(());
    }

    for (step, _) in &steps {
        podman::validate_step(step)?;
    }
    let needs_download = steps
        .iter()
        .any(|(_, program)| *program == ServiceProgram::DownloadFiles);
    let lock = ServiceLock::acquire(root, LOCK_WAIT).await?;
    let sandbox = podman::Sandbox::prepare(needs_download).await?;
    let stage = tempfile::tempdir_in(&lock.0)?;
    let input = stage.path().join("input");
    fs::create_dir(&input)?;
    fs::create_dir(input.join(".old"))?;
    let baseline = snapshot(root, Some(&input))?;
    if baseline.get("_service").copied() != definition_hash {
        return Err(invalid("_service changed before the source service run"));
    }
    let generated = run_chain(
        &input,
        stage.path(),
        steps,
        selection,
        single.is_some(),
        &mut output,
        async |program, step, input, result, deadline| {
            sandbox.run(program, step, input, result, deadline).await
        },
    )
    .await?;
    if snapshot(root, None)? != baseline {
        return Err(invalid(
            "working copy changed during the source service run; no results were installed",
        ));
    }
    install(root, &input, stage, &baseline, &generated, &keep_generated)
}

async fn run_chain(
    input: &Path,
    scratch: &Path,
    steps: Vec<(&ServiceStep, ServiceProgram)>,
    selection: ServiceSelection,
    single: bool,
    mut output: impl FnMut(&str),
    mut run: impl AsyncFnMut(ServiceProgram, &ServiceStep, &Path, &Path, Instant) -> Result<(), WcError>,
) -> Result<BTreeSet<String>, WcError> {
    let deadline = Instant::now() + RUN_TIME;
    let mut generated = BTreeSet::new();
    let mut limit = Budget::new(OUTPUT_BYTES);
    for (step, program) in steps {
        let result = tempfile::tempdir_in(scratch)?;
        check_input(input)?;
        output(&format!("Running source_service '{}' ...\n", step.name));
        let status = run(program, step, input, result.path(), deadline).await;
        if matches!(&status, Err(WcError::ServiceExit(_))) {
            output(&format!("Aborting: service call failed: {}\n", step.name));
        }
        status?;
        let prefix = (selection == ServiceSelection::Local
            && (single || step.mode == ServiceMode::Default))
            .then(|| format!("_service:{}:", step.name));
        collect_output(
            result.path(),
            input,
            prefix.as_deref(),
            &mut generated,
            &mut limit,
        )?;
    }
    Ok(generated)
}

fn select<'a>(
    plan: &'a ServicePlan,
    selection: ServiceSelection,
    single: Option<&str>,
    disabled: &[ServiceProgram],
) -> Result<Vec<(&'a ServiceStep, ServiceProgram)>, WcError> {
    let mut selected = Vec::new();
    for step in plan.steps() {
        // A single-service run does not bypass policy on the merged chain.
        if disabled
            .iter()
            .any(|program| program.name() == step.name.as_str())
        {
            return Err(invalid(format!(
                "source service '{}' is disabled by local policy",
                step.name
            )));
        }
        if single.map_or_else(
            || selection.includes(step.mode),
            |name| step.name.as_str() == name,
        ) {
            let program = step
                .program()
                .ok_or_else(|| invalid("unsupported source service"))?;
            selected.push((step, program));
        }
    }
    if selected.len() > MAX_STEPS {
        return Err(invalid("source service run exceeds the step limit"));
    }
    Ok(selected)
}

fn disabled_programs() -> Result<Vec<ServiceProgram>, WcError> {
    match std::env::var("OBSR_OSC_DISABLED_SERVICES") {
        Ok(value) if !value.is_empty() => value
            .split(',')
            .map(|name| {
                name.trim()
                    .parse()
                    .map_err(|_| invalid("invalid OBSR_OSC_DISABLED_SERVICES policy"))
            })
            .collect(),
        Ok(_) | Err(std::env::VarError::NotPresent) => Ok(Vec::new()),
        Err(error) => Err(invalid(error)),
    }
}

fn invalid(error: impl std::fmt::Display) -> WcError {
    WcError::Invalid(error.to_string())
}

fn read_definition(root: &Path) -> Result<Option<Vec<u8>>, WcError> {
    let path = root.join("_service");
    let metadata = match path.symlink_metadata() {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let mut bytes = Vec::new();
    open_regular(&path, &metadata)?
        .take((MAX_SERVICE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    Ok(Some(bytes))
}

struct ServiceLock(PathBuf);

impl ServiceLock {
    async fn acquire(root: &Path, wait: Duration) -> Result<Self, WcError> {
        let path = root.join(".old");
        let deadline = Instant::now() + wait;
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        loop {
            match builder.create(&path) {
                Ok(()) => return Ok(Self(path)),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                    let delay = deadline.saturating_duration_since(Instant::now());
                    if delay.is_zero() {
                        return Err(invalid(format!(
                            "\"{}\" exists, please remove it",
                            path.display()
                        )));
                    }
                    time::sleep(delay.min(Duration::from_secs(1))).await;
                }
                Err(error) => return Err(error.into()),
            }
        }
    }
}

impl Drop for ServiceLock {
    fn drop(&mut self) {
        // Do not remove content written by anyone else or a retained rollback journal.
        let _ = fs::remove_dir(&self.0);
    }
}

struct Budget {
    bytes: u64,
    files: usize,
}

impl Budget {
    fn new(bytes: u64) -> Self {
        Self {
            bytes,
            files: MAX_FILES,
        }
    }

    fn file(&mut self, bytes: u64) -> Result<(), WcError> {
        self.files = self
            .files
            .checked_sub(1)
            .ok_or_else(|| invalid("source service file count exceeded"))?;
        self.bytes = self
            .bytes
            .checked_sub(bytes)
            .ok_or_else(|| invalid("source service byte limit exceeded"))?;
        Ok(())
    }
}

type Fingerprint = [u8; 32];
type Baseline = BTreeMap<String, Fingerprint>;

fn snapshot(root: &Path, input: Option<&Path>) -> Result<Baseline, WcError> {
    let mut baseline = Baseline::new();
    let mut limit = Budget::new(INPUT_BYTES);
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        let leaf = entry.file_name();
        // Untracked dotfiles are frequently credentials or local tool configuration;
        // the fixed services only need ordinary source files and the isolated .old.
        if leaf.to_str().is_some_and(|name| name.starts_with('.')) || entry.file_type()?.is_dir() {
            continue;
        }
        let name = leaf
            .into_string()
            .map_err(|_| invalid("source service filename is not UTF-8"))?;
        validate_local_name(&name)?;
        let path = entry.path();
        let metadata = path.symlink_metadata()?;
        limit.file(metadata.len())?;
        let mut file = open_regular(&path, &metadata)?.take(metadata.len() + 1);
        let target = input.map(|dir| {
            if files_xml::is_service_file(&name) {
                dir.join(".old").join(&name)
            } else {
                dir.join(&name)
            }
        });
        let mut copy = target.map(File::create_new).transpose()?;
        let mut hash = Sha256::new();
        let mut chunk = [0; 32 * 1024];
        loop {
            let len = file.read(&mut chunk)?;
            if len == 0 {
                break;
            }
            hash.update(&chunk[..len]);
            if let Some(copy) = &mut copy {
                copy.write_all(&chunk[..len])?;
            }
        }
        if file.limit() != 1 {
            return Err(invalid(
                "working copy changed while preparing source services",
            ));
        }
        baseline.insert(name, hash.finalize().into());
    }
    Ok(baseline)
}

fn open_regular(path: &Path, before: &Metadata) -> Result<File, WcError> {
    if !before.is_file() {
        return Err(invalid(format!(
            "source service path '{}' is not a regular file",
            path.display()
        )));
    }
    let file = File::open(path)?;
    let after = file.metadata()?;
    if !after.is_file() || !same_file(before, &after) {
        return Err(invalid("source service input changed while opening"));
    }
    Ok(file)
}

#[cfg(unix)]
fn same_file(before: &Metadata, after: &Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    before.dev() == after.dev() && before.ino() == after.ino() && after.nlink() == 1
}

#[cfg(not(unix))]
fn same_file(_before: &Metadata, _after: &Metadata) -> bool {
    false // No portable regular-file identity check; the sandbox is Linux-only.
}

fn check_input(input: &Path) -> Result<(), WcError> {
    let mut limit = Budget::new(INPUT_BYTES);
    for relative in [Path::new(""), Path::new(".old")] {
        for entry in fs::read_dir(input.join(relative))? {
            let entry = entry?;
            if relative.as_os_str().is_empty() && entry.file_name() == ".old" {
                continue;
            }
            limit.file(entry.path().symlink_metadata()?.len())?;
        }
    }
    Ok(())
}

fn collect_output(
    result: &Path,
    input: &Path,
    prefix: Option<&str>,
    generated: &mut BTreeSet<String>,
    limit: &mut Budget,
) -> Result<(), WcError> {
    for entry in fs::read_dir(result)? {
        let entry = entry?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| invalid("source service output filename is not UTF-8"))?;
        validate_local_name(&name)?;
        if name.starts_with('.')
            || matches!(
                name.as_str(),
                "_service"
                    | "_serviceerror"
                    | "_link"
                    | "_aggregate"
                    | "_multibuild"
                    | "_meta"
                    | "_attribute"
                    | "_history"
                    | "_project"
            )
        {
            return Err(invalid(format!(
                "source service cannot produce control file '{name}'"
            )));
        }
        let path = entry.path();
        let metadata = path.symlink_metadata()?;
        let file = open_regular(&path, &metadata)?;
        limit.file(metadata.len())?;
        file.sync_all()?;
        let target = match prefix {
            Some(prefix) => format!("{prefix}{name}"),
            None => name,
        };
        validate_local_name(&target)?;
        if !generated.insert(target.clone()) {
            return Err(invalid(format!(
                "duplicate source service output '{target}'"
            )));
        }
        fs::rename(path, input.join(target))?;
    }
    Ok(())
}

fn install(
    root: &Path,
    input: &Path,
    stage: TempDir,
    baseline: &Baseline,
    generated: &BTreeSet<String>,
    keep_generated: &BTreeSet<String>,
) -> Result<(), WcError> {
    let obsolete = baseline.keys().filter(|name| {
        files_xml::is_service_file(name)
            && !generated.contains(*name)
            && !keep_generated.contains(*name)
    });
    let journal = stage.path().join("backup");
    fs::create_dir(&journal)?;
    let mut changed = Vec::new();
    let result = (|| -> io::Result<()> {
        for name in generated.iter().chain(obsolete) {
            let target = root.join(name);
            let existed = baseline.contains_key(name);
            if existed {
                fs::hard_link(&target, journal.join(name))?;
            }
            match (generated.contains(name), existed) {
                (true, true) => fs::rename(input.join(name), &target)?,
                (true, false) => fs::hard_link(input.join(name), &target)?,
                (false, _) => fs::remove_file(&target)?,
            }
            changed.push((name, existed));
        }
        Ok(())
    })();
    if let Err(error) = result {
        let mut restore_error = None;
        for (name, existed) in changed.into_iter().rev() {
            let target = root.join(name);
            let restored = if existed {
                fs::rename(journal.join(name), target)
            } else {
                fs::remove_file(target)
            };
            if let Err(error) = restored {
                restore_error = Some(error);
            }
        }
        if let Some(restore_error) = restore_error {
            let saved = stage.keep();
            return Err(invalid(format!(
                "source service publication failed ({error}); rollback failed ({restore_error}); backups retained in '{}'",
                saved.join("backup").display()
            )));
        }
        return Err(error.into());
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn definition(xml: &[u8]) -> ServicePlan {
        Services::parse(xml).expect("valid test plan").into_plan()
    }

    #[test]
    fn selection_preserves_order_repeats_and_policy_for_single_service() {
        let plan = definition(
            br#"<services>
<service name="set_version"><param name="version">1</param></service>
<service name="set_version" mode="trylocal"><param name="version">2</param></service>
<service name="set_version" mode="localonly"><param name="version">3</param></service>
<service name="set_version" mode="serveronly"><param name="version">4</param></service>
<service name="set_version" mode="manual"><param name="version">5</param></service>
<service name="set_version" mode="disabled"><param name="version">6</param></service>
<service name="set_version" mode="buildtime"><param name="version">7</param></service>
</services>"#,
        );
        for (selection, versions) in [
            (ServiceSelection::Local, "123"),
            (ServiceSelection::PreCommit, "23"),
            (ServiceSelection::ManualRun, "5"),
            (ServiceSelection::DisabledRun, "6"),
            (ServiceSelection::LocalRun, "1234"),
            (ServiceSelection::RunAll, "1234567"),
        ] {
            let actual: String = select(&plan, selection, None, &[])
                .expect("eligible services")
                .iter()
                .map(|(step, _)| step.params[0].value.as_str())
                .collect();
            assert_eq!(actual, versions, "{selection:?}");
        }
        let single = select(&plan, ServiceSelection::PreCommit, Some("set_version"), &[])
            .expect("single service with repeated declarations");
        assert_eq!(single.len(), 7);
        let other = definition(
            br#"<services>
<service name="download_files" mode="serveronly"/>
<service name="set_version" mode="manual"><param name="version">5</param></service>
</services>"#,
        );
        let denied = select(
            &other,
            ServiceSelection::ManualRun,
            Some("set_version"),
            &[ServiceProgram::DownloadFiles],
        )
        .expect_err("single service does not bypass policy on unselected chain entries");
        assert!(denied.to_string().contains("download_files"));
    }

    #[tokio::test]
    async fn existing_old_is_not_removed_when_the_lock_times_out() {
        let root = tempfile::tempdir().expect("test root");
        let old = root.path().join(".old");
        fs::create_dir(&old).expect("another run's lock");
        fs::write(old.join("owner"), b"keep").expect("another run's data");
        let error = ServiceLock::acquire(root.path(), Duration::ZERO)
            .await
            .err()
            .expect("blocked by .old");
        assert!(error.to_string().contains(".old"));
        assert_eq!(
            fs::read(old.join("owner")).expect("unmodified lock"),
            b"keep"
        );
    }

    #[tokio::test]
    async fn staged_chain_uses_old_and_preserves_live_files_when_a_later_step_fails() {
        let root = tempfile::tempdir().expect("test root");
        let checkout = root.path().join("checkout");
        fs::create_dir(&checkout).expect("package");
        let old_result = "_service:set_version:old.spec";
        let first_result = "_service:set_version:new.spec";
        fs::write(checkout.join(old_result), b"previous").expect("old result");
        fs::write(checkout.join("current.spec"), b"original").expect("working source");
        fs::write(checkout.join(".netrc"), b"host-only").expect("local credential");
        let stage = tempfile::tempdir_in(root.path()).expect("staging root");
        let input = stage.path().join("input");
        fs::create_dir_all(input.join(".old")).expect("stage directories");
        snapshot(&checkout, Some(&input)).expect("copy of source inputs");
        let plan = definition(
            br#"<services>
<service name="set_version"><param name="version">1</param></service>
<service name="obs_scm" mode="manual"/>
<service name="set_version"><param name="version">2</param></service>
</services>"#,
        );
        let mut stdout = String::new();
        let result = run_chain(
            &input,
            stage.path(),
            select(&plan, ServiceSelection::Local, None, &[]).expect("selected plan"),
            ServiceSelection::Local,
            false,
            |line| stdout.push_str(line),
            async |_, step, input, result, _| {
                assert!(!input.join(".netrc").exists());
                assert_eq!(fs::read(input.join(".old").join(old_result))?, b"previous");
                if step.params[0].value == "1" {
                    fs::write(result.join("new.spec"), b"from first step")?;
                    Ok(())
                } else {
                    assert_eq!(fs::read(input.join(first_result))?, b"from first step");
                    fs::write(result.join("current.spec"), b"must not publish")?;
                    Err(WcError::ServiceExit(255))
                }
            },
        )
        .await;
        assert!(matches!(result, Err(WcError::ServiceExit(255))));
        assert!(stdout.contains("Aborting: service call failed"));
        assert_eq!(
            fs::read(checkout.join(old_result)).expect("old result"),
            b"previous"
        );
        assert_eq!(
            fs::read(checkout.join("current.spec")).expect("original source"),
            b"original"
        );
        assert!(!checkout.join(first_result).exists());
    }

    #[test]
    fn install_rolls_back_replacement_and_retains_server_only_results() {
        let root = tempfile::tempdir().expect("package root");
        let checkout = root.path();
        let stale = "_service_old";
        let server = "_service:download_files:server.tar";
        for (name, bytes) in [
            (stale, b"obsolete"),
            (server, b"download"),
            ("a.spec", b"original"),
        ] {
            fs::write(checkout.join(name), bytes).expect("package file");
        }
        let baseline = snapshot(checkout, None).expect("initial sources");
        let keep = BTreeSet::from([server.to_owned()]);
        for success in [false, true] {
            let stage = tempfile::tempdir().expect("staging directory");
            let input = stage.path().join("input");
            fs::create_dir(&input).expect("staging input");
            fs::write(input.join("a.spec"), b"updated").expect("replacement");
            if success {
                fs::write(input.join("z.tar"), b"result").expect("second output");
            }
            let generated = BTreeSet::from(["a.spec".to_owned(), "z.tar".to_owned()]);
            let result = install(checkout, &input, stage, &baseline, &generated, &keep);
            assert_eq!(result.is_ok(), success);
            assert_eq!(
                fs::read(checkout.join(server)).expect("server artifact"),
                b"download"
            );
            if success {
                assert_eq!(
                    fs::read(checkout.join("a.spec")).expect("replacement"),
                    b"updated"
                );
                assert_eq!(
                    fs::read(checkout.join("z.tar")).expect("new output"),
                    b"result"
                );
                assert!(!checkout.join(stale).exists());
            } else {
                assert_eq!(snapshot(checkout, None).expect("rollback"), baseline);
            }
        }
    }

    #[test]
    fn container_results_cannot_publish_a_link_or_control_file() {
        let root = tempfile::tempdir().expect("staging root");
        let input = root.path().join("input");
        let result = root.path().join("output");
        fs::create_dir(&input).expect("input");
        fs::create_dir(&result).expect("output");
        let mut generated = BTreeSet::new();
        let mut limit = Budget::new(1024);
        std::os::unix::fs::symlink("../input", result.join("escape")).expect("hostile output");
        assert!(collect_output(&result, &input, None, &mut generated, &mut limit).is_err());
        fs::remove_file(result.join("escape")).expect("clear output");
        fs::write(result.join("_link"), b"control XML").expect("control file output");
        assert!(collect_output(&result, &input, None, &mut generated, &mut limit).is_err());
        assert!(!input.join("_link").exists());
    }
}
