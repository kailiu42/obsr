//! Prepare and supervise the executor selected at slot admission.

pub(crate) mod args;
pub(crate) mod meta;
pub(crate) mod native;
pub(crate) mod native_inputs;
pub(crate) mod pesign;
mod process;
pub(crate) mod recipe;
pub(crate) mod result_metadata;
pub(crate) mod results;
pub(crate) mod rpmlist;
pub(crate) mod telemetry;
pub(crate) mod vm;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use obsr_proto::worker::v1::{
    BootFailure, CancelMode, JobOutcome, ResourceGrant, ResourceTelemetry,
};
use tokio::fs;
use tokio::sync::{mpsc, watch};

use crate::cgroup::Cgroups;
use crate::config::WorkerConfig;
use crate::inputs;
use crate::slot::DrainCause;

pub(crate) use args::{BuildPlan, validate};
pub(crate) use process::{LOG_TAIL, note, package_fault};
pub(crate) use recipe::MAX_RECIPE_BYTES;
pub(crate) use result_metadata::BuildClock;
pub(crate) use vm::{VmType, clear_root};

#[derive(Debug)]
pub(crate) struct BuildResult {
    pub(crate) outcome: JobOutcome,
    pub(crate) files: BTreeMap<String, PathBuf>,
    pub(crate) drain: Option<BuildDrain>,
    pub(crate) telemetry: Option<ResourceTelemetry>,
    pub(crate) boot_failure: Option<BootFailure>,
}

#[derive(Debug)]
pub(crate) enum BuildDrain {
    ClearRoot(DrainCause),
    RetainRoot(DrainCause),
}

impl BuildResult {
    pub(crate) fn empty(outcome: JobOutcome) -> Self {
        Self {
            outcome,
            files: BTreeMap::new(),
            drain: None,
            telemetry: None,
            boot_failure: None,
        }
    }

    fn retain_root(cause: DrainCause) -> Self {
        Self {
            drain: Some(BuildDrain::RetainRoot(cause)),
            ..Self::empty(JobOutcome::Badhost)
        }
    }
}

/// Inputs and timing owned by the current job attempt.
pub(crate) struct BuildAttempt<'a> {
    pub(crate) jobid: u64,
    pub(crate) clock: BuildClock,
    pub(crate) inputs: inputs::PreparedInputs,
    pub(crate) grant: Option<&'a ResourceGrant>,
    pub(crate) cgroups: Option<&'a Cgroups>,
    pub(crate) slot: u32,
}

pub(crate) trait Executor {
    async fn execute(
        &self,
        cfg: &WorkerConfig,
        root: &Path,
        plan: &BuildPlan<'_>,
        attempt: BuildAttempt<'_>,
        stop: watch::Receiver<CancelMode>,
        sysrq: mpsc::Receiver<String>,
    ) -> Result<BuildResult>;
}

#[derive(Debug)]
pub(crate) struct ObsBuildExecutor;

impl Executor for ObsBuildExecutor {
    async fn execute(
        &self,
        cfg: &WorkerConfig,
        root: &Path,
        plan: &BuildPlan<'_>,
        attempt: BuildAttempt<'_>,
        stop: watch::Receiver<CancelMode>,
        sysrq: mpsc::Receiver<String>,
    ) -> Result<BuildResult> {
        let BuildAttempt {
            jobid,
            clock,
            inputs,
            grant,
            cgroups,
            slot,
        } = attempt;
        let info = plan.info;
        let recipe = plan.name;
        let sources = root.join(inputs::SOURCES);
        let recipe_path = sources.join(recipe);
        let args::Invocation {
            mut argv,
            jobs,
            exposes_binary_archives,
            layout,
            config,
        } = match args::build(cfg, root, plan, inputs.recipe, grant) {
            Ok(invocation) => invocation,
            Err(error) => return failed(root, &error).await,
        };
        if let Some(certificate) = &inputs.project_certificate {
            if *stop.borrow() != CancelMode::Unspecified {
                return failed(
                    root,
                    &anyhow::anyhow!("job cancelled before certificate injection"),
                )
                .await;
            }
            match certificate.write_new(&sources).await {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    return failed(
                        root,
                        &anyhow::anyhow!("source file collides with _projectcert.crt"),
                    )
                    .await;
                }
                Err(error) => return Err(error).context("writing _projectcert.crt"),
            }
        }
        if let Some(key) = &inputs.project_public_key {
            if *stop.borrow() != CancelMode::Unspecified {
                return failed(
                    root,
                    &anyhow::anyhow!("job cancelled before public key injection"),
                )
                .await;
            }
            match key.write_new(&sources).await {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    return failed(root, &anyhow::anyhow!("source file collides with _pubkey"))
                        .await;
                }
                Err(error) => return Err(error).context("writing _pubkey"),
            }
        }
        if plan.dependencies == obsr_buildrecipe::recipe::RecipeType::Spec {
            let disk_bytes = args::vm_disk_mib(cfg.build.vm.disk, grant)? * 1024 * 1024;
            let sources = sources.clone();
            let cancel = stop.clone();
            let timeout = cfg.build.timeout;
            let result = tokio::task::spawn_blocking(move || {
                let started = std::time::Instant::now();
                obsr_builder::runtime::prepare_obs_build_services(&sources, disk_bytes, || {
                    *cancel.borrow() == CancelMode::Unspecified && started.elapsed() < timeout
                })
            })
            .await
            .context("joining RPM buildtime source preflight")?;
            if let Err(error) = result {
                let mode = *stop.borrow();
                if mode != CancelMode::Unspecified {
                    return Ok(BuildResult::empty(process::cancelled(mode)));
                }
                return failed(root, &error.context("RPM buildtime source preflight")).await;
            }
        }
        if exposes_binary_archives {
            inputs::isolate_packages(&inputs.packages)
                .await
                .context("isolating exposed build binaries")?;
        }
        let rpmlist = match rpmlist::render(info, &inputs.packages) {
            Ok(rpmlist) => rpmlist,
            Err(error) => return failed(root, &error).await,
        };
        fs::write(root.join(".build.rpmlist"), rpmlist)
            .await
            .context("writing package list")?;
        fs::write(root.join(".build.config"), config.as_ref())
            .await
            .context("writing project build configuration")?;
        let vm_type = cfg.build.vm_type;
        fs::create_dir(vm::build_root(root))
            .await
            .context("creating obs-build root")?;

        let podman_recipe = if vm_type == VmType::Podman {
            let alias = match vm::PodmanRecipe::new(root, recipe) {
                Ok(alias) => alias,
                Err(error) => return failed(root, &error).await,
            };
            let aliased_path = recipe_path.with_file_name(alias.as_str());
            match fs::symlink_metadata(&aliased_path).await {
                Ok(_) => {
                    return failed(
                        root,
                        &anyhow::anyhow!("source file collides with Podman recipe alias"),
                    )
                    .await;
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error).context("inspecting Podman recipe alias"),
            }
            alias.materialize(root, &recipe_path, &aliased_path).await?;
            *argv
                .last_mut()
                .context("missing obs-build recipe argument")? = aliased_path.into_os_string();
            Some(alias)
        } else {
            None
        };

        let group = if let Some(cgroups) = cgroups {
            let cpu = grant
                .map(|grant| grant.cpu_limit_millis)
                .filter(|&limit| vm_type == VmType::Podman || limit < u64::from(jobs) * 1000);
            let memory = if vm_type == VmType::Podman {
                grant
                    .and_then(|g| g.charged.as_ref())
                    .map(|r| r.memory_bytes)
            } else {
                None
            };
            match cgroups.create(slot, cpu, memory) {
                Ok(group) => Some(group),
                Err(error) => {
                    let _ = note(root, &format!("could not create build cgroup: {error:#}")).await;
                    return Ok(BuildResult::retain_root(DrainCause::with_error(
                        "cgroup_setup",
                        error,
                    )));
                }
            }
        } else {
            None
        };
        let mut samples = telemetry::Samples::new(vm_type);
        let report = process::run(
            cfg,
            root,
            info,
            process::Launch {
                argv: &argv,
                podman: podman_recipe.as_ref(),
                group: group.as_ref(),
            },
            stop,
            sysrq,
            &mut samples,
        )
        .await;
        // Retain Podman's namespace handles together with an unreaped root:
        // the next worker must be able to remove the container in that namespace.
        if !matches!(report, Ok(process::End::Unreaped(_)))
            && let Err(error) = vm::detach_mounts(root).await
        {
            let _ = note(root, &format!("could not release build mounts: {error:#}")).await;
            return Ok(BuildResult::retain_root(DrainCause::with_error(
                "mount_unmount",
                error,
            )));
        }
        match report? {
            process::End::Exited {
                code,
                package_error,
                setup_failed,
            } => {
                let metadata = result_metadata::Metadata {
                    info,
                    config: std::str::from_utf8(&config).context("invalid build config UTF-8")?,
                    dependencies: &inputs.dependencies,
                    hostarch: &cfg.worker.hostarch,
                    workerid: &cfg.worker.id,
                    jobid,
                    recipe,
                    clock,
                };
                let mut result = if let Some(expected) = inputs.pesign_rpms {
                    results::collect_pesign(
                        root,
                        vm_type,
                        metadata,
                        code,
                        package_error,
                        samples,
                        expected,
                    )
                    .await
                } else {
                    results::collect(
                        root,
                        vm_type,
                        layout,
                        metadata,
                        code,
                        package_error,
                        samples,
                    )
                    .await
                }?;
                if setup_failed {
                    result.drain = Some(BuildDrain::RetainRoot(DrainCause::new("cgroup_setup")));
                }
                Ok(result)
            }
            process::End::Stopped(outcome) => Ok(BuildResult::empty(outcome)),
            process::End::Unreaped(cause) => Ok(BuildResult::retain_root(cause)),
        }
    }
}

pub(crate) async fn cleanup(
    cfg: &WorkerConfig,
    slot: u32,
    cgroups: Option<&Cgroups>,
) -> Result<()> {
    let root = cfg.build.root_dir.join(slot.to_string());
    let mount = vm::build_root(&root);
    if vm::directory_exists(&root).await? && vm::directory_exists(&mount).await? {
        let podman = if cfg.build.vm_type == VmType::Podman {
            vm::PodmanRecipe::load(&root).await?
        } else {
            None
        };
        let group = match cgroups {
            Some(cgroups) => cgroups.job(slot)?,
            None => None,
        };
        process::kill_stale(cfg, &root, podman.as_ref(), group.as_ref()).await?;
    }
    Ok(())
}

async fn failed(root: &Path, error: &anyhow::Error) -> Result<BuildResult> {
    note(root, &format!("{error:#}")).await?;
    Ok(BuildResult::empty(JobOutcome::Failed))
}
