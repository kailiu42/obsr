//! Prepare and supervise a single obs-build invocation in its slot.

mod args;
pub(crate) mod meta;
mod process;
mod results;
mod rpmlist;
mod vm;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use obsr_model::xml::BuildInfo;
use obsr_proto::worker::v1::{CancelMode, JobOutcome};
use tokio::fs;
use tokio::io::AsyncReadExt;
use tokio::sync::{mpsc, watch};

use crate::config::WorkerConfig;

pub(crate) use args::{recipe_name, validate};
pub(crate) use process::note;
pub(crate) use vm::{VmType, clear_root};

const MAX_RECIPE_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Debug)]
pub(crate) struct BuildResult {
    pub(crate) outcome: JobOutcome,
    pub(crate) files: BTreeMap<String, PathBuf>,
    pub(crate) drain: bool,
}

impl BuildResult {
    fn empty(outcome: JobOutcome) -> Self {
        Self {
            outcome,
            files: BTreeMap::new(),
            drain: false,
        }
    }
}

pub(crate) trait Executor {
    async fn execute(
        &self,
        cfg: &WorkerConfig,
        root: &Path,
        info: &BuildInfo,
        packages: &BTreeMap<String, PathBuf>,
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
        info: &BuildInfo,
        packages: &BTreeMap<String, PathBuf>,
        stop: watch::Receiver<CancelMode>,
        sysrq: mpsc::Receiver<String>,
    ) -> Result<BuildResult> {
        let recipe = recipe_name(info)?;
        let recipe_path = root.join(".build-srcdir").join(recipe);
        let recipe_file = fs::File::open(&recipe_path)
            .await
            .context("opening build recipe")?;
        let length = recipe_file.metadata().await?.len();
        if length > MAX_RECIPE_BYTES {
            return failed(root, &anyhow::anyhow!("build recipe exceeds 16 MiB")).await;
        }
        let mut recipe_bytes = Vec::with_capacity(length as usize);
        recipe_file
            .take(MAX_RECIPE_BYTES + 1)
            .read_to_end(&mut recipe_bytes)
            .await
            .context("reading build recipe")?;
        if recipe_bytes.len() as u64 > MAX_RECIPE_BYTES {
            return failed(root, &anyhow::anyhow!("build recipe exceeds 16 MiB")).await;
        }
        let mut argv = match args::build(cfg, root, info, &recipe_bytes) {
            Ok(argv) => argv,
            Err(error) => return failed(root, &error).await,
        };
        drop(recipe_bytes);
        let rpmlist = match rpmlist::render(info, packages) {
            Ok(rpmlist) => rpmlist,
            Err(error) => return failed(root, &error).await,
        };
        fs::write(root.join(".build.rpmlist"), rpmlist)
            .await
            .context("writing package list")?;
        fs::write(
            root.join(".build.config"),
            info.config.as_deref().unwrap_or_default(),
        )
        .await
        .context("writing project build configuration")?;
        let vm_type = cfg.build.vm_type;
        fs::create_dir(vm::build_root(root, vm_type))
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

        let report =
            process::run(cfg, root, info, &argv, podman_recipe.as_ref(), stop, sysrq).await;
        if let Err(error) = vm::detach_mounts(root).await {
            note(root, &format!("could not release build mounts: {error:#}")).await?;
            return Ok(BuildResult {
                drain: true,
                ..BuildResult::empty(JobOutcome::Badhost)
            });
        }
        match report? {
            process::End::Exited {
                code,
                kernel,
                package_error,
            } => {
                if kernel && !package_error {
                    return Ok(BuildResult {
                        drain: code == Some(4),
                        ..BuildResult::empty(JobOutcome::Badhost)
                    });
                }
                results::collect(root, vm_type, recipe, info, code, package_error).await
            }
            process::End::Stopped(outcome) => Ok(BuildResult::empty(outcome)),
            process::End::Unreaped => Ok(BuildResult {
                drain: true,
                ..BuildResult::empty(JobOutcome::Badhost)
            }),
        }
    }
}

pub(crate) async fn cleanup(cfg: &WorkerConfig, slot: u32) -> Result<()> {
    let root = cfg.build.root_dir.join(slot.to_string());
    let mount = vm::build_root(&root, cfg.build.vm_type);
    if vm::directory_exists(&root).await? && vm::directory_exists(&mount).await? {
        let podman = if cfg.build.vm_type == VmType::Podman {
            vm::PodmanRecipe::load(&root).await?
        } else {
            None
        };
        process::kill_stale(cfg, &root, podman.as_ref()).await?;
    }
    vm::detach_mounts(&root).await
}

async fn failed(root: &Path, error: &anyhow::Error) -> Result<BuildResult> {
    note(root, &format!("{error:#}")).await?;
    Ok(BuildResult::empty(JobOutcome::Failed))
}
