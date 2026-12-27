//! Policy-selected metadata generation in a private, not-yet-visible tree (P4).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use obsr_model::types::{ProjectName, Prp};
use obsr_storage_client::sign::apk::ApkPublicKey;
use tokio::{fs, process::Command, sync::Semaphore, task, time::timeout};

use crate::{debian, policy::RepoFormat, repo_file};

pub(crate) mod apk;
mod arch;

// Bound concurrent decoder windows independently of the publication queue.
static ARCHIVE_WRITERS: Semaphore = Semaphore::const_new(2);

const GENERATION_TIMEOUT: Duration = Duration::from_secs(30 * 60);

pub(crate) enum SigningTargets {
    Repomd,
    Release,
    Arch(Vec<PathBuf>),
    Apk(ApkPublicKey, Vec<PathBuf>),
    Yocto(crate::yocto::StagedPublication, PathBuf),
}

pub(crate) struct Metadata {
    pub debian: Option<debian::Inputs>,
    pub prp: Prp,
    pub title: String,
    pub instance: String,
    pub download_url: Option<String>,
    pub previous_tree: Option<PathBuf>,
    pub arch_packages: BTreeMap<String, Vec<PathBuf>>,
    pub apk: Option<(apk::Inputs, ApkPublicKey)>,
}

impl Metadata {
    pub async fn write(
        self,
        tree: &Path,
        format: RepoFormat,
        createrepo: &Path,
    ) -> Result<(ProjectName, SigningTargets)> {
        let targets = match format {
            RepoFormat::Debian => {
                let tree = tree.to_owned();
                let inputs = self.debian.context("missing Debian publication inputs")?;
                let prp = self.prp;
                return task::spawn_blocking(move || {
                    debian::write(&tree, &prp, &self.instance, inputs)?;
                    Ok((prp.into_parts().0, SigningTargets::Release))
                })
                .await?;
            }
            RepoFormat::RpmMd => {
                self.rpm_md(tree, createrepo).await?;
                if let Some(base) = &self.download_url {
                    let contents = repo_file::render(base, &self.prp, &self.title)?;
                    fs::write(tree.join(format!("{}.repo", self.prp.project())), contents).await?;
                }
                SigningTargets::Repomd
            }
            RepoFormat::Arch => {
                let permit = ARCHIVE_WRITERS.acquire().await?;
                let tree = tree.to_owned();
                return task::spawn_blocking(move || {
                    let _permit = permit;
                    let paths = arch::generate(&tree, &self.prp, self.arch_packages)?;
                    Ok((self.prp.into_parts().0, SigningTargets::Arch(paths)))
                })
                .await?;
            }
            RepoFormat::Apk => {
                let (inputs, key) = self.apk.context("missing APK publication inputs")?;
                let permit = ARCHIVE_WRITERS.acquire().await?;
                let tree = tree.to_owned();
                return task::spawn_blocking(move || {
                    let _permit = permit;
                    let paths = apk::generate(&tree, inputs, &key)?;
                    Ok((self.prp.into_parts().0, SigningTargets::Apk(key, paths)))
                })
                .await?;
            }
            RepoFormat::Yocto => anyhow::bail!("Yocto requires plan metadata"),
        };
        Ok((self.prp.into_parts().0, targets))
    }

    async fn rpm_md(&self, tree: &Path, createrepo: &Path) -> Result<()> {
        let mut command = rpm_command(createrepo);
        command
            .arg("--repo")
            .arg(format!("obsrepository://{}/{}", self.instance, self.prp));
        if let Some(previous) = &self.previous_tree {
            // createrepo_c's metadata locator appends repodata/repomd.xml.
            command.args(["--update", "--update-md-path"]).arg(previous);
        }
        run_rpm(command, tree).await
    }
}

pub(crate) async fn rpm_feed(tree: &Path, createrepo: &Path) -> Result<()> {
    run_rpm(rpm_command(createrepo), tree).await
}

fn rpm_command(createrepo: &Path) -> Command {
    let mut command = Command::new(createrepo);
    command.kill_on_drop(true).args([
        "-q",
        "--error-exit-val",
        "--no-database",
        "--unique-md-filenames",
        "--checksum=sha256",
        "--general-compress-type=gz",
        "--changelog-limit",
        "20",
    ]);
    command
}

async fn run_rpm(mut command: Command, tree: &Path) -> Result<()> {
    let status = timeout(GENERATION_TIMEOUT, command.arg(tree).status())
        .await
        .context("createrepo_c timed out")?
        .context("running createrepo_c")?;
    ensure!(status.success(), "createrepo_c failed: {status}");
    Ok(())
}
