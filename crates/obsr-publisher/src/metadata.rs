//! Policy-selected metadata generation in a private, not-yet-visible tree (P4).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use obsr_model::types::{ProjectName, Prp};
use tokio::{fs, process::Command, sync::Semaphore, task, time::timeout};

use crate::{debian, policy::RepoFormat, repo_file};

mod arch;

// Bound concurrent decoder windows independently of the publication queue.
static ARCH_WRITERS: Semaphore = Semaphore::const_new(2);

const GENERATION_TIMEOUT: Duration = Duration::from_secs(30 * 60);

pub(crate) enum Generator {
    RpmMd,
    Debian,
    Arch,
}

#[derive(Debug)]
pub(crate) enum SigningTargets {
    Repomd,
    Release,
    Arch(Vec<PathBuf>),
}

impl Generator {
    pub(crate) fn for_format(format: RepoFormat) -> Option<Self> {
        match format {
            RepoFormat::RpmMd => Some(Self::RpmMd),
            RepoFormat::Arch => Some(Self::Arch),
            RepoFormat::Debian => Some(Self::Debian),
            RepoFormat::Apk => None,
        }
    }
}

pub(crate) struct Metadata {
    pub debian: Option<debian::Inputs>,
    pub prp: Prp,
    pub title: String,
    pub instance: String,
    pub download_url: Option<String>,
    pub previous_tree: Option<PathBuf>,
    pub arch_packages: BTreeMap<String, Vec<PathBuf>>,
}

impl Metadata {
    pub async fn write(
        self,
        tree: &Path,
        format: RepoFormat,
        createrepo: &Path,
    ) -> Result<(ProjectName, SigningTargets)> {
        let targets = match Generator::for_format(format)
            .with_context(|| format!("no repository metadata generator for {format:?}"))?
        {
            Generator::Debian => {
                let tree = tree.to_owned();
                let inputs = self.debian.context("missing Debian publication inputs")?;
                let prp = self.prp;
                return task::spawn_blocking(move || {
                    debian::write(&tree, &prp, &self.instance, inputs)?;
                    Ok((prp.into_parts().0, SigningTargets::Release))
                })
                .await?;
            }
            Generator::RpmMd => {
                self.rpm_md(tree, createrepo).await?;
                if let Some(base) = &self.download_url {
                    let contents = repo_file::render(base, &self.prp, &self.title)?;
                    fs::write(tree.join(format!("{}.repo", self.prp.project())), contents).await?;
                }
                SigningTargets::Repomd
            }
            Generator::Arch => {
                let permit = ARCH_WRITERS.acquire().await?;
                let tree = tree.to_owned();
                return task::spawn_blocking(move || {
                    let _permit = permit;
                    let paths = arch::generate(&tree, &self.prp, self.arch_packages)?;
                    Ok((self.prp.into_parts().0, SigningTargets::Arch(paths)))
                })
                .await?;
            }
        };
        Ok((self.prp.into_parts().0, targets))
    }

    async fn rpm_md(&self, tree: &Path, createrepo: &Path) -> Result<()> {
        let mut command = Command::new(createrepo);
        command
            .kill_on_drop(true)
            .args([
                "-q",
                "--error-exit-val",
                "--no-database",
                "--unique-md-filenames",
                "--checksum=sha256",
                "--general-compress-type=gz",
                "--changelog-limit",
                "20",
                "--repo",
            ])
            .arg(format!("obsrepository://{}/{}", self.instance, self.prp));
        if let Some(previous) = &self.previous_tree {
            // createrepo_c's metadata locator appends repodata/repomd.xml.
            command.args(["--update", "--update-md-path"]).arg(previous);
        }
        let status = timeout(GENERATION_TIMEOUT, command.arg(tree).status())
            .await
            .context("createrepo_c timed out")?
            .context("running createrepo_c")?;
        ensure!(status.success(), "createrepo_c failed: {status}");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn an_unimplemented_format_never_runs_the_rpm_generator() -> Result<()> {
        let tree = tempfile::tempdir()?;
        let error = Metadata {
            debian: None,
            prp: Prp::new("project".parse()?, "standard".parse()?),
            title: String::new(),
            instance: "obs.example".into(),
            download_url: None,
            previous_tree: None,
            arch_packages: BTreeMap::new(),
        }
        .write(tree.path(), RepoFormat::Apk, Path::new("/bin/false"))
        .await
        .expect_err("unsupported repositories must fail closed");
        assert!(
            error
                .to_string()
                .contains("no repository metadata generator"),
            "{error:#}"
        );
        Ok(())
    }
}
