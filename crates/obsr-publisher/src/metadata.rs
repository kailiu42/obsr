//! rpm-md generation in a private, not-yet-visible tree (P4).

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use obsr_model::types::{ProjectName, Prp};
use tokio::{fs, process::Command, time::timeout};

use crate::repo_file;

const GENERATION_TIMEOUT: Duration = Duration::from_secs(30 * 60);

pub(crate) struct Metadata {
    pub prp: Prp,
    pub title: String,
    pub instance: String,
    pub download_url: Option<String>,
    pub previous_tree: Option<PathBuf>,
}

impl Metadata {
    pub async fn write(
        self,
        tree: &Path,
        generator: impl MetadataGenerator,
    ) -> Result<ProjectName> {
        generator.generate(tree, &self).await?;
        if let Some(base) = &self.download_url {
            let contents = repo_file::render(base, &self.prp, &self.title)?;
            fs::write(tree.join(format!("{}.repo", self.prp.project())), contents).await?;
        }
        Ok(self.prp.into_parts().0)
    }
}

pub(crate) trait MetadataGenerator {
    async fn generate(&self, tree: &Path, metadata: &Metadata) -> Result<()>;
}

pub(crate) struct CreateRepo<'a>(pub &'a Path);

impl MetadataGenerator for CreateRepo<'_> {
    async fn generate(&self, tree: &Path, metadata: &Metadata) -> Result<()> {
        let mut command = Command::new(self.0);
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
            .arg(format!(
                "obsrepository://{}/{}",
                metadata.instance, metadata.prp
            ));
        if let Some(previous) = &metadata.previous_tree {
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
