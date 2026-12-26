//! Durable upload intent. A directory exchange can leave either version at
//! `view`, so the intent and the installed tree carry separate markers.

use std::collections::BTreeSet;

use anyhow::{Result, ensure};
use obsr_db::build::Target;
use obsr_db::build::binaries::BinaryFile;
use obsr_filestore::{VolumePath, layout::RepoLayout};
use obsr_model::types::{FileName, Producer};
use obsr_storage_client::v1::{RepositoryVersion, repository_upload_fingerprint};

use crate::importer::journal::{read_small, write};
use crate::{RepostoreState, full};

pub(crate) const DIRECTORY: &str = "_repository";
const PREPARED: &str = "prepared.json";
const VIEW: &str = "view";
const MARKER: &str = ".snapshot";

pub(super) fn fingerprint<'a>(files: impl IntoIterator<Item = &'a BinaryFile>) -> [u8; 32] {
    repository_upload_fingerprint(files.into_iter().map(|file| (&file.filename, &file.sha256)))
}

pub(super) fn version(files: &super::Files) -> RepositoryVersion {
    if files.is_empty() {
        RepositoryVersion::EMPTY
    } else {
        RepositoryVersion::from_digest(fingerprint(files.values()))
    }
}

pub(super) fn version_from_digest(is_empty: bool, digest: [u8; 32]) -> RepositoryVersion {
    if is_empty {
        RepositoryVersion::EMPTY
    } else {
        RepositoryVersion::from_digest(digest)
    }
}

pub(super) struct Intent {
    path: VolumePath,
    digest: [u8; 32],
}

fn destination(target: &Target) -> Result<VolumePath> {
    Ok(RepoLayout::producer(
        target.repository_id,
        &target.arch,
        &Producer::Volatile,
    )?)
}

pub(super) async fn prepare(
    state: &RepostoreState,
    target: &Target,
    files: &[BinaryFile],
    source: Option<(&VolumePath, BTreeSet<FileName>)>,
    digest: [u8; 32],
) -> Result<Intent> {
    let volume = &state.volume;
    let path = RepoLayout::tmp(target.repository_id, &target.arch)?.join(DIRECTORY)?;
    let view = path.join(VIEW)?;
    let existing = destination(target)?;
    volume.ensure_tree(&view).await?;
    for file in files {
        let from = match &source {
            Some((stage, names)) if names.contains(&file.filename) => *stage,
            _ => &existing,
        };
        let name = file.filename.as_str();
        volume
            .link_replace(&from.join(name)?, &view.join(name)?)
            .await?;
    }
    write(volume, &view.join(MARKER)?, &digest).await?;
    write(volume, &path.join(PREPARED)?, &serde_json::to_vec(&digest)?).await?;
    Ok(Intent { path, digest })
}

impl Intent {
    pub(super) async fn install(&self, state: &RepostoreState, target: &Target) -> Result<()> {
        let volume = &state.volume;
        let dest = destination(target)?;
        if read_small(volume, &dest.join(MARKER)?).await?.as_deref() == Some(&self.digest) {
            volume.sync_tree(&dest).await?;
            volume.sync_tree(&self.path).await?;
            return Ok(());
        }
        let view = self.path.join(VIEW)?;
        ensure!(
            read_small(volume, &view.join(MARKER)?).await?.as_deref() == Some(&self.digest),
            "missing committed repository upload view"
        );
        volume.replace_tree(&view, &dest).await?;
        Ok(())
    }

    pub(super) async fn retire(self, state: &RepostoreState) -> Result<()> {
        state.volume.remove_file(&self.path.join(PREPARED)?).await?;
        state.volume.remove_tree(&self.path).await?;
        Ok(())
    }
}

pub(crate) async fn replay(
    state: &RepostoreState,
    target: &Target,
    path: &VolumePath,
) -> Result<()> {
    let Some(bytes) = read_small(&state.volume, &path.join(PREPARED)?).await? else {
        return Ok(state.volume.remove_tree(path).await?);
    };
    let intent = Intent {
        path: path.clone(),
        digest: serde_json::from_slice(&bytes)?,
    };
    if fingerprint(super::current(state, target).await?.values()) == intent.digest {
        intent.install(state, target).await?;
        full::ensure(state, target).await?;
    }
    intent.retire(state).await
}
