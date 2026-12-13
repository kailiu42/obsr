//! P3–P7. Only a sealed snapshot can become the durable PostgreSQL pointer.

use std::fmt;
use std::path::Path;

use anyhow::{Context, Result};
use obsr_db::pool::Db;
use obsr_db::publish::{
    AppliedWithdrawal, PgPublishWithdrawals, PgPublishedRepos, PublishInputs,
    PublishWithdrawalRepository, PublishedRepoRepository,
};
use obsr_filestore::{PublishArea, SnapshotName, StagedSnapshot};
use obsr_model::types::ProjectName;
use obsr_storage_client::sign::SignClient;
use tokio::task;

use crate::metadata::{CreateRepo, Metadata};
use crate::{select, sign};

pub(crate) use select::needed;

struct Round {
    repository_id: i64,
    name: SnapshotName,
    inputs: PublishInputs,
    applied: Vec<AppliedWithdrawal>,
    served_empty: bool,
}

/// A single-use publication step. The new directory belongs to this round
/// even if the publisher subsequently loses its advisory session.
#[must_use]
pub struct Snapshot<State> {
    round: Round,
    state: State,
}

impl<State> fmt::Debug for Snapshot<State> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Snapshot")
            .field("repository_id", &self.round.repository_id)
            .field("name", &self.round.name)
            .field("inputs", &self.round.inputs)
            .finish_non_exhaustive()
    }
}

impl<State> Snapshot<State> {
    /// The final directory component, including the unique nonce.
    pub fn name(&self) -> &SnapshotName {
        &self.round.name
    }

    /// Index generations captured at Stage, not at Switch.
    pub fn inputs(&self) -> &PublishInputs {
        &self.round.inputs
    }
}

/// Hard links and private provenance manifest are complete.
pub struct Staged {
    directory: StagedSnapshot,
    metadata: Metadata,
}

/// Repository metadata is ready for detached signing.
pub struct MetaReady {
    directory: StagedSnapshot,
    project: ProjectName,
}

/// A verified signature and its public key have been written.
pub struct Signed(StagedSnapshot);

/// Directory contents and the final name are durable.
pub struct Sealed;

/// PostgreSQL has committed the snapshot. Flip is a separate recovery step.
pub struct Current;

pub(crate) async fn build(
    area: &PublishArea,
    db: &Db,
    signer: &SignClient,
    id: i64,
    generation: i64,
    createrepo: &Path,
) -> Result<()> {
    let _current = stage(area, db, id, generation)
        .await?
        .meta(createrepo)
        .await?
        .sign(signer)
        .await?
        .seal()
        .await?
        .switch(db)
        .await?;
    Ok(())
}

/// Captures a consistent PG view and links the selected results via pinned directories.
///
/// # Errors
///
/// Fails if the inputs cannot be captured or the build view no longer matches them.
pub async fn stage(
    area: &PublishArea,
    db: &Db,
    id: i64,
    generation: i64,
) -> Result<Snapshot<Staged>> {
    let selection = select::capture(area, db, id).await?;
    let area = area.clone();
    task::spawn_blocking(move || {
        let name = SnapshotName::new(generation)?;
        let directory = area.repository(id)?.stage(&name)?;
        let select::LinkedSelection {
            inputs,
            metadata,
            applied,
            served_empty,
        } = selection.link(&area, id, &directory)?;
        Ok(Snapshot {
            round: Round {
                repository_id: id,
                name,
                inputs,
                applied,
                served_empty,
            },
            state: Staged {
                directory,
                metadata,
            },
        })
    })
    .await?
}

impl Snapshot<Staged> {
    /// Generates rpm-md and the optional repository configuration.
    ///
    /// # Errors
    ///
    /// Fails if the generator fails, times out, or cannot write the metadata.
    pub async fn meta(self, createrepo: &Path) -> Result<Snapshot<MetaReady>> {
        let Staged {
            directory,
            metadata,
        } = self.state;
        let project = metadata
            .write(&directory.tree_path(), CreateRepo(createrepo))
            .await?;
        Ok(Snapshot {
            round: self.round,
            state: MetaReady { directory, project },
        })
    }
}

impl Snapshot<MetaReady> {
    /// Requests a verified detached signature over the exact repomd.xml bytes.
    ///
    /// # Errors
    ///
    /// Fails closed on missing keys, RPC errors and storage failures.
    pub async fn sign(self, signer: &SignClient) -> Result<Snapshot<Signed>> {
        let MetaReady { directory, project } = self.state;
        sign::repomd(signer, &project, &directory.tree_path())
            .await
            .context("signing repomd.xml")?;
        Ok(Snapshot {
            round: self.round,
            state: Signed(directory),
        })
    }
}

impl Snapshot<Signed> {
    /// Durably installs the directory without replacing an existing snapshot.
    ///
    /// # Errors
    ///
    /// Fails if the staging tree disappeared or cannot be sealed.
    pub async fn seal(self) -> Result<Snapshot<Sealed>> {
        task::spawn_blocking(move || self.state.0.seal()).await??;
        Ok(Snapshot {
            round: self.round,
            state: Sealed,
        })
    }
}

impl Snapshot<Sealed> {
    /// Commits the snapshot, its captured generations and withdrawal settlement together.
    ///
    /// # Errors
    ///
    /// A superseding operation returns `PublishError::StaleGeneration`; no
    /// post-commit work is done here, even on a commit of uncertain outcome.
    pub async fn switch(self, db: &Db) -> Result<Snapshot<Current>> {
        let mut tx = db.pool().begin().await?;
        let id = self.round.repository_id;
        obsr_db::advisory::xact_lock(&mut tx, crate::PUBLISH_REQUEST, &id.to_string()).await?;
        PgPublishedRepos
            .switch_snapshot(
                &mut tx,
                id,
                self.name().generation(),
                self.name().as_str(),
                self.inputs(),
                self.round.served_empty,
            )
            .await?;
        PgPublishWithdrawals
            .settle(&mut tx, id, &self.round.applied, self.inputs())
            .await?;
        tx.commit().await?;
        Ok(Snapshot {
            round: self.round,
            state: Current,
        })
    }
}
