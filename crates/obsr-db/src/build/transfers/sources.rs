//! Source-side registration under the transfer's project and package locks.

use std::collections::{HashMap, hash_map::Entry};

use obsr_model::events::{EventPayload, SourceChange, SourceChangedV1};
use obsr_model::types::{Login, Rev, TransferKind};
use sqlx::PgTransaction;

use crate::build::{Target, TargetInfo, describe_target};
use crate::events::{self, NewEvent};
use crate::source::packages::{PackageError, PackageRepository, PgPackages};
use crate::source::revisions::{
    NewRevision, PgSources, RevisionSelector, SourceRepository, SourceRevision, TreeEntry,
};

use super::{PreparedTree, Transfer, TransferError};

/// Registers validated destination snapshots under the caller's locks.
pub(super) async fn register(
    tx: &mut PgTransaction<'_>,
    transfer: &Transfer,
    trees: &[Option<&PreparedTree>],
) -> Result<Vec<(i64, i64)>, TransferError> {
    let plan = &transfer.plan;
    // Guards already checked the definition HEAD and every destination.
    if plan.kind == TransferKind::Aggregate {
        return Ok(vec![
            (plan.source_package_id, plan.source_revision_id);
            plan.targets.len()
        ]);
    }
    let revision = PgSources
        .get_revision(tx, plan.source_package_id, RevisionSelector::Latest)
        .await?
        .ok_or(TransferError::Conflict)?;
    let release = Release {
        actor: &plan.actor,
        revision: &revision,
    };
    let mut registered = Vec::with_capacity(plan.targets.len());
    let mut packages = HashMap::new();
    for (target, tree) in plan.targets.iter().zip(trees) {
        let tree = tree.ok_or(TransferError::InvalidInput)?;
        let package = match packages.entry(tree.target_project_id) {
            Entry::Occupied(entry) => *entry.get(),
            Entry::Vacant(entry) => {
                let target = Target {
                    repository_id: target.repository_id,
                    arch: target.arch.clone(),
                };
                let info = describe_target(tx, &target)
                    .await?
                    .ok_or(TransferError::Conflict)?;
                let written = release.register_package(tx, tree, info).await?;
                entry.insert(written);
                written
            }
        };
        registered.push(package);
    }
    Ok(registered)
}

struct Release<'a> {
    actor: &'a Login,
    revision: &'a SourceRevision,
}

impl Release<'_> {
    async fn register_package(
        &self,
        tx: &mut PgTransaction<'_>,
        tree: &PreparedTree,
        info: TargetInfo,
    ) -> Result<(i64, i64), TransferError> {
        let package_id = if let Some(id) = tree.expected_package_id {
            id
        } else {
            PgPackages
                .create(tx, info.project_id, &tree.target_package)
                .await
                .map_err(package_error)?
                .id
        };
        let previous_rev = if tree.expected_head_id.is_some() {
            PgSources
                .get_revision(tx, package_id, RevisionSelector::Latest)
                .await?
                .ok_or(TransferError::Conflict)?
                .rev
                .get()
        } else {
            0
        };
        let entries: Vec<_> = tree.files.iter().map(TreeEntry::from).collect();
        PgSources
            .put_tree(tx, package_id, &tree.target_srcmd5, &entries)
            .await?;
        let rev = Rev::new(previous_rev + 1);
        let revision = PgSources
            .insert_revision(
                tx,
                package_id,
                NewRevision {
                    rev,
                    vrev: self.revision.vrev.as_ref(),
                    srcmd5: &tree.target_srcmd5,
                    version: self.revision.version.as_deref(),
                    user_login: self.actor,
                    comment: None,
                    request_id: None,
                },
                None,
            )
            .await?;

        let (project, _, _) = info.prpa.into_parts();
        let mut event =
            SourceChangedV1::new(project, tree.target_package.clone(), SourceChange::Commit);
        event.rev = Some(rev);
        event.srcmd5 = Some(revision.srcmd5);
        events::append(
            tx,
            &NewEvent {
                kind: SourceChangedV1::TYPE,
                version: SourceChangedV1::VERSION as i16,
                payload: &serde_json::to_value(event)?,
            },
        )
        .await?;
        Ok((package_id, revision.id))
    }
}

fn package_error(error: PackageError) -> TransferError {
    match error {
        PackageError::NotFound | PackageError::PackageExists => TransferError::Conflict,
        error => error.into(),
    }
}
