use std::slice;
use std::sync::{Arc, LazyLock};

use obsr_db::source::prjconf::{PgProjectConfigs, ProjectConfigError, ProjectConfigRepository};
use obsr_db::source::revisions::{
    PgSources, RevisionSelector, SourceError, SourceRepository, SourceRevision, TreeEntry,
};
use obsr_model::types::{Login, Rev, SrcMd5, VRev};
use obsr_storage_client::server::response::ApiError;
use obsr_storage_client::v1::collaboration::SourcePackage;
use sqlx::{PgConnection, PgTransaction};

use super::{TxError, storage};
use crate::commitinfo::{self, CommitInfo};
use crate::manifest::tree_digest;
use crate::srcstore::SrcstoreState;
use crate::srcstore::commit::{
    RevisionDraft, RevisionError, append_commit_event, insert_revision, linked_vrev_floor,
};

static AUTHOR: LazyLock<Login> = LazyLock::new(|| "_scmsync".parse().expect("valid SCM author"));

pub(super) struct Prepared {
    head: Option<SourceRevision>,
    srcmd5: SrcMd5,
    revision: Option<PreparedRevision>,
}

struct PreparedRevision {
    config_rev: Option<Rev>,
    info: CommitInfo,
    floor: Option<VRev>,
}

impl Prepared {
    /// Revalidates the inputs after taking the owning project and package locks.
    pub(super) async fn is_current(
        &self,
        tx: &mut PgTransaction<'_>,
        project_id: i64,
        locked_head: Option<&SourceRevision>,
    ) -> Result<bool, TxError> {
        if self.head.as_ref().map(|head| head.id) != locked_head.map(|head| head.id) {
            return Ok(false);
        }
        if let Some(revision) = &self.revision {
            let config = PgProjectConfigs
                .get(tx, project_id, None)
                .await
                .map_err(config_tx_error)?;
            return Ok(config.map(|row| row.rev) == revision.config_rev);
        }
        Ok(true)
    }

    pub(super) async fn register(
        &self,
        tx: &mut PgTransaction<'_>,
        target: &SourcePackage,
        package_id: i64,
        entries: &[TreeEntry],
        comment: Option<&str>,
    ) -> Result<(), TxError> {
        let Some(revision) = &self.revision else {
            return Ok(());
        };
        register(
            tx,
            target,
            package_id,
            entries,
            RevisionDraft {
                head: self.head.as_ref(),
                srcmd5: &self.srcmd5,
                version: revision.info.version.as_deref(),
                release: revision.info.release.as_deref(),
                floor: revision.floor.as_ref(),
                author: &AUTHOR,
                comment,
                request_id: None,
            },
        )
        .await
    }
}

pub(super) async fn prepare(
    state: &SrcstoreState,
    target: &SourcePackage,
    project_id: i64,
    package_id: i64,
    entries: &[TreeEntry],
    comment: Option<&str>,
) -> Result<Prepared, TxError> {
    let mut conn = state.db().pool().acquire().await?;
    let head = PgSources
        .get_revision(&mut conn, package_id, RevisionSelector::Latest)
        .await
        .map_err(source_tx_error)?;
    let srcmd5 = tree_digest(entries);
    if head
        .as_ref()
        .is_some_and(|head| head.srcmd5 == srcmd5 && head.comment.as_deref() == comment)
    {
        return Ok(Prepared {
            head,
            srcmd5,
            revision: None,
        });
    }
    let config = PgProjectConfigs
        .get(&mut conn, project_id, None)
        .await
        .map_err(config_tx_error)?;
    let linked = match &head {
        Some(head) => old_link_present(&mut conn, package_id, &head.srcmd5).await?,
        None => false,
    };
    drop(conn);
    let (config_rev, content) =
        config.map_or((None, None), |row| (Some(row.rev), Some(row.content)));
    let config = Arc::new(commitinfo::config(content).await.map_err(as_storage)?);
    let info = commitinfo::probe(state, &target.package, entries, &config)
        .await
        .map_err(as_storage)?;
    let floor = match (&head, linked) {
        (Some(head), true) => {
            linked_vrev_floor(state, &target.project, &target.package, &head.srcmd5).await
        }
        _ => None,
    };
    Ok(Prepared {
        head,
        srcmd5,
        revision: Some(PreparedRevision {
            config_rev,
            info,
            floor,
        }),
    })
}

async fn old_link_present(
    conn: &mut PgConnection,
    package_id: i64,
    srcmd5: &SrcMd5,
) -> Result<bool, TxError> {
    let tree = PgSources
        .get_tree(conn, package_id, srcmd5)
        .await
        .map_err(source_tx_error)?
        .ok_or_else(|| storage("SCM head tree is no longer available"))?;
    Ok(tree.iter().any(|entry| entry.name() == "_link"))
}

/// Registers a prepared project-generated link without reading blob contents.
pub(super) async fn register_link(
    tx: &mut PgTransaction<'_>,
    target: &SourcePackage,
    package_id: i64,
    head: Option<&SourceRevision>,
    entry: &TreeEntry,
    comment: Option<&str>,
) -> Result<(), TxError> {
    let entries = slice::from_ref(entry);
    register(
        tx,
        target,
        package_id,
        entries,
        RevisionDraft {
            head,
            srcmd5: &tree_digest(entries),
            // The ordinary commit probe yields this seed for a link.
            version: Some("unknown"),
            release: Some("0"),
            floor: None,
            author: &AUTHOR,
            comment,
            request_id: None,
        },
    )
    .await
}

async fn register(
    tx: &mut PgTransaction<'_>,
    target: &SourcePackage,
    package_id: i64,
    entries: &[TreeEntry],
    draft: RevisionDraft<'_>,
) -> Result<(), TxError> {
    PgSources
        .put_tree(tx, package_id, draft.srcmd5, entries)
        .await
        .map_err(source_tx_error)?;
    let revision = insert_revision(tx, package_id, draft)
        .await
        .map_err(revision_tx_error)?;
    append_commit_event(tx, &target.project, &target.package, &revision)
        .await
        .map_err(revision_tx_error)?;
    Ok(())
}

pub(super) fn source_tx_error(error: SourceError) -> TxError {
    match error {
        SourceError::Database(error) => error.into(),
        error => storage(error).into(),
    }
}

fn config_tx_error(error: ProjectConfigError) -> TxError {
    match error {
        ProjectConfigError::Database(error) => error.into(),
        error => storage(error).into(),
    }
}

fn revision_tx_error(error: RevisionError) -> TxError {
    match error {
        RevisionError::Api(error) => as_storage(error).into(),
        RevisionError::Source(error) => source_tx_error(error),
        RevisionError::Database(error) => error.into(),
    }
}

pub(super) fn as_storage(error: ApiError) -> ApiError {
    storage(error.into_parts().1.message)
}
