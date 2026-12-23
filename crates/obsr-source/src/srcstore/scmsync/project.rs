use std::collections::{BTreeMap, HashMap};

use obsr_db::error::is_retryable;
use obsr_db::source::meta::MetaError;
use obsr_db::source::meta_revisions::MetaRevisionError;
use obsr_db::source::packages::{PackageError, PackageMetaSpec, PackageRepository, PgPackages};
use obsr_db::source::prjconf::{
    NewProjectConfig, PgProjectConfigs, ProjectConfigError, ProjectConfigRepository,
};
use obsr_db::source::projects::ProjectError;
use obsr_db::source::revisions::{PgSources, RevisionSelector, SourceRepository, TreeEntry};
use obsr_db::source::scm;
use obsr_db::source::scm::issues::{
    ScmSyncIssue, ScmSyncIssueCode, ScmSyncIssueError, replace_sync_issues,
};
use obsr_db::source::scm::projection::{self, ProjectPackage, ProjectPackages};
use obsr_db::source::scm::queue::{self, ActiveScmClaim, ScmError};
use obsr_model::events::{ProjectChange, ProjectChangedV1, SourceChange, SourceChangedV1};
use obsr_model::scm::CommitSha;
use obsr_model::types::{FileName, Login, Md5, PackageName, ProjectName, Sha256};
use obsr_storage_client::server::response::ApiError;
use obsr_storage_client::v1::collaboration::SourcePackage;
use obsr_storage_client::v1::scmsync::ScmsyncProject;
use sqlx::{Acquire as _, PgTransaction};

use super::super::routes::{lower_hex, package_dir, store_error};
use super::super::state::SrcstoreState;
use super::commit::{register_link, source_tx_error};
use super::plan::{self, ConfigPlan};
use super::{TxError, lock_project, reject, storage};
use crate::package_meta::{self, AuditError};

const DEADLOCK_RETRIES: usize = 3;

/// Applies one project result, atomically publishing the successful packages and diagnostics.
pub(super) async fn finish(
    state: &SrcstoreState,
    active: &ActiveScmClaim,
    input: ScmsyncProject,
) -> Result<(), ApiError> {
    let max_packages = state.scmsync_limits().max_packages.get() as usize;
    let permit = crate::srcstore::cpu::acquire().await;
    let parsed = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        plan::parse_project(input.files, max_packages)
    })
    .await
    .map_err(storage)?
    .map_err(reject)?;
    let mut issues = parsed.issues;
    let mut desired = BTreeMap::new();
    for (name, package) in parsed.packages {
        let Some(meta) = package.meta else {
            desired.insert(name, None);
            continue;
        };
        let link = if let Some(link) = package.link {
            match stage_link(state, &name, link).await {
                Ok(link) => Some(link),
                Err(_) => {
                    issue(&mut issues, &name, ScmSyncIssueCode::Storage)
                        .map_err(TxError::into_api)?;
                    desired.insert(name, None);
                    continue;
                }
            }
        } else {
            None
        };
        desired.insert(
            name,
            Some(ReadyPackage {
                meta,
                link,
                info: package.info,
            }),
        );
    }

    let actor = package_meta::sync_actor();
    let staged_issue_count = issues.len();
    let mut retries = DEADLOCK_RETRIES;
    loop {
        match apply(
            state,
            active,
            &input.commit,
            &actor,
            &desired,
            &parsed.config,
            &mut issues,
        )
        .await
        {
            Ok(()) => return Ok(()),
            Err(error) if retries > 0 && error.is_deadlock() => {
                issues.truncate(staged_issue_count);
                retries -= 1;
            }
            Err(error) => return Err(error.into_api()),
        }
    }
}

struct ReadyPackage {
    meta: PackageMetaSpec,
    link: Option<TreeEntry>,
    info: Option<String>,
}

async fn stage_link(
    state: &SrcstoreState,
    package: &PackageName,
    data: Vec<u8>,
) -> Result<TreeEntry, ApiError> {
    let name = FileName::try_from("_link").expect("valid link filename");
    let mut writer = state.volume().writer().await.map_err(store_error)?;
    writer.write_bytes(data.into()).await.map_err(store_error)?;
    let info = writer.info();
    writer
        .commit_content_addressed(&package_dir(package)?, name.as_str())
        .await
        .map_err(store_error)?;
    Ok(TreeEntry::File {
        name,
        md5: Md5::try_from(lower_hex(&info.md5)).expect("16 digest bytes form an MD5"),
        sha256: Sha256::try_from(lower_hex(&info.sha256)).expect("32 digest bytes form a SHA-256"),
        size: info.size,
    })
}

async fn apply(
    state: &SrcstoreState,
    active: &ActiveScmClaim,
    commit: &CommitSha,
    actor: &Login,
    desired: &BTreeMap<PackageName, Option<ReadyPackage>>,
    config: &ConfigPlan,
    issues: &mut Vec<ScmSyncIssue>,
) -> Result<(), TxError> {
    let mut tx = state
        .db()
        .pool()
        .begin_with("BEGIN ISOLATION LEVEL READ COMMITTED")
        .await?;
    lock_project(&mut tx, active).await?;
    let project_id = active.claim.item.project_id;
    let projected = projection::load(&mut tx, project_id)
        .await
        .map_err(package_error)?;

    for (name, change) in changes(&projected, desired) {
        let Change::Write(mutation) = change else {
            issue(issues, name, ScmSyncIssueCode::PackageLocked)?;
            continue;
        };

        let mut savepoint = tx.begin().await?;
        let target = SourcePackage {
            project: active.project.clone(),
            package: name.clone(),
        };
        match mutation
            .apply(&mut savepoint, project_id, target, actor)
            .await
        {
            Ok(()) => savepoint.commit().await?,
            Err(error) if invalidates_transaction(&error) => return Err(error),
            Err(_) => {
                savepoint.rollback().await?;
                issue(issues, name, ScmSyncIssueCode::Storage)?;
            }
        }
    }

    apply_config(&mut tx, project_id, &active.project, actor, config).await?;
    // Lock the claim only after applying the packages, so renewal can proceed meanwhile.
    replace_sync_issues(&mut tx, &active.claim, issues)
        .await
        .map_err(issue_error)?;
    queue::finish(&mut tx, &active.claim, commit).await?;
    tx.commit().await?;
    Ok(())
}

#[derive(Clone, Copy)]
enum Previous<'a> {
    Absent,
    Archived(&'a ProjectPackage),
    Live(&'a ProjectPackage),
}

impl<'a> Previous<'a> {
    fn package(self) -> Option<&'a ProjectPackage> {
        match self {
            Self::Absent => None,
            Self::Archived(package) | Self::Live(package) => Some(package),
        }
    }
}

enum Change<'a> {
    Locked,
    Write(Mutation<'a>),
}

enum Mutation<'a> {
    Delete(i64),
    Replace {
        previous: Previous<'a>,
        meta: Option<&'a PackageMetaSpec>,
        link: Option<&'a TreeEntry>,
        request_update: bool,
    },
}

fn changes<'a>(
    projected: &'a ProjectPackages,
    desired: &'a BTreeMap<PackageName, Option<ReadyPackage>>,
) -> BTreeMap<&'a PackageName, Change<'a>> {
    let mut changes = BTreeMap::new();
    let mut previous = HashMap::with_capacity(
        desired
            .len()
            .min(projected.live.len() + projected.archived.len()),
    );
    for package in &projected.live {
        if desired.contains_key(&package.name) {
            previous.insert(&package.name, Previous::Live(package));
        } else if plan::managed_package(&package.name) {
            let change = if package.locked {
                Change::Locked
            } else {
                Change::Write(Mutation::Delete(package.id))
            };
            changes.insert(&package.name, change);
        }
    }
    for package in &projected.archived {
        if desired.contains_key(&package.name) {
            previous.insert(&package.name, Previous::Archived(package));
        }
    }
    for (name, incoming) in desired {
        let Some(incoming) = incoming else {
            continue;
        };
        let previous = previous.get(name).copied().unwrap_or(Previous::Absent);
        let current = previous.package();
        let head = current.and_then(|old| old.head.as_ref());
        let meta = match previous {
            Previous::Live(old) if same_meta(&old.meta, &incoming.meta) => None,
            _ => Some(&incoming.meta),
        };
        let link = incoming.link.as_ref().filter(|entry| {
            !head.is_some_and(|head| {
                matches!(entry, TreeEntry::File { md5, .. } if head.link_md5.as_ref() == Some(md5))
            })
        });
        let request_update = incoming.meta.scmsync.is_some()
            && (match previous {
                Previous::Live(old) => old.meta.scmsync != incoming.meta.scmsync,
                _ => true,
            } || incoming.info.as_deref().is_some_and(|info| {
                let comment = head
                    .and_then(|head| head.comment.as_deref())
                    .unwrap_or_default();
                plan::info_changed(comment, info)
            }));
        if meta.is_some() || link.is_some() || request_update {
            let change = if current.is_some_and(|package| package.locked) {
                Change::Locked
            } else {
                Change::Write(Mutation::Replace {
                    previous,
                    meta,
                    link,
                    request_update,
                })
            };
            changes.insert(name, change);
        }
    }
    changes
}

fn same_meta(current: &PackageMetaSpec, incoming: &PackageMetaSpec) -> bool {
    let old = &current.fields;
    let new = &incoming.fields;
    current.scmsync == incoming.scmsync
        && current.children == incoming.children
        && old.title == new.title
        && old.description == new.description
        && old.releasename == new.releasename
        && old.bcntsynctag == new.bcntsynctag
        && old.devel_package == new.devel_package
        && (incoming.scmsync.is_some() || old.url == new.url)
}

impl Mutation<'_> {
    async fn apply(
        self,
        tx: &mut PgTransaction<'_>,
        project_id: i64,
        target: SourcePackage,
        actor: &Login,
    ) -> Result<(), TxError> {
        match self {
            Self::Delete(id) => {
                let detached = PgPackages
                    .detach_devel_referrers(tx, id)
                    .await
                    .map_err(package_error)?;
                package_meta::record_detached(
                    tx,
                    detached,
                    "Development package removed by SCM synchronization",
                )
                .await
                .map_err(audit_error)?;
                PgPackages
                    .soft_delete(tx, id)
                    .await
                    .map_err(package_error)?;
                package_meta::append_event(
                    tx,
                    SourceChangedV1::new(target.project, target.package, SourceChange::Deleted),
                )
                .await
                .map_err(audit_error)
            }
            Self::Replace {
                previous,
                meta,
                link,
                request_update,
            } => {
                let id = match previous {
                    Previous::Absent => {
                        PgPackages
                            .create(tx, project_id, &target.package)
                            .await
                            .map_err(package_error)?
                            .id
                    }
                    Previous::Archived(old) => {
                        PgPackages
                            .undelete(tx, old.id)
                            .await
                            .map_err(package_error)?;
                        old.id
                    }
                    Previous::Live(old) => old.id,
                };
                if let Some(meta) = meta {
                    PgPackages
                        .replace_meta(tx, id, meta)
                        .await
                        .map_err(package_error)?;
                    package_meta::record_snapshot(
                        tx,
                        id,
                        &target.project,
                        &target.package,
                        meta,
                        actor,
                        None,
                    )
                    .await
                    .map_err(audit_error)?;
                    package_meta::append_event(
                        tx,
                        SourceChangedV1::new(
                            target.project.clone(),
                            target.package.clone(),
                            SourceChange::Meta,
                        ),
                    )
                    .await
                    .map_err(audit_error)?;
                }
                if let Some(link) = link {
                    if meta.is_none() {
                        PgPackages.lock(tx, id).await.map_err(package_error)?;
                    }
                    let head = if previous.package().is_some_and(|old| old.head.is_some()) {
                        PgSources
                            .get_revision(tx, id, RevisionSelector::Latest)
                            .await
                            .map_err(source_tx_error)?
                    } else {
                        None
                    };
                    register_link(tx, &target, id, head.as_ref(), link, Some("update _link"))
                        .await?;
                }
                if request_update
                    && scm::request_update(tx, project_id, Some(id)).await?
                    && meta.is_none()
                    && link.is_none()
                {
                    package_meta::append_event(
                        tx,
                        SourceChangedV1::new(target.project, target.package, SourceChange::Commit),
                    )
                    .await
                    .map_err(audit_error)?;
                }
                Ok(())
            }
        }
    }
}

async fn apply_config(
    tx: &mut PgTransaction<'_>,
    project_id: i64,
    project: &ProjectName,
    actor: &Login,
    config: &ConfigPlan,
) -> Result<(), TxError> {
    let content = match config {
        ConfigPlan::Preserve => return Ok(()),
        ConfigPlan::Delete => "",
        ConfigPlan::Set(content) => content,
    };
    let head = PgProjectConfigs
        .get(tx, project_id, None)
        .await
        .map_err(config_error)?;
    if head.as_ref().map_or("", |head| head.content.as_str()) == content {
        return Ok(());
    }
    PgProjectConfigs
        .commit(
            tx,
            project_id,
            NewProjectConfig {
                content,
                user_login: actor,
                comment: None,
                request_id: None,
            },
        )
        .await
        .map_err(config_error)?;
    package_meta::append_event(
        tx,
        ProjectChangedV1::new(project.clone(), ProjectChange::Config),
    )
    .await
    .map_err(audit_error)
}

fn issue(
    issues: &mut Vec<ScmSyncIssue>,
    name: &PackageName,
    code: ScmSyncIssueCode,
) -> Result<(), TxError> {
    issues.push(ScmSyncIssue::new(name.as_str(), code).map_err(issue_error)?);
    Ok(())
}

fn invalidates_transaction(error: &TxError) -> bool {
    let TxError::Database(error) = error else {
        return false;
    };
    if let Some(db) = error.as_database_error() {
        return is_retryable(error)
            || db.code().is_some_and(|code| {
                code.starts_with("08") || matches!(code.as_ref(), "57P01" | "57P02" | "57P03")
            });
    }
    // Driver and connection errors cannot be isolated inside a savepoint.
    true
}

fn package_error(error: PackageError) -> TxError {
    match error {
        PackageError::Database(error)
        | PackageError::Meta(MetaError::Database(error))
        | PackageError::Scm(ScmError::Database(error)) => error.into(),
        error => storage(error).into(),
    }
}

fn config_error(error: ProjectConfigError) -> TxError {
    match error {
        ProjectConfigError::Database(error) => error.into(),
        error => storage(error).into(),
    }
}

fn issue_error(error: ScmSyncIssueError) -> TxError {
    match error {
        ScmSyncIssueError::Claim(error) => error.into(),
        ScmSyncIssueError::Database(error) => error.into(),
        error => storage(error).into(),
    }
}

fn audit_error(error: AuditError) -> TxError {
    match error {
        AuditError::Package(error) => package_error(error),
        AuditError::Database(error)
        | AuditError::History(MetaRevisionError::Database(error))
        | AuditError::Project(ProjectError::Database(error)) => error.into(),
        error => storage(error).into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use obsr_model::scm::ScmUrl;

    #[test]
    fn homepage_alone_does_not_change_git_managed_metadata() {
        let mut stored = PackageMetaSpec::default();
        stored.fields.url = Some("https://example.test/old-homepage".into());
        let mut incoming = PackageMetaSpec::default();
        incoming.fields.url = Some("https://example.test/new-homepage".into());
        assert!(!same_meta(&stored, &incoming));

        let source = ScmUrl::parse("https://example.test/source.git").expect("valid Git URL");
        stored.scmsync = Some(source.clone());
        incoming.scmsync = Some(source);
        assert!(same_meta(&stored, &incoming));

        incoming.fields.description = "New description".into();
        assert!(!same_meta(&stored, &incoming));
    }
}
