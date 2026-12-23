use std::collections::{BTreeMap, HashMap};
use std::future::Future;

use md5::{Digest as _, Md5 as Md5Hasher};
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
    ScmSyncIssue, ScmSyncIssueCode, ScmSyncIssueError, list_sync_issues, replace_sync_issues,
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
    let (config, mut issues, mut desired) = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let parsed = plan::parse_project(input.files, max_packages)?;
        let desired = parsed
            .packages
            .into_iter()
            .map(|(name, package)| {
                let ready = package.meta.map(|meta| ReadyPackage {
                    meta,
                    link: package.link.map(ReadyLink::new),
                    info: package.info,
                });
                (name, ready)
            })
            .collect();
        Ok((parsed.config, parsed.issues, desired))
    })
    .await
    .map_err(storage)?
    .map_err(reject)?;
    let actor = package_meta::sync_actor();
    let mut retries = DEADLOCK_RETRIES;
    loop {
        let staged_issue_count = issues.len();
        match apply(
            state,
            active,
            &input.commit,
            &actor,
            &desired,
            &config,
            &mut issues,
        )
        .await
        {
            Ok(ApplyOutcome::Finished) => return Ok(()),
            Ok(ApplyOutcome::Stage(names)) => {
                stage_missing_links(&mut desired, names, &mut issues, |name, data| {
                    stage_link(state, name, data)
                })
                .await
                .map_err(TxError::into_api)?;
            }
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
    link: Option<ReadyLink>,
    info: Option<String>,
}

struct ReadyLink {
    md5: Md5,
    stage: LinkStage,
}

impl ReadyLink {
    fn new(data: Vec<u8>) -> Self {
        Self {
            md5: Md5::try_from(lower_hex(&Md5Hasher::digest(&data)))
                .expect("16 digest bytes form an MD5"),
            stage: LinkStage::Pending(data),
        }
    }
}

enum LinkStage {
    Pending(Vec<u8>),
    Stored(TreeEntry),
}

async fn stage_missing_links<F>(
    desired: &mut BTreeMap<PackageName, Option<ReadyPackage>>,
    names: Vec<PackageName>,
    issues: &mut Vec<ScmSyncIssue>,
    mut write: impl FnMut(&PackageName, Vec<u8>) -> F,
) -> Result<(), TxError>
where
    F: Future<Output = Result<TreeEntry, ApiError>>,
{
    for name in names {
        let package = desired.get_mut(&name).expect("candidate is in the input");
        let link = package
            .as_mut()
            .and_then(|package| package.link.as_mut())
            .expect("candidate has a link");
        let LinkStage::Pending(data) = &mut link.stage else {
            unreachable!("only pending links are staging candidates");
        };
        match write(&name, std::mem::take(data)).await {
            Ok(entry) => link.stage = LinkStage::Stored(entry),
            Err(_) => {
                issue(issues, &name, ScmSyncIssueCode::Storage)?;
                // Keep the name to prevent deletion, but don't apply any part of the package.
                *package = None;
            }
        }
    }
    Ok(())
}

fn stage_link<'a>(
    state: &'a SrcstoreState,
    package: &PackageName,
    data: Vec<u8>,
) -> impl Future<Output = Result<TreeEntry, ApiError>> + use<'a> {
    let dir = package_dir(package);
    async move {
        let dir = dir?;
        let name = FileName::try_from("_link").expect("valid link filename");
        let mut writer = state.volume().writer().await.map_err(store_error)?;
        writer.write_bytes(data.into()).await.map_err(store_error)?;
        let info = writer.info();
        writer
            .commit_content_addressed(&dir, name.as_str())
            .await
            .map_err(store_error)?;
        Ok(TreeEntry::File {
            name,
            md5: Md5::try_from(lower_hex(&info.md5)).expect("16 digest bytes form an MD5"),
            sha256: Sha256::try_from(lower_hex(&info.sha256))
                .expect("32 digest bytes form a SHA-256"),
            size: info.size,
        })
    }
}

enum ApplyOutcome {
    Finished,
    Stage(Vec<PackageName>),
}

async fn apply(
    state: &SrcstoreState,
    active: &ActiveScmClaim,
    commit: &CommitSha,
    actor: &Login,
    desired: &BTreeMap<PackageName, Option<ReadyPackage>>,
    config: &ConfigPlan,
    issues: &mut Vec<ScmSyncIssue>,
) -> Result<ApplyOutcome, TxError> {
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

    let changes = changes(&projected, desired);
    let needed = pending_links(&changes);
    if !needed.is_empty() {
        // Release the project lock before writing. Recompute against fresh HEADs
        // after staging; a different link may need writing by then.
        tx.rollback().await?;
        return Ok(ApplyOutcome::Stage(needed));
    }

    for (name, change) in changes {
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
    // Reuse the diagnostics as an edge trigger: don't spin on persistent failures.
    let retry = has_storage_issue(issues)
        && !has_storage_issue(
            &list_sync_issues(&mut tx, active.claim.id)
                .await
                .map_err(issue_error)?,
        );
    // Lock the claim only after applying the packages, so renewal can proceed meanwhile.
    replace_sync_issues(&mut tx, &active.claim, issues)
        .await
        .map_err(issue_error)?;
    queue::finish(&mut tx, &active.claim, commit).await?;
    if retry {
        scm::request_sync(&mut tx, project_id, None).await?;
    }
    tx.commit().await?;
    Ok(ApplyOutcome::Finished)
}

fn has_storage_issue(issues: &[ScmSyncIssue]) -> bool {
    issues
        .iter()
        .any(|issue| issue.code() == ScmSyncIssueCode::Storage)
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
        link: Option<&'a ReadyLink>,
        request_update: bool,
    },
}

fn pending_links(changes: &BTreeMap<&PackageName, Change<'_>>) -> Vec<PackageName> {
    changes
        .iter()
        .filter_map(|(&name, change)| match change {
            Change::Write(Mutation::Replace {
                link: Some(link), ..
            }) if matches!(link.stage, LinkStage::Pending(_)) => Some(name.clone()),
            _ => None,
        })
        .collect()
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
        let link = incoming
            .link
            .as_ref()
            .filter(|link| head.and_then(|head| head.link_md5.as_ref()) != Some(&link.md5));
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
                    let LinkStage::Stored(entry) = &link.stage else {
                        unreachable!("all links needed by mutations have been staged");
                    };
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
                    register_link(tx, &target, id, head.as_ref(), entry, Some("update _link"))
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
    use obsr_db::source::scm::projection::PackageHead;
    use obsr_model::scm::ScmUrl;
    use obsr_model::types::Rev;
    use proptest::prelude::*;

    fn name(value: &str) -> PackageName {
        value.parse().expect("valid fixture package name")
    }

    fn head(link_md5: Option<Md5>, comment: Option<String>) -> PackageHead {
        PackageHead {
            rev: Rev::new(1),
            srcmd5: "0123456789abcdef0123456789abcdef"
                .parse()
                .expect("valid fixture tree digest"),
            comment,
            link_md5,
        }
    }

    fn package(id: i64, name: PackageName, locked: bool) -> ProjectPackage {
        ProjectPackage {
            id,
            name,
            meta: PackageMetaSpec::default(),
            locked,
            head: None,
        }
    }

    fn link(value: u8) -> ReadyLink {
        ReadyLink::new(format!("<link package=\"target-{value}\"/>").into_bytes())
    }

    fn linked_package(value: u8) -> Option<ReadyPackage> {
        Some(ReadyPackage {
            meta: PackageMetaSpec::default(),
            link: Some(link(value)),
            info: None,
        })
    }

    #[tokio::test]
    async fn stages_only_needed_links_across_rechecks_and_isolates_writer_failure() {
        let (a, b, c, d) = (name("a"), name("b"), name("c"), name("d"));
        let mut projected = ProjectPackages {
            live: vec![
                ProjectPackage {
                    head: Some(head(Some(link(0).md5), None)),
                    ..package(1, a.clone(), false)
                },
                ProjectPackage {
                    head: Some(head(Some(link(0).md5), None)),
                    ..package(2, b.clone(), false)
                },
                ProjectPackage {
                    head: Some(head(Some(link(0).md5), None)),
                    ..package(3, c.clone(), true)
                },
            ],
            archived: vec![ProjectPackage {
                head: Some(head(Some(link(0).md5), None)),
                ..package(4, d.clone(), false)
            }],
        };
        let mut desired = BTreeMap::from([
            (a.clone(), linked_package(0)),
            (b.clone(), linked_package(0)),
            (c.clone(), linked_package(1)),
            (d.clone(), linked_package(0)),
        ]);
        let mut writes = Vec::new();
        let mut issues = Vec::new();
        let mut writer = |name: &PackageName, data: Vec<u8>| {
            writes.push(name.clone());
            let fail = name.as_str() == "a";
            async move {
                if fail {
                    return Err(storage("fixture disk write failure"));
                }
                Ok(TreeEntry::File {
                    name: "_link".parse().expect("valid link filename"),
                    md5: Md5::try_from(lower_hex(&Md5Hasher::digest(&data))).expect("valid MD5"),
                    sha256: Sha256::try_from(lower_hex(&sha2::Sha256::digest(&data)))
                        .expect("valid SHA-256"),
                    size: data.len() as u64,
                })
            }
        };

        let needed = pending_links(&changes(&projected, &desired));
        assert!(
            needed.is_empty(),
            "no writer call for unchanged or locked links"
        );
        stage_missing_links(&mut desired, needed, &mut issues, &mut writer)
            .await
            .expect("skip unchanged and locked links");

        desired.insert(b.clone(), linked_package(1));
        let needed = pending_links(&changes(&projected, &desired));
        assert_eq!(needed, std::slice::from_ref(&b));
        stage_missing_links(&mut desired, needed, &mut issues, &mut writer)
            .await
            .expect("stage the single changed link");

        // During staging, a concurrent mutation changes a's HEAD and archives b.
        projected.live[0].head = Some(head(Some(link(2).md5), None));
        projected.archived.push(projected.live.remove(1));
        let needed = pending_links(&changes(&projected, &desired));
        stage_missing_links(&mut desired, needed, &mut issues, &mut writer)
            .await
            .expect("record a failed write without dropping its package name");

        let final_changes = changes(&projected, &desired);
        assert!(pending_links(&final_changes).is_empty());
        assert!(!final_changes.contains_key(&a));
        assert!(matches!(
            final_changes.get(&b),
            Some(Change::Write(Mutation::Replace {
                previous: Previous::Archived(_),
                link: Some(ReadyLink {
                    stage: LinkStage::Stored(_),
                    ..
                }),
                ..
            }))
        ));
        assert!(matches!(final_changes.get(&c), Some(Change::Locked)));
        assert!(matches!(
            final_changes.get(&d),
            Some(Change::Write(Mutation::Replace {
                previous: Previous::Archived(_),
                link: None,
                ..
            }))
        ));
        assert_eq!(writes, [b, a.clone()]);
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].package_name(), a.as_str());
        assert_eq!(issues[0].code(), ScmSyncIssueCode::Storage);
    }

    fn incoming(kind: u8, title: bool, with_info: bool) -> ReadyPackage {
        let mut meta = PackageMetaSpec::default();
        if title {
            meta.fields.title = "title".into();
        }
        if kind == 3 {
            meta.scmsync = Some(ScmUrl::parse("https://example.test/src.git").expect("valid URL"));
        }
        ReadyPackage {
            meta,
            link: matches!(kind, 1 | 2).then(|| link(kind)),
            info: (kind == 3 && with_info).then(|| "ab12".to_owned()),
        }
    }

    proptest! {
        #[test]
        fn changes_preserve_locks_and_converge_after_project_and_child_sync(
            cases in prop::collection::vec(
                (0..3u8, any::<bool>(), 0..4u8, any::<bool>(), -2..4i8, any::<bool>(), any::<bool>()),
                1..16,
            )
        ) {
            let mut desired = BTreeMap::new();
            let mut old = ProjectPackages::default();
            for (i, (location, locked, old_kind, old_title, new_kind, new_title, with_info))
                in cases.into_iter().enumerate()
            {
                let name = name(&format!("package-{i}"));
                if location != 0 {
                    let old_state = incoming(old_kind, old_title, false);
                    let pkg = ProjectPackage {
                        meta: old_state.meta,
                        head: Some(head(
                            old_state.link.map(|link| link.md5),
                            Some("child sync [info=ffff]".to_owned()),
                        )),
                        ..package(i as i64, name.clone(), locked)
                    };
                    if location == 1 {
                        old.live.push(pkg);
                    } else {
                        old.archived.push(pkg);
                    }
                }
                // -2: removed from input; -1: present but invalid.
                if new_kind != -2 {
                    desired.insert(
                        name,
                        u8::try_from(new_kind).ok().map(|kind| incoming(kind, new_title, with_info)),
                    );
                }
            }
            let first = changes(&old, &desired);
            let mut applied = old.clone();
            for (name, change) in first {
                if old.live.iter().chain(&old.archived).any(|pkg| pkg.name == *name && pkg.locked) {
                    prop_assert!(matches!(change, Change::Locked), "{} must not be changed", name);
                }
                match change {
                    Change::Locked => {}
                    Change::Write(Mutation::Delete(id)) => {
                        let index = applied.live.iter().position(|pkg| pkg.id == id)
                            .expect("delete targets a live package");
                        applied.archived.push(applied.live.remove(index));
                    }
                    Change::Write(Mutation::Replace { previous, meta, link, request_update }) => {
                        let mut pkg = match previous {
                            Previous::Absent => package(-1, name.clone(), false),
                            Previous::Archived(old) => {
                                let index = applied.archived.iter().position(|pkg| pkg.id == old.id)
                                    .expect("restore targets an archived package");
                                applied.archived.remove(index)
                            }
                            Previous::Live(old) => {
                                let index = applied.live.iter().position(|pkg| pkg.id == old.id)
                                    .expect("replace targets a live package");
                                applied.live.remove(index)
                            }
                        };
                        if let Some(meta) = meta {
                            pkg.meta = meta.clone();
                        }
                        if let Some(link) = link {
                            pkg.head = Some(head(Some(link.md5.clone()), None));
                        }
                        if request_update {
                            let input = desired[name].as_ref().expect("replacement has input");
                            pkg.head = Some(head(
                                None,
                                input.info.as_ref().map(|info| format!("child sync [info={info}]")),
                            ));
                        }
                        applied.live.push(pkg);
                    }
                }
            }
            let second = changes(&applied, &desired);
            for (name, change) in second {
                prop_assert!(matches!(change, Change::Locked), "{} changed after settlement", name);
            }
        }
    }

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
