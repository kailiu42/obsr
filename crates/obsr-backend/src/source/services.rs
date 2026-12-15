use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use futures_util::stream;
use obsr_db::pool::Db;
use obsr_db::source::project_services::{
    NewProjectService, PgProjectServices, ProjectServiceRepository, ProjectServiceRevision,
};
use obsr_db::source::revisions::{
    PgSources, PseudoEntry, RevisionSelector, SourceRepository, TreeEntry,
};
use obsr_db::source::services::{self, RunSelector, RunState, ServiceRun};
use obsr_db::wakeup::{PgWakeupBus, Subscription, Topic, Wakeup, WakeupBus};
use obsr_model::events::{EventPayload, SourceServiceChangedV1};
use obsr_model::service::{MAX_SERVICE_BYTES, ServiceMark, ServiceMode, ServicePlan};
use obsr_model::types::{FileName, Md5, PackageName, ProjectName, Rev, SrcMd5};
use obsr_model::xml::{Services, services as service_xml};
use obsr_storage_client::v1::{CommitEntry, ExpandServiceState, ServicePlanPreview, ServiceTarget};
use obsr_storage_client::{ClientError, StorageClient};
use tokio::sync::OnceCell;

use super::{BlobRead, ServiceAccess, SourceErrorKind, SourceServiceError, listing, metadata};

pub(super) const PROJECT_SERVICE_FILE: &str = "_service";
const WAIT_POLL_INTERVAL: Duration = Duration::from_secs(1);

#[derive(Debug, Clone, Default)]
pub(super) struct WaitBus(Arc<OnceCell<PgWakeupBus>>);

pub(super) async fn project_definition(
    db: &Db,
    project: &ProjectName,
    rev: Option<Rev>,
) -> Result<Option<ProjectServiceRevision>, SourceServiceError> {
    let mut conn = db.pool().acquire().await?;
    let project = metadata::project(&mut conn, project).await?;
    Ok(PgProjectServices.get(&mut conn, project.id, rev).await?)
}

pub(super) async fn put_project_definition(
    db: &Db,
    project: &ProjectName,
    definition: NewProjectService<'_>,
) -> Result<ProjectServiceRevision, SourceServiceError> {
    let mut tx = db.pool().begin().await?;
    let project = metadata::project(&mut tx, project).await?;
    let revision = PgProjectServices
        .commit(&mut tx, project.id, definition)
        .await?;
    tx.commit().await?;
    Ok(revision)
}

pub(super) async fn discover(
    storage: &StorageClient,
    project: &ProjectName,
    package: &PackageName,
    access: &dyn ServiceAccess,
) -> Result<ServicePlanPreview, SourceServiceError> {
    let preview = storage
        .discover_services(project, package)
        .await
        .map_err(command_error)?;
    authorize(&preview.authorization, access).await?;
    Ok(preview)
}

pub(super) async fn authorize(
    dependencies: &[ServiceTarget],
    access: &dyn ServiceAccess,
) -> Result<(), SourceServiceError> {
    for target in dependencies {
        access
            .check(&target.project, target.package.as_ref())
            .await?;
    }
    Ok(())
}

pub(super) fn command_error(error: ClientError) -> SourceServiceError {
    let mut error = SourceServiceError::from(error);
    // Discovery can fail before its dependency authorization objects are returned.
    if error.code == "invalid_service_plan" {
        error.summary = "invalid source service configuration".to_owned();
    }
    error
}

pub(super) fn conflict() -> SourceServiceError {
    SourceServiceError::new(
        SourceErrorKind::Conflict,
        "source_service_stale",
        "source revision or service inputs changed",
    )
}

pub(super) fn no_service() -> SourceServiceError {
    SourceServiceError::new(
        SourceErrorKind::NotFound,
        "no_source_service",
        "no source service defined",
    )
}

pub(super) fn failure(reason: Option<&str>) -> SourceServiceError {
    // These values are the persisted public codes, never runner output or parameters.
    let summary = match reason {
        Some("infrastructure") => "source service infrastructure failed",
        Some("invalid_input") => "invalid source service input",
        Some("policy") => "source service policy rejected the run",
        Some("verification") => "source service verification failed",
        Some("limit") => "source service resource limit exceeded",
        Some("lease_expired") => "source service lease expired",
        _ => "source service failed",
    };
    SourceServiceError::new(
        SourceErrorKind::BadRequest,
        "source_service_failed",
        summary,
    )
}

pub(super) fn in_progress() -> SourceServiceError {
    SourceServiceError::new(
        SourceErrorKind::BadRequest,
        "source_service_running",
        "service in progress",
    )
}

pub(super) fn blocked(
    state: ExpandServiceState,
    reason: Option<&str>,
) -> Option<SourceServiceError> {
    match state {
        ExpandServiceState::Pending | ExpandServiceState::Running => Some(in_progress()),
        ExpandServiceState::Succeeded => None,
        ExpandServiceState::Failed => Some(failure(reason)),
    }
}

pub(super) fn marker(files: &[TreeEntry], kind: PseudoEntry) -> Option<&Md5> {
    files.iter().find_map(|entry| match entry {
        TreeEntry::Pseudo { kind: found, md5 } if *found == kind => Some(md5),
        _ => None,
    })
}

pub(super) async fn wait(
    db: &Db,
    bus: &WaitBus,
    project: &ProjectName,
    package: &PackageName,
) -> Result<(), SourceServiceError> {
    let Some(run) = head_run(db, project, package).await? else {
        return Ok(());
    };
    if let Some(result) = terminal(&run) {
        return result;
    }
    let mut subscription = match bus.0.get_or_try_init(|| PgWakeupBus::connect(db)).await {
        Ok(bus) => Some(bus.subscribe(&[Topic::Events]).await?),
        Err(error) => {
            tracing::warn!(%error, "source service wait is using polling");
            None
        }
    };

    loop {
        // Subscribe then reread to catch a completion between the first read
        // and LISTEN. Never select HEAD again as a newer run could replace it.
        let current = read_pinned_run(db, project, package, run.package_id, &run.mark).await?;
        if let Some(result) = terminal(&current) {
            return result;
        }
        let Some(receiver) = &mut subscription else {
            tokio::time::sleep(WAIT_POLL_INTERVAL).await;
            continue;
        };
        tokio::select! {
            () = tokio::time::sleep(WAIT_POLL_INTERVAL) => {}
            alive = wait_hint(receiver) => {
                if !alive {
                    subscription = None;
                }
            }
        }
    }
}

async fn wait_hint(receiver: &mut impl Subscription) -> bool {
    while let Some(wakeup) = receiver.recv().await {
        match wakeup {
            Wakeup::Resync => return true,
            Wakeup::Hint { hint, .. } if hint == SourceServiceChangedV1::TYPE => return true,
            Wakeup::Hint { .. } => {}
        }
    }
    false
}

fn terminal(run: &ServiceRun) -> Option<Result<(), SourceServiceError>> {
    match run.state {
        RunState::Pending | RunState::Running => None,
        RunState::Succeeded => Some(Ok(())),
        RunState::Failed => Some(Err(failure(run.error.as_deref()))),
    }
}

pub(super) async fn head_run(
    db: &Db,
    project: &ProjectName,
    package: &PackageName,
) -> Result<Option<ServiceRun>, SourceServiceError> {
    let mut tx = db
        .pool()
        .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .await?;
    let project = metadata::project(&mut tx, project).await?;
    if package.as_str() == listing::PROJECT_PACKAGE {
        return Ok(None);
    }
    let package = metadata::package(&mut tx, project.id, package).await?;
    let run = match PgSources
        .get_revision(&mut tx, package.id, RevisionSelector::Latest)
        .await?
    {
        Some(head) => services::get(&mut tx, RunSelector::Revision(package.id, head.rev)).await?,
        None => None,
    };
    tx.commit().await?;
    Ok(run)
}

async fn read_pinned_run(
    db: &Db,
    project: &ProjectName,
    package: &PackageName,
    package_id: i64,
    mark: &ServiceMark,
) -> Result<ServiceRun, SourceServiceError> {
    let mut tx = db
        .pool()
        .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .await?;
    let project = metadata::project(&mut tx, project).await?;
    if metadata::package(&mut tx, project.id, package).await?.id != package_id {
        return Err(conflict());
    }
    let current = services::get(&mut tx, RunSelector::Mark(package_id, mark))
        .await?
        .ok_or_else(conflict)?;
    tx.commit().await?;
    Ok(current)
}

pub(super) async fn merge_files(
    db: &Db,
    storage: &StorageClient,
    project: &ProjectName,
    package: &PackageName,
    run: &ServiceRun,
) -> Result<Vec<CommitEntry>, SourceServiceError> {
    let (result, original) = {
        let mut conn = db.pool().acquire().await?;
        if PgSources
            .get_upload(&mut conn, run.package_id)
            .await?
            .is_some()
        {
            return Err(SourceServiceError::new(
                SourceErrorKind::Conflict,
                "upload_pending",
                "an upload revision is pending",
            ));
        }
        let result = PgSources
            .get_tree(&mut conn, run.package_id, &SrcMd5::from(run.mark.0.clone()))
            .await?
            .ok_or_else(|| SourceServiceError::internal("service result tree is missing"))?;
        if marker(&result, PseudoEntry::LService).map(Md5::as_str) != Some(run.srcmd5.as_str()) {
            return Err(SourceServiceError::internal(
                "service result does not reference its original tree",
            ));
        }
        let original = PgSources
            .get_tree(&mut conn, run.package_id, &run.srcmd5)
            .await?
            .ok_or_else(|| SourceServiceError::internal("original service tree is missing"))?;
        (result, original)
    };

    let entries = merge_names(&result)?;
    let mut commit = Vec::with_capacity(entries.len() + 1);
    for (to, entry) in entries {
        let TreeEntry::File {
            name,
            md5,
            sha256,
            size,
        } = entry
        else {
            unreachable!("merge names only selects regular files");
        };
        if *name != to {
            let response = storage
                .get_source_blob(project, package, md5, name, None)
                .await?;
            let uploaded = storage
                .put_source_blob(project, package, &to, response.bytes_stream(), Some(sha256))
                .await?;
            if uploaded.md5 != *md5 || uploaded.sha256 != *sha256 || uploaded.size != *size {
                return Err(SourceServiceError::internal(
                    "copied service output does not match its manifest",
                ));
            }
        }
        commit.push(CommitEntry {
            name: to,
            md5: md5.clone(),
            hash: None,
        });
    }
    if let Some(TreeEntry::File { name, md5, .. }) = original
        .iter()
        .find(|entry| entry.name() == PROJECT_SERVICE_FILE)
    {
        let bytes = listing::read_blob(
            storage,
            project,
            package,
            BlobRead {
                name,
                md5,
                max_len: MAX_SERVICE_BYTES as u64,
            },
        )
        .await?
        .ok_or_else(|| SourceServiceError::internal("original service definition is missing"))?;
        if let Some(xml) = buildtime_definition(&bytes)? {
            let body = stream::once(async { Ok::<_, std::io::Error>(Bytes::from(xml)) });
            let uploaded = storage
                .put_source_blob(project, package, name, body, None)
                .await?;
            commit.push(CommitEntry {
                name: name.clone(),
                md5: uploaded.md5,
                hash: None,
            });
        }
    }
    Ok(commit)
}

fn merge_names(files: &[TreeEntry]) -> Result<BTreeMap<FileName, &TreeEntry>, SourceServiceError> {
    let mut merged = files
        .iter()
        .filter_map(|entry| match entry {
            TreeEntry::File { name, .. }
                if name.as_str() != PROJECT_SERVICE_FILE
                    && !name.as_str().starts_with("_service:") =>
            {
                Some((name.clone(), entry))
            }
            _ => None,
        })
        .collect::<BTreeMap<_, _>>();
    // PgSources returns files in byte order, which is also upstream's collision
    // precedence: the last full generated name wins after stripping prefixes.
    for entry in files {
        let Some((_, target)) = entry
            .name()
            .strip_prefix("_service:")
            .and_then(|name| name.rsplit_once(':'))
        else {
            continue;
        };
        if target == "_link" {
            return Err(SourceServiceError::new(
                SourceErrorKind::BadRequest,
                "service_creates_link",
                "cannot create a link from a service",
            ));
        }
        if target != PROJECT_SERVICE_FILE {
            merged.insert(
                FileName::try_from(target).map_err(SourceServiceError::internal)?,
                entry,
            );
        }
    }
    Ok(merged)
}

fn buildtime_definition(bytes: &[u8]) -> Result<Option<String>, SourceServiceError> {
    let mut steps = Services::parse(bytes)
        .map_err(SourceServiceError::internal)?
        .into_plan()
        .into_steps();
    steps.retain(|step| step.mode == ServiceMode::BuildTime);
    if steps.is_empty() {
        return Ok(None);
    }
    let plan = ServicePlan::new(steps).map_err(SourceServiceError::internal)?;
    service_xml::to_xml(&plan)
        .map(Some)
        .map_err(SourceServiceError::internal)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merge_rejects_generating_a_link_even_with_chained_prefixes() {
        let tree = [TreeEntry::File {
            name: "_service:set_version:extract_file:_link"
                .parse()
                .expect("file name"),
            md5: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".parse().expect("MD5"),
            sha256: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                .parse()
                .expect("SHA-256"),
            size: 40,
        }];
        let error = merge_names(&tree).expect_err("a generated link is not mergeable");
        assert_eq!(error.code, "service_creates_link");
    }
}
