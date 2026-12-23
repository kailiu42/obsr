use std::collections::{BTreeMap, HashSet};
use std::io;
use std::sync::Arc;

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use futures_util::TryStreamExt as _;
use md5::{Digest as _, Md5};
use obsr_db::events::{self, NewEvent};
use obsr_db::source::packages::{PackageRepository, PgPackages};
use obsr_db::source::prjconf::{PgProjectConfigs, ProjectConfigRepository};
use obsr_db::source::projects::{PgProjects, ProjectMetaSpec, ProjectRepository};
use obsr_db::source::revisions::{
    NewRevision, PgSources, PseudoEntry, RevisionSelector, SourceError, SourceRepository,
    SourceRevision, TreeEntry,
};
use obsr_db::source::services::{self, NewRun, RunSelector, RunState};
use obsr_filestore::StoreError;
use obsr_model::events::{EventPayload, SourceChange, SourceChangedV1};
use obsr_model::service::ServiceMark;
use obsr_model::types::{
    FileName, Login, PackageName, ProjectName, Rev, Sha256 as Fingerprint, SrcMd5, VRev,
};
use obsr_storage_client::server::auth::ServiceCaller;
use obsr_storage_client::server::response::ApiError;
use obsr_storage_client::v1::collaboration::{
    AggregateCandidate, MutationPreview, ReadObservation, SourceMutation, SourcePackage,
};
use obsr_storage_client::v1::{
    CommitCandidate, CommitCandidateKind, CommitEntry, CommitFiles, CommitLink, CommitPreview,
    CommitTarget, ExpandRequest, OBSR_SERVICE_PLAN, PackageCommitRequest as CommitRequest,
    PackageCommitResponse as CommitResponse, ServiceTarget,
};
use sha2::Sha256;
use sqlx::{PgConnection, PgTransaction};

use super::expand::{
    self, DraftExpansion, DraftView, PendingDraftExpansion, expand_service_draft, expand_tree,
    expand_unregistered_draft,
};
use super::multibuild;
use super::plan::{self, LockInputs, Scan};
use super::routes::{PackagePath, blob_path, invalid_path, lower_hex, store_error};
use super::state::{database_error, not_found};
use super::{SrcstoreState, authorization, snapshot};
use crate::commitinfo::{self, CommitInfo};
use crate::manifest::{mark_service_tree, tree_digest};
use crate::revision::next_vrev;

#[cfg(test)]
#[path = "commit_race_pg.rs"]
mod commit_race_pg;

pub(super) async fn commit(
    _caller: ServiceCaller,
    State(state): State<SrcstoreState>,
    path: PackagePath,
    headers: HeaderMap,
    request: Result<Json<CommitRequest>, JsonRejection>,
) -> Result<Json<CommitResponse>, ApiError> {
    let Path((project, package)) = path.map_err(invalid_path)?;
    let Json(request) = request.map_err(invalid_commit)?;
    let authorization = match headers.get(OBSR_SERVICE_PLAN) {
        None => Authorization::Local,
        Some(header) => Authorization::Checked(
            header
                .to_str()
                .ok()
                .and_then(|s| s.parse().ok())
                .ok_or_else(|| bad_request("invalid_commit", "invalid service plan fingerprint"))?,
        ),
    };
    let change = Commit {
        state: &state,
        project: &project,
        package: &package,
        request,
        authorization,
    };
    change.run().await.map(Json)
}

fn invalid_commit(error: JsonRejection) -> ApiError {
    ApiError::new(
        error.status(),
        "invalid_commit",
        "invalid source commit document",
    )
}

pub(super) async fn preview(
    _caller: ServiceCaller,
    State(state): State<SrcstoreState>,
    path: PackagePath,
    request: Result<Json<CommitRequest>, JsonRejection>,
) -> Result<Json<CommitPreview>, ApiError> {
    let Path((project, package)) = path.map_err(invalid_path)?;
    let Json(request) = request.map_err(invalid_commit)?;
    let change = Commit {
        state: &state,
        project: &project,
        package: &package,
        request,
        authorization: Authorization::Preview,
    };
    let listed = change.validate()?;
    let mut conn = state.db().pool().acquire().await.map_err(database_error)?;
    let (project_id, package_id) = change.target(&mut conn).await?;
    let mut approval = Approval::default();
    let result = change
        .draft(project_id, package_id, listed, conn, &mut approval)
        .await;
    Ok(Json(match result {
        Ok(Err(CommitResponse::Missing { entries })) => CommitPreview::Missing {
            entries,
            observations: if approval.validation_used_expansion {
                approval.take_observations()
            } else {
                Vec::new()
            },
        },
        Ok(Err(_)) => unreachable!("draft only negotiates missing files"),
        Ok(Ok(draft)) => {
            let fingerprint = change.fingerprint(project_id, package_id, &draft, &approval)?;
            let observations = approval.take_observations();
            CommitPreview::Ready {
                package_id,
                authorization: approval.authorization,
                observations,
                candidates: approval.candidates,
                fingerprint,
            }
        }
        Err(error) => {
            let (status, error) = error.into_parts();
            let observations = approval.take_observations();
            CommitPreview::Blocked {
                authorization: approval.authorization,
                observations,
                http_status: status.as_u16(),
                error,
            }
        }
    }))
}

enum Authorization {
    Local,
    Preview,
    Checked(Fingerprint),
}

struct Commit<'a> {
    state: &'a SrcstoreState,
    project: &'a ProjectName,
    package: &'a PackageName,
    request: CommitRequest,
    authorization: Authorization,
}

struct Seed {
    info: CommitInfo,
    has_link: bool,
    service: Option<Arc<ServiceSeed>>,
    expanded: Option<DraftExpansion>,
}

struct ServiceSeed {
    scan: Scan,
    active: bool,
    controls: [Option<TreeEntry>; 2],
    linked: Option<LinkedInput>,
}

enum ServicePreparation {
    Guard,
    Revision(Option<Rev>),
}

struct LinkedInput {
    previous: Option<Rev>,
    mark: ServiceMark,
    digest: SrcMd5,
    expanded: Option<SrcMd5>,
}

struct Snapshot {
    old: Vec<TreeEntry>,
    staged: Vec<TreeEntry>,
    config: Option<String>,
    config_rev: Option<Rev>,
}

struct Draft {
    head: Option<(Rev, SrcMd5)>,
    head_is_link: bool,
    upload: Option<SrcMd5>,
    head_bound: bool,
    entries: Vec<TreeEntry>,
    prepared: Option<Prepared>,
    expansion: Option<Expansion>,
    guard: Option<Arc<ServiceSeed>>,
    config_rev: Option<Rev>,
    approval: Option<Approval>,
}

#[derive(Default)]
struct Approval {
    guards: snapshot::Guards,
    candidates: Vec<CommitCandidate>,
    expansions: Vec<(CommitCandidateKind, PendingDraftExpansion)>,
    authorization: Vec<ServiceTarget>,
    service_observations: Vec<ReadObservation>,
    validation_used_expansion: bool,
}

impl Approval {
    fn take_observations(&mut self) -> Vec<ReadObservation> {
        let mut observations = Vec::new();
        self.guards.read_observations(&mut observations);
        observations.append(&mut self.service_observations);
        observations
    }

    fn note_services(&mut self, scan: &Scan) {
        for target in scan.authorization() {
            if !self.authorization.contains(target) {
                self.authorization.push(target.clone());
            }
        }
        scan.read_observations(&mut self.service_observations);
    }

    fn locks(&self) -> LockInputs {
        LockInputs {
            project_ids: self.guards.project_ids().collect(),
            package_ids: self.guards.package_ids().collect(),
            missing_projects: self.guards.missing_projects().cloned().collect(),
            // Fence root metadata (even for a single-project commit) and missing package rows.
            exclusive_project: true,
        }
    }
}

// A broken link was still attempted: its replacement is allowed without a floor.
struct Expansion {
    floor: Option<VRev>,
    entries: Vec<TreeEntry>,
}

struct Prepared {
    staged: Option<(Seed, Vec<TreeEntry>)>,
    current: Seed,
}

impl Prepared {
    fn first(&self) -> &Seed {
        self.staged.as_ref().map_or(&self.current, |(seed, _)| seed)
    }

    fn services(&self) -> impl Iterator<Item = &Arc<ServiceSeed>> {
        let current = self.current.service.as_ref();
        self.staged
            .as_ref()
            .and_then(|(seed, _)| seed.service.as_ref())
            .filter(|staged| current.is_none_or(|current| !Arc::ptr_eq(staged, current)))
            .into_iter()
            .chain(current)
    }
}

const FINAL_ROUND: usize = 3;

#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    Write { floor: Option<VRev> },
    Stale(&'static str),
}

fn verdict(
    draft: &Draft,
    locked: Option<(Rev, &SrcMd5)>,
    upload: Option<&SrcMd5>,
    locked_is_link: bool,
) -> Verdict {
    if draft.upload.as_ref() != upload {
        return Verdict::Stale("upload changed");
    }
    if draft.head_bound && draft.rev() != locked.map(|(rev, _)| rev) {
        return Verdict::Stale("base revision changed");
    }
    if draft.first_has_link() {
        return Verdict::Write { floor: None };
    }
    if draft.digest() == locked.map(|(_, digest)| digest) {
        return Verdict::Write {
            floor: draft.expansion.as_ref().and_then(|e| e.floor.clone()),
        };
    }
    if locked_is_link {
        return Verdict::Stale("new link predecessor");
    }
    Verdict::Write { floor: None }
}

impl Draft {
    fn rev(&self) -> Option<Rev> {
        self.head.as_ref().map(|(rev, _)| *rev)
    }

    fn digest(&self) -> Option<&SrcMd5> {
        self.head.as_ref().map(|(_, digest)| digest)
    }

    fn first_has_link(&self) -> bool {
        self.prepared.as_ref().is_some_and(|p| p.first().has_link)
    }
}

fn has_link(tree: &[TreeEntry]) -> bool {
    tree.iter().any(|entry| entry.name() == "_link")
}

impl Commit<'_> {
    fn fingerprint(
        &self,
        project_id: i64,
        package_id: i64,
        draft: &Draft,
        approval: &Approval,
    ) -> Result<Fingerprint, ApiError> {
        struct DigestWriter<'a>(&'a mut Sha256);
        impl io::Write for DigestWriter<'_> {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                self.0.update(bytes);
                Ok(bytes.len())
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut hash = Sha256::new();
        serde_json::to_writer(
            DigestWriter(&mut hash),
            &(
                self.project,
                self.package,
                &self.request,
                project_id,
                package_id,
                &draft.head,
                &draft.upload,
                draft.config_rev,
                draft
                    .expansion
                    .as_ref()
                    .and_then(|expansion| expansion.floor.as_ref()),
                &approval.candidates,
            ),
        )
        .map_err(database_error)?;
        hash.update(approval.guards.fingerprint()?.as_str());
        if let Some(prepared) = &draft.prepared {
            for service in prepared.services() {
                hash.update(service.scan.fingerprint(Some(package_id), None)?.as_str());
            }
        }
        let staged = draft
            .prepared
            .as_ref()
            .and_then(|prepared| prepared.staged.as_ref());
        for entries in staged
            .into_iter()
            .map(|(_, entries)| entries)
            .chain([&draft.entries])
        {
            for entry in entries {
                // The service mark is assigned at apply and is not a candidate file.
                if let TreeEntry::File {
                    name,
                    md5,
                    sha256,
                    size,
                } = entry
                {
                    hash.update((name.as_str().len() as u64).to_be_bytes());
                    hash.update(name.as_str());
                    hash.update(md5.as_str());
                    hash.update(sha256.as_str());
                    hash.update(size.to_be_bytes());
                }
            }
            hash.update(0u64.to_be_bytes());
        }
        Ok(lower_hex(&hash.finalize()).try_into().expect("SHA-256 hex"))
    }

    fn validate(&self) -> Result<&[CommitEntry], ApiError> {
        if !matches!(self.authorization, Authorization::Local)
            && matches!(
                self.request.files,
                CommitFiles::RerunServices { .. } | CommitFiles::MergeServices { .. }
            )
        {
            return Err(bad_request(
                "invalid_commit",
                "expected an ordinary source commit",
            ));
        }
        let (listed, removed) = match &self.request.files {
            CommitFiles::Full(entries) => (entries.as_slice(), &[][..]),
            CommitFiles::Delta { put, delete } => (put.as_slice(), delete.as_slice()),
            CommitFiles::RerunServices { .. } | CommitFiles::MergeServices { .. } => {
                if self.request.target != CommitTarget::Revision
                    || self.request.validate
                    || self.request.expected_rev.is_none()
                {
                    return Err(bad_request(
                        "invalid_commit",
                        "source service commands require a numbered revision",
                    ));
                }
                let put = match &self.request.files {
                    CommitFiles::MergeServices { put, .. } => put.as_slice(),
                    _ => &[],
                };
                (put, &[][..])
            }
            CommitFiles::Upload | CommitFiles::DeleteUpload => {
                if self.request.target != CommitTarget::Revision || self.request.validate {
                    return Err(bad_request(
                        "invalid_commit",
                        "invalid upload revision operation",
                    ));
                }
                (&[][..], &[][..])
            }
        };
        validate_names(listed, removed)?;
        Ok(listed)
    }

    async fn target(&self, conn: &mut PgConnection) -> Result<(i64, i64), ApiError> {
        let project = PgProjects
            .get_by_name(conn, self.project)
            .await
            .map_err(database_error)?;
        let project = self.state.require_owner(project)?;
        let package_id = PgPackages
            .get_by_name(conn, project.id, self.package)
            .await
            .map_err(database_error)?
            .ok_or_else(|| not_found("package_not_found", "source package not found"))?
            .id;
        Ok((project.id, package_id))
    }

    async fn run(&self) -> Result<CommitResponse, ApiError> {
        let listed = self.validate()?;
        let pool = self.state.db().pool();
        let mut conn = pool.acquire().await.map_err(database_error)?;
        let (project_id, package_id) = self
            .target(&mut conn)
            .await
            .map_err(|err| self.checked_error(err))?;
        // Retry against the same package identity, even if its name is reused.
        let mut attempt = 1;
        loop {
            let mut approval = Approval::default();
            let mut draft = match self
                .draft(project_id, package_id, listed, conn, &mut approval)
                .await
                .map_err(|err| self.checked_error(err))?
            {
                Ok(draft) => draft,
                Err(_) if matches!(self.authorization, Authorization::Checked(_)) => {
                    return Err(stale_service_plan());
                }
                Err(missing) => return Ok(missing),
            };
            if let Authorization::Checked(expected) = &self.authorization {
                if self.fingerprint(project_id, package_id, &draft, &approval)? != *expected {
                    return Err(stale_service_plan());
                }
                draft.approval = Some(approval);
                return self
                    .apply(project_id, package_id, draft, attempt)
                    .await?
                    .ok_or_else(stale_service_plan);
            }
            if let Some(response) = self.apply(project_id, package_id, draft, attempt).await? {
                return Ok(response);
            }
            attempt += 1;
            conn = pool.acquire().await.map_err(database_error)?;
        }
    }

    fn checked_error(&self, error: ApiError) -> ApiError {
        if matches!(self.authorization, Authorization::Checked(_)) {
            let (status, body) = error.into_parts();
            if status.is_client_error() && status != StatusCode::MISDIRECTED_REQUEST {
                stale_service_plan()
            } else {
                ApiError::new(status, body.error, body.message)
            }
        } else {
            error
        }
    }

    async fn draft(
        &self,
        project_id: i64,
        package_id: i64,
        listed: &[CommitEntry],
        mut conn: sqlx::pool::PoolConnection<sqlx::Postgres>,
        approval: &mut Approval,
    ) -> Result<Result<Draft, CommitResponse>, ApiError> {
        // Read and hash blobs without holding a package row lock or a pool connection.
        // The previous tree is also used to validate an already-present file without a SHA.
        let revision = self.request.target == CommitTarget::Revision
            && !matches!(self.request.files, CommitFiles::DeleteUpload);
        let authorized = !matches!(self.authorization, Authorization::Local);
        if authorized {
            let id = snapshot::lookup_package_exact(
                &mut conn,
                self.project,
                self.package,
                &mut approval.guards,
            )
            .await?;
            if id != Some(package_id) {
                return Err(stale_service_plan());
            }
        }
        let (head, upload) = if listed.is_empty() && !revision && !authorized {
            (None, None)
        } else {
            let head = PgSources
                .get_revision(&mut conn, package_id, RevisionSelector::Latest)
                .await
                .map_err(source_error)?;
            // withvalidate trusts checked-in sources (including an expanded link), not the
            // upload tree. Otherwise the upload tree can supply already-registered digests.
            let upload = if self.request.validate && !revision && !authorized {
                None
            } else {
                PgSources
                    .get_upload(&mut conn, package_id)
                    .await
                    .map_err(source_error)?
            };
            (head, upload)
        };
        if authorized {
            let input = snapshot::RevisionInput {
                srcmd5: Some(upload.clone().unwrap_or_else(|| {
                    head.as_ref()
                        .map_or_else(|| tree_digest(&[]), |row| row.srcmd5.clone())
                })),
                revision: head.clone(),
                upload: upload.clone(),
            };
            approval
                .guards
                .revision(package_id, &snapshot::Selection::Upload, &input);
        }
        let head = head.map(|rev| (rev.rev, rev.srcmd5));
        if matches!(
            self.request.files,
            CommitFiles::RerunServices { .. } | CommitFiles::MergeServices { .. }
        ) {
            self.check_expected(head.as_ref().map(|(rev, _)| *rev))?;
            if upload.is_some() {
                return Err(upload_pending());
            }
        }
        let head_digest = head.as_ref().map(|(_, digest)| digest);
        let mut snapshot = self
            .snapshot(
                &mut conn,
                project_id,
                package_id,
                head_digest,
                upload.as_ref(),
            )
            .await?;
        drop(conn);
        let link = head_digest.filter(|_| has_link(&snapshot.old));
        let validating = self.request.validate && !listed.is_empty();
        let mut expansion = if let Some(digest) = link.filter(|_| validating) {
            Some(if authorized {
                approval.validation_used_expansion = true;
                self.observed_expansion(digest, &mut approval.guards, true)
                    .await?
            } else {
                self.expanded_entries(package_id, digest).await?
            })
        } else {
            None
        };
        let mut puts = Vec::with_capacity(listed.len());
        let mut missing = Vec::new();
        if !listed.is_empty() {
            let known_tree = if self.request.validate || upload.is_none() {
                &snapshot.old
            } else {
                &snapshot.staged
            };
            let expanded = expansion.as_ref().map_or(&[][..], |e| e.entries.as_slice());
            for entry in listed {
                let known = find_entry(known_tree, entry).or_else(|| find_entry(expanded, entry));
                let Some(file) = self.inspect_blob(entry, known).await? else {
                    missing.push(mark_missing(entry, self.request.validate.then_some("new")));
                    continue;
                };
                if self.request.validate && known.is_none() && entry.hash.is_none() {
                    missing.push(mark_missing(entry, Some("missing")));
                    continue;
                }
                puts.push(file);
            }
        }
        if !missing.is_empty() {
            return Ok(Err(CommitResponse::Missing { entries: missing }));
        }
        if revision || authorized {
            self.check_expected(head.as_ref().map(|(rev, _)| *rev))?;
        }
        if !revision && !authorized {
            multibuild::validate_tree(self.state, self.package, &puts).await?;
        }

        let mut guard = None;
        let config_rev = snapshot.config_rev;
        let (entries, prepared) = if revision {
            if self.isolates_upload() && upload.is_some() {
                return Err(upload_pending());
            }
            if matches!(self.request.files, CommitFiles::MergeServices { .. }) {
                guard = Some(
                    self.service_seed(
                        package_id,
                        &mut snapshot.old,
                        ServicePreparation::Guard,
                        None,
                    )
                    .await?,
                );
            }
            let (mut entries, mut prepared) = self.prepare(snapshot, upload.as_ref(), puts).await?;
            // Full requests may list files in any order. The service mark
            // sorts the write-side tree, so use that order for both previews
            // and writes even when two candidates share a single scan.
            if !matches!(self.authorization, Authorization::Local)
                && !entries.is_sorted_by(|a, b| a.name() <= b.name())
            {
                entries.sort_unstable_by(|a, b| a.name().cmp(b.name()));
            }
            let previous = head.as_ref().map(|(rev, _)| *rev);
            let mut current_previous = previous;
            if let Some((staged, staged_entries)) = &mut prepared.staged {
                staged.service = Some(
                    self.service_seed(
                        package_id,
                        staged_entries,
                        ServicePreparation::Revision(previous),
                        authorized.then_some((&mut *approval, CommitCandidateKind::Staged)),
                    )
                    .await?,
                );
                current_previous = Some(next_revision(previous)?);
            }
            prepared.current.service = match prepared
                .staged
                .as_ref()
                .and_then(|(staged, _)| staged.service.as_ref())
                .filter(|staged| {
                    (!authorized || !has_link(&entries)) && staged.reusable_for(&entries)
                }) {
                Some(staged) => {
                    if authorized {
                        self.observe_candidate(
                            &entries,
                            CommitCandidateKind::Revision,
                            DraftView::Observe,
                            approval,
                        )
                        .await?;
                    }
                    Some(Arc::clone(staged))
                }
                None => Some(
                    self.service_seed(
                        package_id,
                        &mut entries,
                        ServicePreparation::Revision(current_previous),
                        authorized.then_some((&mut *approval, CommitCandidateKind::Revision)),
                    )
                    .await?,
                ),
            };
            if matches!(self.request.files, CommitFiles::RerunServices { .. }) {
                guard = prepared.current.service.clone();
            }
            if let Some(digest) = link
                && !prepared.first().has_link
                && expansion.is_none()
            {
                expansion = Some(if authorized {
                    self.observed_expansion(digest, &mut approval.guards, false)
                        .await?
                } else {
                    self.floor_expansion(digest).await
                });
            }
            (entries, Some(prepared))
        } else if authorized && !matches!(self.request.files, CommitFiles::DeleteUpload) {
            let base = if upload.is_some() {
                snapshot.staged
            } else {
                snapshot.old
            };
            let mut entries = compose_entries(&self.request.files, base, puts)?;
            entries.sort_unstable_by(|a, b| a.name().cmp(b.name()));
            multibuild::validate_tree(self.state, self.package, &entries).await?;
            self.observe_candidate(
                &entries,
                CommitCandidateKind::Upload,
                self.receipt_view(),
                approval,
            )
            .await?;
            (entries, None)
        } else {
            (puts, None)
        };
        Ok(Ok(Draft {
            head_is_link: link.is_some(),
            head,
            upload,
            entries,
            prepared,
            expansion,
            head_bound: validating || !matches!(self.request.files, CommitFiles::Full(_)),
            guard,
            config_rev,
            approval: None,
        }))
    }

    async fn service_seed(
        &self,
        package_id: i64,
        entries: &mut Vec<TreeEntry>,
        preparation: ServicePreparation,
        approval: Option<(&mut Approval, CommitCandidateKind)>,
    ) -> Result<Arc<ServiceSeed>, ApiError> {
        let mut conn = self
            .state
            .db()
            .pool()
            .acquire()
            .await
            .map_err(database_error)?;
        let mut scan = Scan::default();
        let result = scan
            .observe_package(self.state, &mut conn, self.project, self.package, entries)
            .await;
        let mut approval = approval;
        if let Some((approval, _)) = &mut approval {
            // A failing scan may already have read a protected input.
            if matches!(self.authorization, Authorization::Preview) {
                approval.note_services(&scan);
            }
            approval
                .guards
                .observe_authorization(&mut conn, scan.authorization())
                .await?;
        }
        result?;
        drop(conn);
        let active = matches!(preparation, ServicePreparation::Revision(_))
            && scan.selects_server_steps(self.state)?;
        let linked = if let Some((approval, kind)) = approval {
            if let ServicePreparation::Revision(previous) = preparation
                && active
                && has_link(entries)
                && matches!(self.authorization, Authorization::Checked(_))
            {
                let mark = mark_service_tree(
                    self.project,
                    self.package,
                    time::OffsetDateTime::now_utc().unix_timestamp(),
                    previous,
                    entries,
                );
                let digest = tree_digest(entries);
                self.observe_candidate(entries, kind, DraftView::ServiceInput, approval)
                    .await?;
                Some(LinkedInput {
                    previous,
                    mark,
                    digest,
                    expanded: None,
                })
            } else {
                let view = if kind == CommitCandidateKind::Staged {
                    DraftView::Observe
                } else {
                    self.receipt_view()
                };
                self.observe_candidate(entries, kind, view, approval)
                    .await?;
                None
            }
        } else if let ServicePreparation::Revision(previous) = preparation
            && active
            && has_link(entries)
        {
            let mark = mark_service_tree(
                self.project,
                self.package,
                time::OffsetDateTime::now_utc().unix_timestamp(),
                previous,
                entries,
            );
            let digest = tree_digest(entries);
            let expansion = expand_service_draft(
                self.state,
                self.project,
                self.package,
                package_id,
                &digest,
                entries,
            )
            .await?;
            let expanded = expansion.verifymd5.map(|_| expansion.xsrcmd5);
            Some(LinkedInput {
                previous,
                mark,
                digest,
                expanded,
            })
        } else {
            None
        };
        Ok(Arc::new(ServiceSeed {
            scan,
            active,
            controls: plan::controls(entries).map(|entry| entry.cloned()),
            linked,
        }))
    }

    fn receipt_view(&self) -> DraftView {
        if matches!(self.authorization, Authorization::Checked(_)) {
            DraftView::Receipt
        } else {
            DraftView::Observe
        }
    }

    async fn observe_candidate(
        &self,
        entries: &[TreeEntry],
        kind: CommitCandidateKind,
        view: DraftView,
        approval: &mut Approval,
    ) -> Result<(), ApiError> {
        let hops = if has_link(entries) {
            let observed = expand::observe_draft(
                self.state,
                self.project,
                self.package,
                entries,
                &mut approval.guards,
                view,
            )
            .await?;
            if let Some(expansion) = observed.expansion {
                approval.expansions.push((kind, expansion));
            }
            observed.hops
        } else {
            Vec::new()
        };
        approval.candidates.push(
            authorization::candidate(
                self.state,
                self.project,
                self.package,
                kind,
                entries,
                hops,
                &mut approval.guards,
            )
            .await?,
        );
        Ok(())
    }

    async fn snapshot(
        &self,
        conn: &mut PgConnection,
        project_id: i64,
        package_id: i64,
        head: Option<&SrcMd5>,
        upload: Option<&SrcMd5>,
    ) -> Result<Snapshot, ApiError> {
        if matches!(self.request.files, CommitFiles::DeleteUpload) {
            return Ok(Snapshot {
                old: Vec::new(),
                staged: Vec::new(),
                config: None,
                config_rev: None,
            });
        }
        let revision = self.request.target == CommitTarget::Revision
            && !matches!(self.request.files, CommitFiles::DeleteUpload);
        let old = if revision || self.request.validate || upload.is_none() {
            read_tree(conn, package_id, head).await?
        } else {
            Vec::new()
        };
        let staged = read_tree(conn, package_id, upload).await?;
        let config = if revision {
            PgProjectConfigs
                .get(conn, project_id, None)
                .await
                .map_err(database_error)?
        } else {
            None
        };
        let (config_rev, config) = config.map_or((None, None), |config| {
            (Some(config.rev), Some(config.content))
        });
        Ok(Snapshot {
            old,
            staged,
            config,
            config_rev,
        })
    }

    // None asks the caller to prepare again outside the lock.
    async fn apply(
        &self,
        project_id: i64,
        package_id: i64,
        mut draft: Draft,
        attempt: usize,
    ) -> Result<Option<CommitResponse>, ApiError> {
        // On the last round a racing upload can change which tree is committed
        // first, even with the same link head. Reserve its floor before locking.
        let checked = matches!(self.authorization, Authorization::Checked(_));
        if checked && draft.approval.is_none() {
            return Err(stale_service_plan());
        }
        if !checked
            && attempt == FINAL_ROUND
            && draft.head_is_link
            && draft.expansion.is_none()
            && let Some(digest) = draft.digest()
        {
            draft.expansion = Some(self.floor_expansion(digest).await);
        }
        let mut expanded_upload = None;
        if let Some(approval) = &mut draft.approval {
            // Use the approved chain as observed, without another lookup. The
            // guards below still fence changes during the filesystem work.
            for (kind, pending) in std::mem::take(&mut approval.expansions) {
                let expanded = pending
                    .materialize(self.state)
                    .await
                    .map_err(|err| self.checked_error(err))?;
                match kind {
                    CommitCandidateKind::Staged => {
                        let (seed, _) = draft
                            .prepared
                            .as_mut()
                            .and_then(|prepared| prepared.staged.as_mut())
                            .expect("a staged link expansion has a staged candidate");
                        seed.expanded = expanded;
                    }
                    CommitCandidateKind::Revision => {
                        let prepared = draft
                            .prepared
                            .as_mut()
                            .expect("a revision link expansion has a revision candidate");
                        prepared.current.expanded = expanded;
                    }
                    CommitCandidateKind::Upload => expanded_upload = expanded,
                }
            }
        }
        let mut tx = self
            .state
            .db()
            .pool()
            .begin()
            .await
            .map_err(database_error)?;
        if let Some(approval) = &draft.approval {
            let scans = draft
                .prepared
                .iter()
                .flat_map(Prepared::services)
                .map(|seed| &seed.scan);
            if !Scan::lock_inputs(
                &mut tx,
                Some(project_id),
                Some(package_id),
                approval.locks(),
                scans,
            )
            .await
            .map_err(|err| self.checked_error(err))?
                || !approval.guards.is_current(&mut tx).await?
            {
                return Err(stale_service_plan());
            }
            if draft.prepared.is_some()
                && PgProjectConfigs
                    .get(&mut tx, project_id, None)
                    .await
                    .map_err(database_error)?
                    .map(|config| config.rev)
                    != draft.config_rev
            {
                return Err(stale_service_plan());
            }
        } else if let Some(prepared) = &draft.prepared
            && !Scan::lock_projects(
                &mut tx,
                project_id,
                package_id,
                prepared
                    .services()
                    .chain(draft.guard.iter())
                    .map(|seed| &seed.scan),
            )
            .await?
        {
            return retry_service_plan(tx, attempt).await;
        }
        let mut head = PgSources
            .lock_for_commit(&mut tx, package_id)
            .await
            .map_err(|err| self.checked_error(source_error(err)))?;
        let locked_head = head.as_ref().map(|rev| rev.rev);
        let upload = PgSources
            .get_upload(&mut tx, package_id)
            .await
            .map_err(source_error)?;
        let digest = head.as_ref().map(|rev| &rev.srcmd5);
        if checked
            && (draft.head.as_ref().map(|(rev, digest)| (*rev, digest)) != locked_head.zip(digest)
                || draft.upload != upload)
        {
            return Err(stale_service_plan());
        }
        self.check_expected(locked_head)?;
        if matches!(self.request.files, CommitFiles::DeleteUpload) {
            PgSources
                .clear_upload(&mut tx, package_id)
                .await
                .map_err(source_error)?;
            tx.commit().await.map_err(database_error)?;
            return Ok(Some(CommitResponse::UploadDeleted));
        }
        // An upload staged after drafting is a conflict, not a reason to rebase.
        if self.isolates_upload() && upload.is_some() {
            tx.rollback().await.map_err(database_error)?;
            return Err(upload_pending());
        }
        let mut floor = None;
        if let Some(prepared) = &draft.prepared {
            for service in prepared
                .services()
                .chain(draft.guard.iter().filter(|guard| {
                    !prepared
                        .services()
                        .any(|service| Arc::ptr_eq(service, guard))
                }))
            {
                if !service.scan.is_current(&mut tx).await? {
                    if checked {
                        return Err(stale_service_plan());
                    }
                    return retry_service_plan(tx, attempt).await;
                }
            }
            if let Some(guard) = &draft.guard {
                self.check_service_guard(&mut tx, package_id, head.as_ref(), guard)
                    .await?;
            } else if !checked
                && prepared.services().any(|seed| {
                    seed.active
                        && seed.scan.authorization().iter().any(|target| {
                            target.project != *self.project
                                || target
                                    .package
                                    .as_ref()
                                    .is_some_and(|name| name != self.package)
                        })
                })
            {
                return Err(ApiError::new(
                    StatusCode::FORBIDDEN,
                    "service_authorization_required",
                    "inherited source services require authorization",
                ));
            }
            let changed = digest != draft.digest();
            let locked_is_link = changed
                && !draft.head_bound
                && !draft.first_has_link()
                && draft.upload == upload
                && has_link(&read_tree(&mut tx, package_id, digest).await?);
            match verdict(
                &draft,
                locked_head.zip(digest),
                upload.as_ref(),
                locked_is_link,
            ) {
                Verdict::Write { floor: resolved } => floor = resolved,
                Verdict::Stale(_) if checked => return Err(stale_service_plan()),
                Verdict::Stale(reason) if attempt < FINAL_ROUND => {
                    tracing::debug!(attempt, reason, "retrying source commit");
                    tx.rollback().await.map_err(database_error)?;
                    return Ok(None);
                }
                Verdict::Stale(reason) => {
                    tracing::debug!(attempt, reason, "recomputing source commit under lock");
                    match self
                        .recompute_locked(
                            &mut tx,
                            project_id,
                            package_id,
                            digest,
                            upload.as_ref(),
                            &mut draft,
                        )
                        .await?
                    {
                        Ok(resolved) => floor = resolved,
                        Err(missing) => {
                            tx.rollback().await.map_err(database_error)?;
                            return Ok(Some(missing));
                        }
                    }
                }
            }
            let prepared = draft.prepared.as_ref().expect("a revision is prepared");
            let current_previous = if prepared.staged.is_some() {
                Some(next_revision(locked_head)?)
            } else {
                locked_head
            };
            if !prepared.current.matches_previous(current_previous)
                || prepared
                    .staged
                    .as_ref()
                    .is_some_and(|(staged, _)| !staged.matches_previous(locked_head))
            {
                if checked {
                    return Err(stale_service_plan());
                }
                return retry_service_plan(tx, attempt).await;
            }
        } else {
            if self.request.validate && !draft.entries.is_empty() && draft.rev() != locked_head {
                return Err(conflict(
                    "stale_revision",
                    "sources changed during file validation",
                ));
            }
            let base = upload
                .as_ref()
                .or_else(|| head.as_ref().map(|rev| &rev.srcmd5));
            if !checked && matches!(self.request.files, CommitFiles::Delta { .. }) {
                draft.entries = compose_entries(
                    &self.request.files,
                    read_tree(&mut tx, package_id, base).await?,
                    draft.entries,
                )?;
            }
        }
        let Draft {
            entries, prepared, ..
        } = draft;
        let (revision, srcmd5, link) = match prepared {
            None => {
                let srcmd5 = tree_digest(&entries);
                PgSources
                    .put_tree(&mut tx, package_id, &srcmd5, &entries)
                    .await
                    .map_err(source_error)?;
                PgSources
                    .set_upload(&mut tx, package_id, &srcmd5)
                    .await
                    .map_err(source_error)?;
                let link =
                    register_expansion(&mut tx, package_id, expanded_upload.as_ref()).await?;
                (None, srcmd5, link)
            }
            Some(plan) => {
                // Only commitfilelist autocommits the old staged revision; direct PUT/DELETE
                // already include it as the base, and cmd=commit is itself the upload commit.
                if let Some((staged, entries)) = plan.staged {
                    head = Some(
                        self.insert(
                            &mut tx,
                            package_id,
                            head.as_ref(),
                            (entries, staged, floor.take()),
                            Some("autocommit update revision"),
                        )
                        .await?
                        .0,
                    );
                }
                let (revision, link) = self
                    .insert(
                        &mut tx,
                        package_id,
                        head.as_ref(),
                        (entries, plan.current, floor),
                        self.request.comment.as_deref(),
                    )
                    .await?;
                (Some(revision.rev), revision.srcmd5, link)
            }
        };
        tx.commit().await.map_err(database_error)?;
        Ok(Some(CommitResponse::Committed {
            revision,
            srcmd5,
            link,
        }))
    }

    // Use only this transaction: lock waiters may occupy the entire pool, and
    // expand_tree can cache via put_tree on another connection, blocking on our
    // own package lock. CPU permit holders release them before taking row locks.
    async fn recompute_locked(
        &self,
        tx: &mut PgTransaction<'_>,
        project_id: i64,
        package_id: i64,
        head: Option<&SrcMd5>,
        upload: Option<&SrcMd5>,
        draft: &mut Draft,
    ) -> Result<Result<Option<VRev>, CommitResponse>, ApiError> {
        let snapshot = self
            .snapshot(tx, project_id, package_id, head, upload)
            .await?;
        let link = has_link(&snapshot.old);
        let expansion = draft.expansion.as_ref().filter(|_| draft.digest() == head);
        let need_expansion = || {
            tracing::info!(
                package_id,
                "locked source commit requires a new link expansion"
            );
            conflict(
                "stale_revision",
                "sources changed during commit preparation",
            )
        };
        let mut puts = std::mem::take(&mut draft.entries);
        let listed = match &self.request.files {
            CommitFiles::Full(entries) | CommitFiles::MergeServices { put: entries, .. } => {
                entries.as_slice()
            }
            CommitFiles::Delta { put, .. } => {
                // Discard inherited entries, retaining just the inspected blobs.
                let names: HashSet<_> = put.iter().map(|entry| entry.name.as_str()).collect();
                puts.retain(|file| names.contains(file.name()));
                put.as_slice()
            }
            CommitFiles::Upload | CommitFiles::RerunServices { .. } => {
                puts.clear();
                &[]
            }
            CommitFiles::DeleteUpload => unreachable!("upload deletion is not a revision"),
        };
        if self.request.validate && !listed.is_empty() {
            let expanded = if link {
                expansion.ok_or_else(need_expansion)?.entries.as_slice()
            } else {
                &[]
            };
            let missing: Vec<_> = listed
                .iter()
                .filter(|entry| {
                    entry.hash.is_none()
                        && find_entry(&snapshot.old, entry).is_none()
                        && find_entry(expanded, entry).is_none()
                })
                .map(|entry| mark_missing(entry, Some("missing")))
                .collect();
            if !missing.is_empty() {
                return Ok(Err(CommitResponse::Missing { entries: missing }));
            }
        }
        let (entries, mut prepared) = self.prepare(snapshot, upload, puts).await?;
        let floor = if link && !prepared.first().has_link {
            expansion.ok_or_else(need_expansion)?.floor.clone()
        } else {
            None
        };
        let old = draft.prepared.as_ref().expect("a revision is prepared");
        let reuse = |entries: &[TreeEntry]| {
            old.services()
                .find(|seed| seed.reusable_for(entries))
                .cloned()
                .ok_or_else(stale_service_plan)
        };
        prepared.current.service = Some(reuse(&entries)?);
        if let Some((staged, entries)) = &mut prepared.staged {
            staged.service = Some(reuse(entries)?);
        }
        draft.entries = entries;
        draft.prepared = Some(prepared);
        Ok(Ok(floor))
    }

    fn isolates_upload(&self) -> bool {
        self.request.target == CommitTarget::Revision
            && self.request.expected_rev.is_some()
            && matches!(
                self.request.files,
                CommitFiles::Full(_)
                    | CommitFiles::Delta { .. }
                    | CommitFiles::RerunServices { .. }
                    | CommitFiles::MergeServices { .. }
            )
    }

    fn check_expected(&self, head: Option<Rev>) -> Result<(), ApiError> {
        let actual = head.unwrap_or(Rev::new(0));
        if let Some(expected) = self.request.expected_rev
            && actual != expected
        {
            return Err(source_error(SourceError::StaleRevision {
                expected,
                actual,
            }));
        }
        Ok(())
    }

    async fn prepare(
        &self,
        snapshot: Snapshot,
        upload: Option<&SrcMd5>,
        puts: Vec<TreeEntry>,
    ) -> Result<(Vec<TreeEntry>, Prepared), ApiError> {
        debug_assert!(!(self.isolates_upload() && upload.is_some()));
        let Snapshot {
            old,
            staged,
            config,
            ..
        } = snapshot;
        let config = Arc::new(commitinfo::config(config).await?);
        // Only the first predecessor in an autocommit pair has a persisted
        // revision to expand. The staged tree has no revision until insert.
        let autocommit = if matches!(self.request.files, CommitFiles::Full(_))
            && upload.is_some()
            && !self.isolates_upload()
        {
            multibuild::validate_tree(self.state, self.package, &staged).await?;
            Some(Seed {
                info: commitinfo::probe(self.state, self.package, &staged, &config).await?,
                has_link: has_link(&staged),
                service: None,
                expanded: None,
            })
        } else {
            None
        };
        let (base, staged) = if let Some(seed) = autocommit {
            // A full commit ignores its base; preserve ownership of the upload entries.
            (Vec::new(), Some((seed, staged)))
        } else {
            (if upload.is_some() { staged } else { old }, None)
        };
        let entries = compose_entries(&self.request.files, base, puts)?;
        multibuild::validate_tree(self.state, self.package, &entries).await?;
        let current = Seed {
            info: commitinfo::probe(self.state, self.package, &entries, &config).await?,
            has_link: has_link(&entries),
            service: None,
            expanded: None,
        };
        Ok((entries, Prepared { staged, current }))
    }

    async fn floor_expansion(&self, digest: &SrcMd5) -> Expansion {
        Expansion {
            floor: linked_vrev_floor(self.state, self.project, self.package, digest).await,
            entries: Vec::new(),
        }
    }

    async fn observed_expansion(
        &self,
        digest: &SrcMd5,
        guards: &mut snapshot::Guards,
        keep_entries: bool,
    ) -> Result<Expansion, ApiError> {
        let (response, mut entries) =
            expand::expand_observed(self.state, self.project, self.package, digest, guards).await?;
        if keep_entries {
            entries.retain(|entry| matches!(entry, TreeEntry::File { .. }));
            entries.sort_unstable_by(|a, b| a.name().cmp(b.name()));
        }
        Ok(Expansion {
            floor: response.verifymd5.and(response.vrev),
            entries: if keep_entries { entries } else { Vec::new() },
        })
    }

    async fn expanded_entries(
        &self,
        package_id: i64,
        srcmd5: &SrcMd5,
    ) -> Result<Expansion, ApiError> {
        let result = expand_tree(
            self.state,
            self.project,
            self.package,
            ExpandRequest {
                srcmd5: srcmd5.clone(),
                linkrev: None,
            },
        )
        .await?;
        if result.verifymd5.is_none() {
            return Ok(Expansion {
                floor: None,
                entries: Vec::new(),
            });
        }
        let mut conn = self
            .state
            .db()
            .pool()
            .acquire()
            .await
            .map_err(database_error)?;
        Ok(Expansion {
            floor: result.vrev,
            entries: read_tree(&mut conn, package_id, Some(&result.xsrcmd5)).await?,
        })
    }

    async fn inspect_blob(
        &self,
        entry: &CommitEntry,
        known: Option<&TreeEntry>,
    ) -> Result<Option<TreeEntry>, ApiError> {
        let path = blob_path(self.package, &entry.md5, &entry.name)?;
        let reader = match self.state.volume().open_object(&path).await {
            Ok(reader) => reader,
            Err(StoreError::NotFound) => return Ok(None),
            Err(error) => return Err(store_error(error)),
        };
        let size = reader.len();
        let sha256 = if let Some(TreeEntry::File {
            sha256,
            size: known_size,
            ..
        }) = known
        {
            if size != *known_size {
                return Err(corrupt_blob(entry));
            }
            sha256.clone()
        } else {
            let mut bytes = reader.range(0, size).await.map_err(store_error)?;
            let mut md5 = Md5::new();
            let mut sha = Sha256::new();
            while let Some(part) = bytes
                .try_next()
                .await
                .map_err(|error| store_error(error.into()))?
            {
                md5.update(&part);
                sha.update(&part);
            }
            if lower_hex(&md5.finalize()) != entry.md5.as_str() {
                return Err(corrupt_blob(entry));
            }
            lower_hex(&sha.finalize())
                .try_into()
                .expect("SHA-256 hex digest")
        };
        if let Some(hash) = entry.hash.as_deref()
            && hash.strip_prefix("sha256:") != Some(sha256.as_str())
        {
            return Err(conflict(
                "digest_mismatch",
                format!(
                    "SHA mismatch for same md5sum in {} for file {} with sum {}",
                    self.package, entry.name, entry.md5,
                ),
            ));
        }
        Ok(Some(TreeEntry::File {
            name: entry.name.clone(),
            md5: entry.md5.clone(),
            sha256,
            size,
        }))
    }

    async fn insert(
        &self,
        tx: &mut PgTransaction<'_>,
        package_id: i64,
        head: Option<&SourceRevision>,
        (mut entries, seed, floor): (Vec<TreeEntry>, Seed, Option<VRev>),
        comment: Option<&str>,
    ) -> Result<(SourceRevision, Option<CommitLink>), ApiError> {
        let Seed {
            info,
            service,
            expanded,
            ..
        } = seed;
        let active = service.as_deref().filter(|service| service.active);
        let previous = head.map(|head| head.rev);
        let (srcmd5, mark) = if let Some(linked) = active.and_then(|seed| seed.linked.as_ref()) {
            // The same marked manifest was used to expand the draft's frozen input.
            (linked.digest.clone(), Some(linked.mark.clone()))
        } else if active.is_some() {
            let mark = mark_service_tree(
                self.project,
                self.package,
                time::OffsetDateTime::now_utc().unix_timestamp(),
                previous,
                &mut entries,
            );
            (tree_digest(&entries), Some(mark))
        } else {
            (tree_digest(&entries), None)
        };
        PgSources
            .put_tree(tx, package_id, &srcmd5, &entries)
            .await
            .map_err(source_error)?;
        let link = register_expansion(tx, package_id, expanded.as_ref()).await?;

        let revision = insert_revision(
            tx,
            package_id,
            RevisionDraft {
                head,
                srcmd5: &srcmd5,
                version: info.version.as_deref(),
                release: info.release.as_deref(),
                floor: floor.as_ref(),
                author: &self.request.user,
                comment,
                request_id: self.request.request_id,
            },
        )
        .await
        .map_err(RevisionError::into_api)?;
        if let Some((service, mark)) = active.zip(mark.as_ref()) {
            let linked = expanded
                .as_ref()
                .map(|draft| &draft.link.xsrcmd5)
                .or_else(|| service.linked.as_ref()?.expanded.as_ref());
            write_service_input(tx, package_id, previous, linked, mark).await?;
            services::enqueue(
                tx,
                NewRun {
                    package_id,
                    revision_id: revision.id,
                    mark,
                    plan: &service.scan.plan,
                    projects: &service.scan.versions,
                    actor: &self.request.user,
                },
            )
            .await
            .map_err(database_error)?;
        }
        append_commit_event(tx, self.project, self.package, &revision)
            .await
            .map_err(RevisionError::into_api)?;
        Ok((revision, link))
    }

    async fn check_service_guard(
        &self,
        tx: &mut PgTransaction<'_>,
        package_id: i64,
        head: Option<&SourceRevision>,
        service: &ServiceSeed,
    ) -> Result<(), ApiError> {
        let scan = &service.scan;
        match &self.request.files {
            CommitFiles::RerunServices { plan } => {
                if scan.fingerprint(Some(package_id), head)? != *plan {
                    return Err(stale_service_plan());
                }
                if !service.active && !scan.has_result(tx, package_id, head).await? {
                    return Err(not_found("no_source_service", "no source service defined"));
                }
            }
            CommitFiles::MergeServices {
                plan,
                mark,
                package_id: expected_package,
                ..
            } => {
                if *expected_package != package_id
                    || scan.fingerprint(Some(package_id), head)? != *plan
                {
                    return Err(stale_service_plan());
                }
                let head = head.ok_or_else(stale_service_plan)?;
                let run = services::get(tx, RunSelector::Revision(package_id, head.rev))
                    .await
                    .map_err(database_error)?;
                if !run.is_some_and(|run| {
                    run.mark == *mark
                        && run.srcmd5 == head.srcmd5
                        && run.state == RunState::Succeeded
                }) {
                    return Err(stale_service_plan());
                }
                let result = PgSources
                    .get_tree(tx, package_id, &mark.0.clone().into())
                    .await
                    .map_err(source_error)?;
                if result
                    .as_deref()
                    .and_then(|entries| plan::marker(entries, PseudoEntry::LService))
                    .is_none_or(|original| original.as_str() != head.srcmd5.as_str())
                {
                    return Err(stale_service_plan());
                }
            }
            _ => unreachable!("only service commands have an authorization guard"),
        }
        Ok(())
    }
}

/// An expanded link can raise the release floor; a broken link can still be replaced.
pub(super) async fn linked_vrev_floor(
    state: &SrcstoreState,
    project: &ProjectName,
    package: &PackageName,
    digest: &SrcMd5,
) -> Option<VRev> {
    expand_tree(
        state,
        project,
        package,
        ExpandRequest {
            srcmd5: digest.clone(),
            linkrev: None,
        },
    )
    .await
    .ok()
    .filter(|result| result.verifymd5.is_some())
    .and_then(|result| result.vrev)
}

pub(super) struct RevisionDraft<'a> {
    pub head: Option<&'a SourceRevision>,
    pub srcmd5: &'a SrcMd5,
    pub version: Option<&'a str>,
    pub release: Option<&'a str>,
    pub floor: Option<&'a VRev>,
    pub author: &'a Login,
    pub comment: Option<&'a str>,
    pub request_id: Option<u64>,
}

pub(super) enum RevisionError {
    Api(ApiError),
    Source(SourceError),
    Database(sqlx::Error),
}

impl RevisionError {
    fn into_api(self) -> ApiError {
        match self {
            Self::Api(error) => error,
            Self::Source(error) => source_error(error),
            Self::Database(error) => database_error(error),
        }
    }
}

/// Registers a revision of a persisted tree while holding the package write lock.
pub(super) async fn insert_revision(
    tx: &mut PgTransaction<'_>,
    package_id: i64,
    draft: RevisionDraft<'_>,
) -> Result<SourceRevision, RevisionError> {
    let vrev = if let Some(version) = draft.version {
        let matching = PgSources
            .last_revision_with_version(tx, package_id, version)
            .await
            .map_err(RevisionError::Source)?;
        let previous = draft.head.filter(|head| {
            head.version
                .as_deref()
                .is_some_and(|old| (old == "unknown") != (version == "unknown"))
        });
        Some(next_vrev(
            matching.as_ref().and_then(|rev| rev.vrev.as_ref()),
            draft.release,
            previous.and_then(|rev| rev.vrev.as_ref()),
            previous.and(draft.floor).map(VRev::as_str),
        ))
    } else {
        None
    };
    let rev = next_revision(draft.head.map(|head| head.rev)).map_err(RevisionError::Api)?;
    PgSources
        .insert_revision(
            tx,
            package_id,
            NewRevision {
                rev,
                vrev: vrev.as_ref(),
                srcmd5: draft.srcmd5,
                version: draft.version,
                user_login: draft.author,
                comment: draft.comment,
                request_id: draft.request_id,
            },
            None,
        )
        .await
        .map_err(RevisionError::Source)
}

pub(super) async fn append_commit_event(
    tx: &mut PgTransaction<'_>,
    project: &ProjectName,
    package: &PackageName,
    revision: &SourceRevision,
) -> Result<(), RevisionError> {
    let mut payload = SourceChangedV1::new(project.clone(), package.clone(), SourceChange::Commit);
    payload.rev = Some(revision.rev);
    payload.srcmd5 = Some(revision.srcmd5.clone());
    let payload =
        serde_json::to_value(payload).map_err(|error| RevisionError::Api(database_error(error)))?;
    events::append(
        tx,
        &NewEvent {
            kind: SourceChangedV1::TYPE,
            version: i16::try_from(SourceChangedV1::VERSION)
                .expect("source event schema version fits i16"),
            payload: &payload,
        },
    )
    .await
    .map_err(RevisionError::Database)?;
    Ok(())
}

/// The invisible files and frozen inputs required to register one collaboration commit.
pub(super) struct CollaborationCommit {
    initial_digest: SrcMd5,
    project_id: Option<i64>,
    package_id: Option<i64>,
    config_rev: Option<Rev>,
    entries: Vec<TreeEntry>,
    expanded: Option<(SrcMd5, Vec<TreeEntry>)>,
    expansion_guards: super::snapshot::Guards,
    aggregate_membership: authorization::AggregateMembership,
    seed: Seed,
}

impl CollaborationCommit {
    pub(super) fn scan(&self) -> &Scan {
        &self
            .seed
            .service
            .as_ref()
            .expect("collaboration always scans services")
            .scan
    }

    pub(super) fn fingerprint(&self) -> Result<Fingerprint, ApiError> {
        let scan = self.scan().fingerprint(self.package_id, None)?;
        let inputs = self.expansion_guards.fingerprint()?;
        Ok(super::collaboration::hash(format_args!(
            "{}{scan}{inputs}{:?}{:?}",
            self.initial_digest, self.config_rev, self.aggregate_membership
        )))
    }

    pub(super) fn expansion_guards(&self) -> &super::snapshot::Guards {
        &self.expansion_guards
    }

    pub(super) async fn is_current(&self, conn: &mut PgConnection) -> Result<bool, ApiError> {
        Ok(self.scan().is_current(conn).await?
            && self.aggregate_membership.is_current(conn).await?)
    }
}

pub(super) async fn prepare_collaboration(
    state: &SrcstoreState,
    preview: &MutationPreview,
    project_meta: &ProjectMetaSpec,
    mut entries: Vec<TreeEntry>,
    read: &mut Vec<ReadObservation>,
) -> Result<(CollaborationCommit, AggregateCandidate), ApiError> {
    let target = &preview.target;
    let previous = preview.head;
    entries.sort_unstable_by(|a, b| a.name().cmp(b.name()));
    let initial_digest = tree_digest(&entries);
    let mut conn = state.db().pool().acquire().await.map_err(database_error)?;
    let config = if let Some(id) = preview.project_id {
        PgProjectConfigs
            .get(&mut conn, id, None)
            .await
            .map_err(database_error)?
    } else {
        None
    };
    let mut scan = Scan::default();
    let scan_result = scan
        .observe_package(state, &mut conn, &target.project, &target.package, &entries)
        .await;
    scan.read_observations(read);
    let mut expansion_guards = super::snapshot::Guards::default();
    let authorization = expansion_guards
        .observe_authorization(&mut conn, scan.authorization())
        .await;
    expansion_guards.read_observations(read);
    authorization?;
    scan_result?;
    drop(conn);
    let (config_rev, config) = config.map_or((None, None), |config| {
        (Some(config.rev), Some(config.content))
    });
    let config = Arc::new(commitinfo::config(config).await?);
    let active = scan.selects_server_steps(state)?;
    let has_link = has_link(&entries);
    let info = commitinfo::probe(state, &target.package, &entries, &config).await?;
    let mut expanded = None;
    let linked = if has_link {
        let marked = active.then(|| {
            let mark = mark_service_tree(
                &target.project,
                &target.package,
                time::OffsetDateTime::now_utc().unix_timestamp(),
                previous,
                &mut entries,
            );
            (mark, tree_digest(&entries))
        });
        let digest = marked
            .as_ref()
            .map_or(&initial_digest, |(_, digest)| digest);
        let result =
            expand_unregistered_draft(state, preview, digest, &entries, &mut expansion_guards)
                .await;
        expansion_guards.read_observations(read);
        let (result, files) = result?;
        if result.verifymd5.is_none() {
            if result.service.is_some() && result.error.is_none() {
                return Err(snapshot::source_service_unavailable());
            }
            return Err(snapshot::snapshot_link_error());
        }
        expanded = Some((result.xsrcmd5, files));
        marked.map(|(mark, digest)| LinkedInput {
            previous,
            mark,
            digest,
            expanded: expanded.as_ref().map(|(key, _)| key.clone()),
        })
    } else {
        None
    };
    let aggregate = authorization::collaboration_candidate(
        state,
        target,
        project_meta,
        expanded.as_ref().map_or(&entries, |(_, files)| files),
        &mut expansion_guards,
    )
    .await;
    expansion_guards.read_observations(read);
    let (candidate, aggregate_membership) = aggregate?;
    if linked.is_none() {
        expanded = None;
    }
    let service = ServiceSeed {
        scan,
        active,
        controls: plan::controls(&entries).map(|entry| entry.cloned()),
        linked,
    };
    Ok((
        CollaborationCommit {
            initial_digest,
            project_id: preview.project_id,
            package_id: preview.package_id,
            config_rev,
            entries,
            expanded,
            expansion_guards,
            aggregate_membership,
            seed: Seed {
                info,
                has_link,
                service: Some(Arc::new(service)),
                expanded: None,
            },
        },
        candidate,
    ))
}

pub(super) async fn register_collaboration(
    state: &SrcstoreState,
    tx: &mut PgTransaction<'_>,
    request: &SourceMutation,
    target: &SourcePackage,
    package_id: i64,
    head: Option<&SourceRevision>,
    prepared: CollaborationCommit,
) -> Result<SourceRevision, ApiError> {
    if let Some(project_id) = prepared.project_id {
        let config = PgProjectConfigs
            .get(tx, project_id, None)
            .await
            .map_err(database_error)?;
        if config.map(|config| config.rev) != prepared.config_rev {
            return Err(stale_service_plan());
        }
    }
    if let Some((digest, entries)) = prepared.expanded {
        PgSources
            .put_tree(tx, package_id, &digest, &entries)
            .await
            .map_err(source_error)?;
    }
    let change = Commit {
        state,
        project: &target.project,
        package: &target.package,
        request: CommitRequest {
            files: CommitFiles::Full(Vec::new()),
            target: CommitTarget::Revision,
            user: request.user.clone(),
            request_id: request.request_id,
            comment: None,
            expected_rev: request.expected_rev,
            validate: false,
        },
        authorization: Authorization::Local,
    };
    change
        .insert(
            tx,
            package_id,
            head,
            (prepared.entries, prepared.seed, None),
            request.comment.as_deref(),
        )
        .await
        .map(|(revision, _)| revision)
}

impl Seed {
    fn matches_previous(&self, previous: Option<Rev>) -> bool {
        self.service
            .as_ref()
            .and_then(|seed| seed.linked.as_ref())
            .is_none_or(|input| input.previous == previous)
    }
}

impl ServiceSeed {
    fn reusable_for(&self, entries: &[TreeEntry]) -> bool {
        self.linked.is_none()
            && self.controls.each_ref().map(Option::as_ref) == plan::controls(entries)
    }
}

async fn register_expansion(
    tx: &mut PgTransaction<'_>,
    package_id: i64,
    expanded: Option<&DraftExpansion>,
) -> Result<Option<CommitLink>, ApiError> {
    let Some(expanded) = expanded else {
        return Ok(None);
    };
    PgSources
        .put_tree(tx, package_id, &expanded.link.xsrcmd5, &expanded.files)
        .await
        .map_err(source_error)?;
    Ok(expanded.replayable.then(|| expanded.link.clone()))
}

async fn write_service_input(
    tx: &mut PgTransaction<'_>,
    package_id: i64,
    previous: Option<Rev>,
    linked: Option<&SrcMd5>,
    mark: &ServiceMark,
) -> Result<(), ApiError> {
    let mut candidate = previous;
    let old = loop {
        let Some(rev) = candidate else {
            break None;
        };
        let Some(run) = services::get(tx, RunSelector::Revision(package_id, rev))
            .await
            .map_err(database_error)?
        else {
            break None;
        };
        // Only an in-flight run leaves the preceding result eligible for reuse.
        match run.state {
            RunState::Pending | RunState::Running => {
                candidate = (rev.get() > 1).then(|| Rev::new(rev.get() - 1));
            }
            RunState::Succeeded => {
                break Some(TreeEntry::Pseudo {
                    kind: PseudoEntry::LService,
                    md5: run.mark.0,
                });
            }
            RunState::Failed => break None,
        }
    };
    let linked = linked.map(|digest| TreeEntry::Pseudo {
        kind: PseudoEntry::LxService,
        md5: digest.as_str().try_into().expect("link expansion uses MD5"),
    });
    if old.is_some() || linked.is_some() {
        let input: Vec<_> = [old, linked].into_iter().flatten().collect();
        PgSources
            .put_tree(tx, package_id, &plan::service_input_key(mark), &input)
            .await
            .map_err(source_error)?;
    }
    Ok(())
}

async fn retry_service_plan(
    tx: PgTransaction<'_>,
    attempt: usize,
) -> Result<Option<CommitResponse>, ApiError> {
    tx.rollback().await.map_err(database_error)?;
    if attempt < FINAL_ROUND {
        Ok(None)
    } else {
        Err(stale_service_plan())
    }
}

fn stale_service_plan() -> ApiError {
    conflict(
        "stale_revision",
        "source service inputs changed during commit preparation",
    )
}

fn next_revision(previous: Option<Rev>) -> Result<Rev, ApiError> {
    previous
        .map_or(0, Rev::get)
        .checked_add(1)
        .map(Rev::new)
        .ok_or_else(|| conflict("revision_exhausted", "no revision numbers remain"))
}

fn compose_entries(
    files: &CommitFiles,
    base: Vec<TreeEntry>,
    puts: Vec<TreeEntry>,
) -> Result<Vec<TreeEntry>, ApiError> {
    match files {
        CommitFiles::Delta { delete, .. } => {
            let mut entries: BTreeMap<_, _> = base
                .into_iter()
                .filter(|entry| matches!(entry, TreeEntry::File { .. }))
                .map(|entry| (entry.name().to_owned(), entry))
                .collect();
            for name in delete {
                if entries.remove(name.as_str()).is_none() {
                    return Err(not_found("file_not_found", "file not found in source tree"));
                }
            }
            for put in puts {
                entries.insert(put.name().to_owned(), put);
            }
            Ok(entries.into_values().collect())
        }
        CommitFiles::Full(_) | CommitFiles::MergeServices { .. } => Ok(puts),
        CommitFiles::Upload | CommitFiles::RerunServices { .. } => {
            let mut base = base;
            base.retain(|entry| matches!(entry, TreeEntry::File { .. }));
            Ok(base)
        }
        CommitFiles::DeleteUpload => unreachable!("upload deletion has its own transaction path"),
    }
}

async fn read_tree(
    conn: &mut PgConnection,
    package_id: i64,
    srcmd5: Option<&SrcMd5>,
) -> Result<Vec<TreeEntry>, ApiError> {
    let Some(srcmd5) = srcmd5 else {
        return Ok(Vec::new());
    };
    PgSources
        .get_tree(conn, package_id, srcmd5)
        .await
        .map_err(source_error)?
        .ok_or_else(|| database_error("referenced source tree is missing"))
}

fn validate_names(listed: &[CommitEntry], removed: &[FileName]) -> Result<(), ApiError> {
    let mut seen = HashSet::with_capacity(listed.len() + removed.len());
    for name in listed.iter().map(|entry| &entry.name).chain(removed) {
        if !seen.insert(name) {
            return Err(bad_request(
                "duplicate_file",
                format!("duplicate file: {name}"),
            ));
        }
        obsr_filestore::VolumePath::validate_content_addressed_name(name.as_str())
            .map_err(store_error)?;
    }
    Ok(())
}

fn find_entry<'a>(tree: &'a [TreeEntry], entry: &CommitEntry) -> Option<&'a TreeEntry> {
    let index = tree
        .binary_search_by_key(&entry.name.as_str(), |file| file.name())
        .ok()?;
    match &tree[index] {
        file @ TreeEntry::File { md5, .. } if md5 == &entry.md5 => Some(file),
        _ => None,
    }
}

fn mark_missing(entry: &CommitEntry, mark: Option<&str>) -> CommitEntry {
    CommitEntry {
        name: entry.name.clone(),
        md5: entry.md5.clone(),
        hash: mark.map(str::to_owned).or_else(|| entry.hash.clone()),
    }
}

fn source_error(error: SourceError) -> ApiError {
    match error {
        SourceError::NotFound => not_found("package_not_found", "source package not found"),
        SourceError::Md5Collision | SourceError::TreeMismatch => conflict(
            "md5_collision",
            "different content already uses this MD5 address",
        ),
        SourceError::StaleRevision { .. } | SourceError::RevisionConflict => {
            conflict("stale_revision", error.to_string())
        }
        SourceError::NumberOutOfRange(_) => {
            bad_request("invalid_number", "source number out of range")
        }
        _ => database_error(error),
    }
}

fn corrupt_blob(entry: &CommitEntry) -> ApiError {
    tracing::error!(md5 = %entry.md5, "source blob disagrees with its persisted digest or size");
    ApiError::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        "storage_error",
        "stored source file disagrees with source metadata",
    )
}

fn upload_pending() -> ApiError {
    conflict(
        "upload_pending",
        "commit or discard the pending upload before a revision-checked commit",
    )
}

fn conflict(code: &'static str, message: impl Into<String>) -> ApiError {
    ApiError::new(StatusCode::CONFLICT, code, message)
}

fn bad_request(code: &'static str, message: impl Into<String>) -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, code, message)
}

#[cfg(test)]
mod tests {
    use obsr_db::source::project_services::{
        NewProjectService, PgProjectServices, ProjectServiceRepository,
    };

    use super::*;
    use crate::commitinfo_pg::Fixture;

    #[tokio::test]
    async fn project_definition_change_fences_an_authorized_rerun() {
        let fixture = Fixture::start().await;
        let project = fixture.project("RerunPlanRace", None).await;
        let package = fixture
            .package(&project, &"pkg".parse().expect("valid package name"))
            .await;
        let actor = "tester".parse().expect("valid login");
        let pool = fixture.state.db().pool();
        let mut tx = pool.begin().await.expect("begin project definition");
        PgProjectServices
            .commit(
                &mut tx,
                project.id,
                NewProjectService {
                    content: Some(b"<services><service name='set_version'/></services>"),
                    user_login: &actor,
                },
            )
            .await
            .expect("set active project services");
        tx.commit().await.expect("publish project definition");

        let preview = plan::preview(&fixture.state, &project.name, &package.name)
            .await
            .expect("discover services for the empty package");
        let change = Commit {
            state: &fixture.state,
            authorization: Authorization::Local,
            project: &project.name,
            package: &package.name,
            request: CommitRequest {
                files: CommitFiles::RerunServices {
                    plan: preview.fingerprint,
                },
                target: CommitTarget::Revision,
                validate: false,
                user: actor.clone(),
                comment: None,
                request_id: None,
                expected_rev: Some(Rev::new(0)),
            },
        };
        let draft = change
            .draft(
                project.id,
                package.id,
                &[],
                pool.acquire().await.expect("draft connection"),
                &mut Approval::default(),
            )
            .await
            .expect("prepare an authorized rerun")
            .expect("the empty package has no missing files");
        let mut tx = pool.begin().await.expect("begin definition deletion");
        PgProjectServices
            .commit(
                &mut tx,
                project.id,
                NewProjectService {
                    content: None,
                    user_login: &actor,
                },
            )
            .await
            .expect("delete definition after drafting");
        tx.commit().await.expect("publish definition deletion");

        assert_eq!(
            change
                .apply(project.id, package.id, draft, 1)
                .await
                .expect("a changed definition requires a fresh draft"),
            None
        );
        let error = change
            .run()
            .await
            .expect_err("the authorized plan is stale");
        use axum::response::IntoResponse as _;
        assert_eq!(error.into_response().status(), StatusCode::CONFLICT);

        let mut conn = pool.acquire().await.expect("read current package");
        let head = PgSources
            .get_revision(&mut conn, package.id, RevisionSelector::Latest)
            .await
            .expect("read package HEAD");
        assert!(
            head.is_none(),
            "a stale rerun must not materialize a revision"
        );
        drop(conn);
        fixture.close().await;
    }

    fn seed(has_link: bool) -> Seed {
        Seed {
            info: CommitInfo {
                version: None,
                release: None,
            },
            has_link,
            service: None,
            expanded: None,
        }
    }

    #[test]
    fn snapshot_dependencies_and_first_predecessor() {
        let old = SrcMd5::try_from("a".repeat(32)).expect("old digest");
        let new = SrcMd5::try_from("b".repeat(32)).expect("new digest");
        let floor = Some(VRev::from("19"));
        let mut draft = Draft {
            head: Some((Rev::new(1), old.clone())),
            head_is_link: true,
            head_bound: false,
            upload: None,
            entries: Vec::new(),
            expansion: Some(Expansion {
                floor: floor.clone(),
                entries: Vec::new(),
            }),
            prepared: Some(Prepared {
                staged: None,
                current: seed(false),
            }),
            guard: None,
            config_rev: None,
            approval: None,
        };
        let advanced = Rev::new(2);
        let no_floor = Verdict::Write { floor: None };
        for (digest, link, expected) in [
            (
                &old,
                true,
                Verdict::Write {
                    floor: floor.clone(),
                },
            ),
            (&new, false, Verdict::Write { floor: None }),
            (&new, true, Verdict::Stale("new link predecessor")),
        ] {
            assert_eq!(
                verdict(&draft, Some((advanced, digest)), None, link),
                expected
            );
        }
        let same_tree = Some((advanced, &old));
        draft.head_bound = true;
        assert_eq!(
            verdict(&draft, same_tree, None, true),
            Verdict::Stale("base revision changed")
        );
        assert_eq!(
            verdict(&draft, Some((Rev::new(1), &old)), None, true),
            Verdict::Write {
                floor: floor.clone()
            }
        );
        draft.head_bound = false;
        draft.prepared = Some(Prepared {
            staged: None,
            current: seed(true),
        });
        assert_eq!(
            verdict(&draft, Some((advanced, &new)), None, true),
            no_floor
        );
        assert_eq!(
            verdict(&draft, same_tree, Some(&new), true),
            Verdict::Stale("upload changed")
        );
        draft.upload = Some(new.clone());
        for (staged_link, current_link, expected) in [
            (true, false, no_floor),
            (false, true, Verdict::Write { floor }),
        ] {
            draft.prepared = Some(Prepared {
                staged: Some((seed(staged_link), Vec::new())),
                current: seed(current_link),
            });
            assert_eq!(verdict(&draft, same_tree, Some(&new), true), expected);
            assert_eq!(
                verdict(&draft, same_tree, None, true),
                Verdict::Stale("upload changed")
            );
        }
    }
}
