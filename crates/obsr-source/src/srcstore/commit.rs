use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use futures_util::TryStreamExt as _;
use md5::{Digest as _, Md5};
use obsr_db::events::{self, NewEvent};
use obsr_db::source::packages::{PackageRepository, PgPackages};
use obsr_db::source::prjconf::{PgProjectConfigs, ProjectConfigRepository};
use obsr_db::source::projects::{PgProjects, ProjectRepository};
use obsr_db::source::revisions::{
    NewRevision, PgSources, RevisionSelector, SourceError, SourceRepository, SourceRevision,
    TreeEntry,
};
use obsr_filestore::StoreError;
use obsr_model::events::{EventPayload, SourceChange, SourceChangedV1};
use obsr_model::types::{FileName, PackageName, ProjectName, Rev, SrcMd5, VRev};
use obsr_storage_client::server::auth::ServiceCaller;
use obsr_storage_client::server::response::ApiError;
use obsr_storage_client::v1::{
    CommitEntry, CommitFiles, CommitTarget, ExpandRequest, PackageCommitRequest as CommitRequest,
    PackageCommitResponse as CommitResponse,
};
use sha2::Sha256;
use sqlx::{PgConnection, PgTransaction};

use super::SrcstoreState;
use super::expand::expand_tree;
use super::routes::{PackagePath, blob_path, invalid_path, lower_hex, store_error};
use super::state::{database_error, not_found};
use crate::commitinfo::{self, CommitInfo};
use crate::manifest::tree_digest;
use crate::revision::next_vrev;

#[cfg(test)]
#[path = "commit_race_pg.rs"]
mod commit_race_pg;

pub(super) async fn commit(
    _caller: ServiceCaller,
    State(state): State<SrcstoreState>,
    path: PackagePath,
    request: Result<Json<CommitRequest>, JsonRejection>,
) -> Result<Json<CommitResponse>, ApiError> {
    let Path((project, package)) = path.map_err(invalid_path)?;
    let Json(request) = request.map_err(|error| {
        ApiError::new(
            error.status(),
            "invalid_commit",
            "invalid source commit document",
        )
    })?;
    let change = Commit {
        state: &state,
        project: &project,
        package: &package,
        request,
    };
    change.run().await.map(Json)
}

struct Commit<'a> {
    state: &'a SrcstoreState,
    project: &'a ProjectName,
    package: &'a PackageName,
    request: CommitRequest,
}

struct Seed {
    info: CommitInfo,
    has_link: bool,
}

struct Snapshot {
    old: Vec<TreeEntry>,
    staged: Vec<TreeEntry>,
    config: Option<String>,
}

struct Draft {
    head: Option<(Rev, SrcMd5)>,
    head_is_link: bool,
    upload: Option<SrcMd5>,
    head_bound: bool,
    entries: Vec<TreeEntry>,
    prepared: Option<Prepared>,
    expansion: Option<Expansion>,
}

// A broken link was still attempted: its replacement is allowed without a floor.
struct Expansion {
    floor: Option<VRev>,
    entries: Vec<TreeEntry>,
}

struct Prepared {
    staged: Option<Seed>,
    current: Seed,
}

impl Prepared {
    fn first(&self) -> &Seed {
        self.staged.as_ref().unwrap_or(&self.current)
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
    async fn run(&self) -> Result<CommitResponse, ApiError> {
        let (listed, removed) = match &self.request.files {
            CommitFiles::Full(entries) => (entries.as_slice(), &[][..]),
            CommitFiles::Delta { put, delete } => (put.as_slice(), delete.as_slice()),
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
        let pool = self.state.db().pool();
        let mut conn = pool.acquire().await.map_err(database_error)?;
        let project = PgProjects
            .get_by_name(&mut conn, self.project)
            .await
            .map_err(database_error)?;
        let project = self.state.require_owner(project)?;
        let package_id = PgPackages
            .get_by_name(&mut conn, project.id, self.package)
            .await
            .map_err(database_error)?
            .ok_or_else(|| not_found("package_not_found", "source package not found"))?
            .id;

        // Retry against the same package identity, even if its name is reused.
        let mut attempt = 1;
        loop {
            let draft = match self.draft(project.id, package_id, listed, conn).await? {
                Ok(draft) => draft,
                Err(missing) => return Ok(missing),
            };
            if let Some(response) = self.apply(project.id, package_id, draft, attempt).await? {
                return Ok(response);
            }
            attempt += 1;
            conn = pool.acquire().await.map_err(database_error)?;
        }
    }

    async fn draft(
        &self,
        project_id: i64,
        package_id: i64,
        listed: &[CommitEntry],
        mut conn: sqlx::pool::PoolConnection<sqlx::Postgres>,
    ) -> Result<Result<Draft, CommitResponse>, ApiError> {
        // Read and hash blobs without holding a package row lock or a pool connection.
        // The previous tree is also used to validate an already-present file without a SHA.
        let revision = self.request.target == CommitTarget::Revision
            && !matches!(self.request.files, CommitFiles::DeleteUpload);
        let (head, upload) = if listed.is_empty() && !revision {
            (None, None)
        } else {
            let head = PgSources
                .get_revision(&mut conn, package_id, RevisionSelector::Latest)
                .await
                .map_err(source_error)?;
            // withvalidate trusts checked-in sources (including an expanded link), not the
            // upload tree. Otherwise the upload tree can supply already-registered digests.
            let upload = if self.request.validate && !revision {
                None
            } else {
                PgSources
                    .get_upload(&mut conn, package_id)
                    .await
                    .map_err(source_error)?
            };
            (head, upload)
        };
        let head = head.map(|rev| (rev.rev, rev.srcmd5));
        let head_digest = head.as_ref().map(|(_, digest)| digest);
        let snapshot = self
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
            Some(self.expanded_entries(package_id, digest).await?)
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

        let (entries, prepared) = if revision {
            self.check_expected(head.as_ref().map(|(rev, _)| *rev))?;
            if self.isolates_upload() && upload.is_some() {
                return Err(upload_pending());
            }
            let (entries, prepared) = self.prepare(snapshot, upload.as_ref(), puts).await?;
            if let Some(digest) = link
                && !prepared.first().has_link
                && expansion.is_none()
            {
                expansion = Some(self.floor_expansion(digest).await);
            }
            (entries, Some(prepared))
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
        }))
    }

    async fn snapshot(
        &self,
        conn: &mut PgConnection,
        project_id: i64,
        package_id: i64,
        head: Option<&SrcMd5>,
        upload: Option<&SrcMd5>,
    ) -> Result<Snapshot, ApiError> {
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
                .map(|config| config.content)
        } else {
            None
        };
        Ok(Snapshot {
            old,
            staged,
            config,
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
        if attempt == FINAL_ROUND
            && draft.head_is_link
            && draft.expansion.is_none()
            && let Some(digest) = draft.digest()
        {
            draft.expansion = Some(self.floor_expansion(digest).await);
        }
        let mut tx = self
            .state
            .db()
            .pool()
            .begin()
            .await
            .map_err(database_error)?;
        let mut head = PgSources
            .lock_for_commit(&mut tx, package_id)
            .await
            .map_err(source_error)?;
        let locked_head = head.as_ref().map(|rev| rev.rev);
        self.check_expected(locked_head)?;
        if matches!(self.request.files, CommitFiles::DeleteUpload) {
            PgSources
                .clear_upload(&mut tx, package_id)
                .await
                .map_err(source_error)?;
            tx.commit().await.map_err(database_error)?;
            return Ok(Some(CommitResponse::UploadDeleted));
        }
        let upload = PgSources
            .get_upload(&mut tx, package_id)
            .await
            .map_err(source_error)?;
        // An upload staged after drafting is a conflict, not a reason to rebase.
        if self.isolates_upload() && upload.is_some() {
            tx.rollback().await.map_err(database_error)?;
            return Err(upload_pending());
        }
        let digest = head.as_ref().map(|rev| &rev.srcmd5);
        let mut floor = None;
        if draft.prepared.is_some() {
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
            if matches!(self.request.files, CommitFiles::Delta { .. }) {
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
        let srcmd5 = tree_digest(&entries);
        PgSources
            .put_tree(&mut tx, package_id, &srcmd5, &entries)
            .await
            .map_err(source_error)?;
        let revision = match prepared {
            None => {
                PgSources
                    .set_upload(&mut tx, package_id, &srcmd5)
                    .await
                    .map_err(source_error)?;
                None
            }
            Some(plan) => {
                // Only commitfilelist autocommits the old staged revision; direct PUT/DELETE
                // already include it as the base, and cmd=commit is itself the upload commit.
                if let (Some(staged), Some(upload)) = (plan.staged, upload) {
                    head = Some(
                        self.insert(
                            &mut tx,
                            package_id,
                            head.as_ref(),
                            &upload,
                            (staged.info, floor.take()),
                            Some("autocommit update revision"),
                        )
                        .await?,
                    );
                }
                Some(
                    self.insert(
                        &mut tx,
                        package_id,
                        head.as_ref(),
                        &srcmd5,
                        (plan.current.info, floor),
                        self.request.comment.as_deref(),
                    )
                    .await?
                    .rev,
                )
            }
        };
        tx.commit().await.map_err(database_error)?;
        Ok(Some(CommitResponse::Committed { revision, srcmd5 }))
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
            CommitFiles::Full(entries) => entries.as_slice(),
            CommitFiles::Delta { put, .. } => {
                // Discard inherited entries, retaining just the inspected blobs.
                let names: HashSet<_> = put.iter().map(|entry| entry.name.as_str()).collect();
                puts.retain(|file| names.contains(file.name()));
                put.as_slice()
            }
            CommitFiles::Upload => {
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
        let (entries, prepared) = self.prepare(snapshot, upload, puts).await?;
        let floor = if link && !prepared.first().has_link {
            expansion.ok_or_else(need_expansion)?.floor.clone()
        } else {
            None
        };
        draft.entries = entries;
        draft.prepared = Some(prepared);
        Ok(Ok(floor))
    }

    fn isolates_upload(&self) -> bool {
        self.request.target == CommitTarget::Revision
            && self.request.expected_rev.is_some()
            && matches!(
                self.request.files,
                CommitFiles::Full(_) | CommitFiles::Delta { .. }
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
        } = snapshot;
        let config = Arc::new(commitinfo::config(config).await?);
        // Only the first predecessor in an autocommit pair has a persisted
        // revision to expand. The staged tree has no revision until insert.
        let autocommit = if matches!(self.request.files, CommitFiles::Full(_))
            && upload.is_some()
            && !self.isolates_upload()
        {
            Some(Seed {
                info: commitinfo::probe(self.state, self.package, &staged, &config).await?,
                has_link: has_link(&staged),
            })
        } else {
            None
        };
        let base = if upload.is_some() { staged } else { old };
        let entries = compose_entries(&self.request.files, base, puts)?;
        let current = Seed {
            info: commitinfo::probe(self.state, self.package, &entries, &config).await?,
            has_link: has_link(&entries),
        };
        Ok((
            entries,
            Prepared {
                staged: autocommit,
                current,
            },
        ))
    }

    async fn floor_expansion(&self, digest: &SrcMd5) -> Expansion {
        // OBS permits replacing a broken link even when it cannot be expanded.
        let result = expand_tree(
            self.state,
            self.project,
            self.package,
            ExpandRequest {
                srcmd5: digest.clone(),
                linkrev: None,
            },
        )
        .await
        .ok();
        Expansion {
            floor: result.filter(|r| r.error.is_none()).and_then(|r| r.vrev),
            entries: Vec::new(),
        }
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
        if result.error.is_some() {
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
        srcmd5: &SrcMd5,
        (info, floor): (CommitInfo, Option<VRev>),
        comment: Option<&str>,
    ) -> Result<SourceRevision, ApiError> {
        let version = info.version.as_deref();
        let vrev = if let Some(version) = version {
            let matching = PgSources
                .last_revision_with_version(tx, package_id, version)
                .await
                .map_err(source_error)?;
            let previous = head.filter(|head| {
                head.version
                    .as_deref()
                    .is_some_and(|old| (old == "unknown") != (version == "unknown"))
            });
            Some(next_vrev(
                matching.as_ref().and_then(|rev| rev.vrev.as_ref()),
                info.release.as_deref(),
                previous.and_then(|rev| rev.vrev.as_ref()),
                previous.and(floor.as_ref()).map(VRev::as_str),
            ))
        } else {
            None
        };
        let rev = head
            .map_or(0, |head| head.rev.get())
            .checked_add(1)
            .map(Rev::new)
            .ok_or_else(|| conflict("revision_exhausted", "no revision numbers remain"))?;
        let revision = PgSources
            .insert_revision(
                tx,
                package_id,
                NewRevision {
                    rev,
                    vrev: vrev.as_ref(),
                    srcmd5,
                    version,
                    user_login: &self.request.user,
                    comment,
                    request_id: self.request.request_id,
                },
                None,
            )
            .await
            .map_err(source_error)?;
        let mut payload = SourceChangedV1::new(
            self.project.clone(),
            self.package.clone(),
            SourceChange::Commit,
        );
        payload.rev = Some(rev);
        payload.srcmd5 = Some(srcmd5.clone());
        let payload = serde_json::to_value(payload).map_err(database_error)?;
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
        .map_err(database_error)?;
        Ok(revision)
    }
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
        CommitFiles::Full(_) => Ok(puts),
        CommitFiles::Upload => Ok(base),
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
    use super::*;

    fn seed(has_link: bool) -> Seed {
        Seed {
            info: CommitInfo {
                version: None,
                release: None,
            },
            has_link,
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
                staged: Some(seed(staged_link)),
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
