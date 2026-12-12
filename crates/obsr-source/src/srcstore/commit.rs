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
    expanded: Option<VRev>,
}

struct Snapshot {
    head: Option<SourceRevision>,
    upload: Option<SrcMd5>,
    old: Vec<TreeEntry>,
    staged: Vec<TreeEntry>,
    config: Option<String>,
}

struct Prepared {
    head: Option<Rev>,
    upload: Option<SrcMd5>,
    staged: Option<Seed>,
    current: Seed,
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
        for attempt in 1..=3 {
            if let Some(response) = self.attempt(project.id, package_id, listed, conn).await? {
                return Ok(response);
            }
            if attempt == 3 {
                break;
            }
            conn = pool.acquire().await.map_err(database_error)?;
        }
        Err(conflict(
            "stale_revision",
            "sources changed during commit preparation",
        ))
    }

    // None means that a competing commit invalidated the prepared trees.
    async fn attempt(
        &self,
        project_id: i64,
        package_id: i64,
        listed: &[CommitEntry],
        mut conn: sqlx::pool::PoolConnection<sqlx::Postgres>,
    ) -> Result<Option<CommitResponse>, ApiError> {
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
        let head_digest = head.as_ref().map(|rev| &rev.srcmd5);
        let old = if revision || self.request.validate || upload.is_none() {
            read_tree(&mut conn, package_id, head_digest).await?
        } else {
            Vec::new()
        };
        let staged = read_tree(&mut conn, package_id, upload.as_ref()).await?;
        let config = if revision {
            PgProjectConfigs
                .get(&mut conn, project_id, None)
                .await
                .map_err(database_error)?
                .map(|config| config.content)
        } else {
            None
        };
        drop(conn);
        let mut puts = Vec::with_capacity(listed.len());
        let mut missing = Vec::new();
        if !listed.is_empty() {
            let known_tree = if self.request.validate || upload.is_none() {
                &old
            } else {
                &staged
            };
            let expanded =
                if self.request.validate && old.iter().any(|entry| entry.name() == "_link") {
                    let srcmd5 = head_digest.expect("a nonempty tree has a source digest");
                    self.expanded_entries(package_id, srcmd5).await?
                } else {
                    Vec::new()
                };
            for entry in listed {
                let known = find_entry(known_tree, entry).or_else(|| find_entry(&expanded, entry));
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
            return Ok(Some(CommitResponse::Missing { entries: missing }));
        }

        let prior_head = head.as_ref().map(|rev| rev.rev);
        let (entries, prepared) = if revision {
            self.check_expected(prior_head)?;
            let snapshot = Snapshot {
                head,
                upload,
                old,
                staged,
                config,
            };
            let (entries, prepared) = self.prepare(snapshot, puts).await?;
            (entries, Some(prepared))
        } else {
            (puts, None)
        };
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
        let entries = if let Some(plan) = &prepared {
            if plan.head != locked_head || plan.upload != upload {
                tx.rollback().await.map_err(database_error)?;
                return Ok(None);
            }
            entries
        } else {
            if self.request.validate && !listed.is_empty() && prior_head != locked_head {
                return Err(conflict(
                    "stale_revision",
                    "sources changed during file validation",
                ));
            }
            let base = upload
                .as_ref()
                .or_else(|| head.as_ref().map(|rev| &rev.srcmd5));
            if matches!(self.request.files, CommitFiles::Delta { .. }) {
                compose_entries(
                    &self.request.files,
                    read_tree(&mut tx, package_id, base).await?,
                    entries,
                )?
            } else {
                entries
            }
        };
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
                            staged,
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
                        plan.current,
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
        puts: Vec<TreeEntry>,
    ) -> Result<(Vec<TreeEntry>, Prepared), ApiError> {
        let Snapshot {
            head,
            upload,
            old,
            staged,
            config,
        } = snapshot;
        let config = Arc::new(commitinfo::config(config).await?);
        let mut link = head
            .as_ref()
            .filter(|_| old.iter().any(|entry| entry.name() == "_link"));
        // Only the first predecessor in an autocommit pair has a persisted
        // revision to expand. The staged tree has no revision until insert.
        let autocommit = if matches!(self.request.files, CommitFiles::Full(_)) && upload.is_some() {
            Some(Seed {
                info: commitinfo::probe(self.state, self.package, &staged, &config).await?,
                expanded: self.unlink_floor(link.take(), &staged).await,
            })
        } else {
            None
        };
        let base = if upload.is_some() { staged } else { old };
        let entries = compose_entries(&self.request.files, base, puts)?;
        let current = Seed {
            info: commitinfo::probe(self.state, self.package, &entries, &config).await?,
            expanded: self.unlink_floor(link, &entries).await,
        };
        Ok((
            entries,
            Prepared {
                head: head.map(|rev| rev.rev),
                upload,
                staged: autocommit,
                current,
            },
        ))
    }

    async fn unlink_floor(
        &self,
        link: Option<&SourceRevision>,
        entries: &[TreeEntry],
    ) -> Option<VRev> {
        let link = link?;
        if entries.iter().any(|entry| entry.name() == "_link") {
            return None;
        }
        // OBS permits replacing a broken link even when it cannot be expanded.
        let result = expand_tree(
            self.state,
            self.project,
            self.package,
            ExpandRequest {
                srcmd5: link.srcmd5.clone(),
                linkrev: None,
            },
        )
        .await
        .ok()?;
        result.vrev.filter(|_| result.error.is_none())
    }

    async fn expanded_entries(
        &self,
        package_id: i64,
        srcmd5: &SrcMd5,
    ) -> Result<Vec<TreeEntry>, ApiError> {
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
            return Ok(Vec::new());
        }
        let mut conn = self
            .state
            .db()
            .pool()
            .acquire()
            .await
            .map_err(database_error)?;
        read_tree(&mut conn, package_id, Some(&result.xsrcmd5)).await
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
        seed: Seed,
        comment: Option<&str>,
    ) -> Result<SourceRevision, ApiError> {
        let version = seed.info.version.as_deref();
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
                seed.info.release.as_deref(),
                previous.and_then(|rev| rev.vrev.as_ref()),
                previous.and(seed.expanded.as_ref()).map(VRev::as_str),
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

fn conflict(code: &'static str, message: impl Into<String>) -> ApiError {
    ApiError::new(StatusCode::CONFLICT, code, message)
}

fn bad_request(code: &'static str, message: impl Into<String>) -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, code, message)
}
