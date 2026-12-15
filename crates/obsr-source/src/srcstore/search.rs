use std::collections::hash_map::Entry;
use std::collections::{BTreeSet, HashMap};

use md5::{Digest as _, Md5};
use obsr_db::search::projection::{
    PgSearchProjection, ProjectionError, SourceChannel, SourceChannelBinary, SourceFacts,
    SourceIssue, SourceProjectionTarget, SourceVersion,
};
use obsr_db::source::packages::{PackageError, PackageRepository, PgPackages};
use obsr_db::source::projects::{PgProjects, ProjectError, ProjectRepository};
use obsr_db::source::revisions::{PgSources, SourceError, SourceRepository, TreeEntry};
use obsr_filestore::StoreError;
use obsr_model::types::{PackageName, Prp};
use sha2::Sha256;
use sqlx::PgConnection;
use tokio::io::AsyncReadExt as _;

use super::SrcstoreState;
use super::routes::{blob_path, lower_hex};
use crate::manifest::tree_digest;

mod parse;
#[cfg(test)]
mod tests;

// A revision can have many changelogs. Bound individual reads and total input
// independently so neither a large file nor many small files exhaust the worker.
const MAX_FILE_BYTES: u64 = 8 * 1024 * 1024;
const MAX_REVISION_BYTES: u64 = 32 * 1024 * 1024;
const READ_SNAPSHOT: &str = "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY";

/// A source revision could not be verified or its search facts could not be recorded.
#[derive(Debug, thiserror::Error)]
#[error(transparent)]
pub struct SourceProjectionError(#[from] Failure);

#[derive(Debug, thiserror::Error)]
enum Failure {
    #[error(transparent)]
    Database(#[from] sqlx::Error),
    #[error(transparent)]
    Package(#[from] PackageError),
    #[error(transparent)]
    Project(#[from] ProjectError),
    #[error(transparent)]
    Source(#[from] SourceError),
    #[error(transparent)]
    Projection(#[from] ProjectionError),
    #[error("source revision belongs to a different source shard")]
    WrongShard,
    #[error("registered source tree does not match the revision")]
    TreeMismatch,
    #[error("cannot resolve channel destination {0}")]
    Destination(String),
    #[error("cannot extract search facts from {name:?}: {error}")]
    Input {
        name: String,
        #[source]
        error: InputError,
    },
}

#[derive(Debug, thiserror::Error)]
enum InputError {
    #[error("source metadata exceeds the projection input budget")]
    TooLarge,
    #[error("invalid source blob path")]
    Path,
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Read(#[from] std::io::Error),
    #[error("source blob does not match its recorded length or digest")]
    BlobMismatch,
    #[error(transparent)]
    Worker(#[from] tokio::task::JoinError),
    #[error(transparent)]
    Parse(#[from] parse::Error),
}

impl SrcstoreState {
    /// Records search facts from the original tree of a fixed, live HEAD revision.
    ///
    /// Stale and already-complete versions are successful no-ops. A valid tree
    /// without issue or channel metadata records an empty batch; input failures never do.
    ///
    /// # Errors
    ///
    /// Returns an error when the revision belongs to a different source shard,
    /// inputs cannot be verified or interpreted, or a database operation fails.
    pub async fn project_search(
        &self,
        version: SourceVersion,
    ) -> Result<(), SourceProjectionError> {
        project_search(self, version).await.map_err(Into::into)
    }
}

async fn project_search(state: &SrcstoreState, version: SourceVersion) -> Result<(), Failure> {
    let pool = state.db().pool();
    let mut tx = pool.begin_with(READ_SNAPSHOT).await?;
    let Some(target) = PgSearchProjection
        .source_target(&mut tx, version.package_id)
        .await?
    else {
        return Ok(());
    };
    let Some(head) = target
        .head
        .as_ref()
        .filter(|head| head.revision_id == version.revision_id)
    else {
        return Ok(());
    };
    if target.src_shard_id != state.shard().id.0 {
        return Err(Failure::WrongShard);
    }
    if head.complete {
        return Ok(());
    }
    let entries = PgSources
        .get_tree(&mut tx, target.package_id, &head.srcmd5)
        .await?
        .ok_or(Failure::TreeMismatch)?;
    tx.commit().await?;
    if tree_digest(&entries) != head.srcmd5 {
        return Err(Failure::TreeMismatch);
    }

    // OBS Package#update_issue_list uses patchinfo instead of changelogs for
    // patchinfo packages, even when there are no <issue> elements at all.
    let patchinfo = entries.iter().find(|entry| entry.name() == "_patchinfo");
    let mut remaining = MAX_REVISION_BYTES;
    let mut issues = BTreeSet::new();
    let mut channel = None;
    for entry in &entries {
        let input = match entry.name() {
            "_patchinfo" => Input::Patchinfo,
            "_channel" => Input::Channel,
            name if patchinfo.is_none() && name.ends_with(".changes") => Input::Changes,
            _ => continue,
        };
        match read_input(state, &target.package, entry, input, &mut remaining)
            .await
            .map_err(|error| Failure::Input {
                name: entry.name().to_owned(),
                error,
            })? {
            Parsed::Issues(found) => issues.extend(found),
            Parsed::Channel(groups) => channel = Some(groups),
        }
    }

    let channel_name;
    let (channel_fact, binaries) = if let Some(groups) = &channel {
        // Release the first snapshot before volume I/O. Resolve the owner and
        // all channel destinations together so a recreated project cannot mix IDs.
        let mut tx = pool.begin_with(READ_SNAPSHOT).await?;
        let Some(owner) = PgSearchProjection
            .source_target(&mut tx, version.package_id)
            .await?
            .filter(|owner| {
                owner
                    .head
                    .as_ref()
                    .is_some_and(|head| head.revision_id == version.revision_id && !head.complete)
            })
        else {
            return Ok(());
        };
        channel_name = format!(
            "{}.{}",
            owner.package,
            owner.project.as_str().replace(':', "_")
        );
        let binaries = resolve_binaries(&mut tx, &owner, &channel_name, groups).await?;
        tx.commit().await?;
        (
            Some(SourceChannel {
                name: &channel_name,
            }),
            binaries,
        )
    } else {
        (None, Vec::new())
    };
    let issues: Vec<_> = issues
        .iter()
        .map(|(tracker, name)| SourceIssue { tracker, name })
        .collect();
    let mut tx = pool
        .begin_with("BEGIN ISOLATION LEVEL READ COMMITTED")
        .await?;
    match PgSearchProjection
        .record_source(
            &mut tx,
            version,
            SourceFacts {
                issues: &issues,
                channels: channel_fact.as_slice(),
                channel_binaries: &binaries,
            },
        )
        .await
    {
        Ok(_) => Ok(tx.commit().await?),
        Err(ProjectionError::Stale) => Ok(tx.rollback().await?),
        Err(error) => Err(error.into()),
    }
}

#[derive(Clone, Copy)]
enum Input {
    Changes,
    Patchinfo,
    Channel,
}

enum Parsed {
    Issues(BTreeSet<parse::Issue>),
    Channel(Vec<parse::BinaryList>),
}

async fn read_input(
    state: &SrcstoreState,
    package: &PackageName,
    entry: &TreeEntry,
    input: Input,
    remaining: &mut u64,
) -> Result<Parsed, InputError> {
    let TreeEntry::File {
        name,
        md5,
        sha256,
        size,
    } = entry
    else {
        return Err(InputError::BlobMismatch);
    };
    if *size > MAX_FILE_BYTES || *size > *remaining {
        return Err(InputError::TooLarge);
    }
    *remaining -= *size;
    let permit = super::cpu::acquire().await;
    let path = blob_path(package, md5, name).map_err(|_| InputError::Path)?;
    let reader = state.volume().open_object(&path).await?;
    if reader.len() != *size {
        return Err(InputError::BlobMismatch);
    }
    let len = usize::try_from(*size).expect("bounded metadata size fits usize");
    let mut data = Vec::with_capacity(len + 1);
    tokio::fs::File::from_std(reader.into_file())
        .take(*size + 1)
        .read_to_end(&mut data)
        .await?;
    if data.len() != len {
        return Err(InputError::BlobMismatch);
    }
    let md5 = md5.clone();
    let sha256 = sha256.clone();
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        if lower_hex(&Md5::digest(&data)) != md5.as_str()
            || lower_hex(&Sha256::digest(&data)) != sha256.as_str()
        {
            return Err(InputError::BlobMismatch);
        }
        Ok(match input {
            Input::Changes => Parsed::Issues(parse::changes(&data)?),
            Input::Patchinfo => Parsed::Issues(parse::patchinfo(&data)?),
            Input::Channel => Parsed::Channel(parse::channel(&data)?),
        })
    })
    .await?
}

async fn resolve_binaries<'a>(
    conn: &mut PgConnection,
    owner: &SourceProjectionTarget,
    channel: &'a str,
    lists: &'a [parse::BinaryList],
) -> Result<Vec<SourceChannelBinary<'a>>, Failure> {
    let mut projects = HashMap::new();
    let mut packages = HashMap::new();
    let mut repositories = HashMap::new();
    let mut binaries = BTreeSet::new();
    for list in lists {
        for binary in &list.binaries {
            let arch = binary
                .binaryarch
                .as_deref()
                .or(binary.arch.as_deref())
                .or(list.arch.as_deref());
            let project = binary
                .project
                .as_ref()
                .or(list.project.as_ref())
                .unwrap_or(&owner.project);
            let repository = binary.repository.as_ref().or(list.repository.as_ref());
            let package_id = if let Some(package) = &binary.package {
                let project_id = if project == &owner.project {
                    owner.project_id
                } else {
                    match projects.entry(project) {
                        Entry::Occupied(entry) => *entry.get(),
                        Entry::Vacant(entry) => {
                            let id = PgProjects
                                .get_by_name(conn, project)
                                .await?
                                .ok_or_else(|| Failure::Destination(project.to_string()))?
                                .id;
                            *entry.insert(id)
                        }
                    }
                };
                Some(match packages.entry((project_id, package)) {
                    Entry::Occupied(entry) => *entry.get(),
                    Entry::Vacant(entry) => {
                        let id = PgPackages
                            .get_by_name(conn, project_id, package)
                            .await?
                            .ok_or_else(|| Failure::Destination(format!("{project}/{package}")))?
                            .id;
                        *entry.insert(id)
                    }
                })
            } else {
                None
            };
            let repository_id = if let Some(repository) = repository {
                Some(match repositories.entry((project, repository)) {
                    Entry::Occupied(entry) => *entry.get(),
                    Entry::Vacant(entry) => {
                        let prp = Prp::new(project.clone(), repository.clone());
                        let id = PgSearchProjection
                            .repository_id(conn, &prp)
                            .await?
                            .ok_or_else(|| Failure::Destination(prp.to_string()))?;
                        *entry.insert(id)
                    }
                })
            } else {
                None
            };
            binaries.insert((binary.name.as_str(), arch, package_id, repository_id));
        }
    }
    Ok(binaries
        .into_iter()
        .map(
            |(name, arch, destination_package_id, destination_repository_id)| SourceChannelBinary {
                channel_name: channel,
                name,
                arch,
                destination_package_id,
                destination_repository_id,
            },
        )
        .collect())
}
