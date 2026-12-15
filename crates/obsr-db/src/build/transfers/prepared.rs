//! Validation of source snapshots attested by srcstore for a release attempt.

use std::collections::{HashMap, HashSet, hash_map::Entry};

use md5::{Digest as _, Md5 as Md5Hasher};
use obsr_model::types::{FileName, Md5, PackageName, Sha256, SrcMd5, TransferKind};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, PgTransaction, types::Json};

use crate::build::binaries::BinaryOrigin;
use crate::source::revisions::{
    PgSources, PseudoEntry, RevisionSelector, SourceRepository, SourceRevision, TreeEntry,
};

use super::{
    Conflict, Fenced, InvalidInput, Transfer, TransferError, TransferInput,
    inputs::{self, LoadedInput},
};

/// A verified file in the self-contained destination snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreparedFile {
    /// File name in the destination manifest.
    pub name: FileName,
    /// File digest used in the OBS manifest.
    pub md5: Md5,
    /// File contents attested by srcstore.
    pub sha256: Sha256,
    /// File size in bytes.
    pub size: u64,
}

impl From<&PreparedFile> for TreeEntry {
    fn from(file: &PreparedFile) -> Self {
        Self::File {
            name: file.name.clone(),
            md5: file.md5.clone(),
            sha256: file.sha256.clone(),
            size: file.size,
        }
    }
}

/// Srcstore's attestation of a complete destination tree for a release attempt.
///
/// The effective source key identifies the successful build input; it need not
/// hash the files. The destination key is always the hash of the file manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreparedTree {
    /// Transfer identity.
    pub transfer_id: i64,
    /// Lease attempt that staged and verified these bytes.
    pub attempt: i64,
    /// Destination project identity.
    pub target_project_id: i64,
    /// Destination base package, without an added flavor suffix.
    pub target_package: PackageName,
    /// Expected destination package incarnation, or none to create it.
    pub expected_package_id: Option<i64>,
    /// Expected destination head, or none for an empty history.
    pub expected_head_id: Option<i64>,
    /// Source package incarnation.
    pub source_package_id: i64,
    /// Source revision identity.
    pub source_revision_id: i64,
    /// Unexpanded source revision checksum.
    pub raw_srcmd5: SrcMd5,
    /// Exact source tree key used by the successful build.
    pub effective_srcmd5: SrcMd5,
    /// Destination content checksum, independent of any source markers.
    pub target_srcmd5: SrcMd5,
    /// Complete real file manifest, without package-private pseudo-entries.
    pub files: Vec<PreparedFile>,
}

impl PreparedTree {
    /// Hashes the bytewise filename-ordered OBS manifest, regardless of input order.
    ///
    /// # Errors
    /// Returns an invalid receipt error for duplicate filenames.
    pub fn content_digest(files: &[PreparedFile]) -> Result<SrcMd5, TransferError> {
        file_digest(files, None)
    }
}

pub(super) async fn validate_set<'trees>(
    tx: &mut PgTransaction<'_>,
    transfer: &Transfer,
    trees: &'trees [PreparedTree],
) -> Result<Vec<Option<&'trees PreparedTree>>, TransferError> {
    validate(tx, transfer, trees, None).await
}

/// Reuses the already checked originals and origins from settlement, in plan input order.
pub(super) async fn validate_set_with_inputs<'trees>(
    tx: &mut PgTransaction<'_>,
    transfer: &Transfer,
    trees: &'trees [PreparedTree],
    loaded: &[LoadedInput],
) -> Result<Vec<Option<&'trees PreparedTree>>, TransferError> {
    validate(tx, transfer, trees, Some(loaded)).await
}

async fn validate<'trees>(
    tx: &mut PgTransaction<'_>,
    transfer: &Transfer,
    trees: &'trees [PreparedTree],
    loaded: Option<&[LoadedInput]>,
) -> Result<Vec<Option<&'trees PreparedTree>>, TransferError> {
    let plan = &transfer.plan;
    if plan.kind == TransferKind::Aggregate {
        return if trees.is_empty() {
            Ok(vec![None; plan.targets.len()])
        } else {
            Err(InvalidInput)
        };
    }

    if trees.is_empty() {
        return Err(InvalidInput);
    }
    let revision = PgSources
        .get_revision(tx, plan.source_package_id, RevisionSelector::Latest)
        .await?
        .filter(|revision| revision.id == plan.source_revision_id)
        .ok_or(Conflict)?;
    let raw = get_tree(tx, revision.package_id, &revision.srcmd5).await?;
    let marked = marker(&raw, PseudoEntry::Service);
    require_markers(&raw, &[PseudoEntry::Service])?;
    let virtual_source = marked.is_some() || has_file(&raw, "_link");
    let target_name: String = sqlx::query_scalar!(
        r#"SELECT COALESCE(releasename, name) AS "name!"
           FROM packages WHERE id = $1 AND deleted_at IS NULL"#,
        revision.package_id,
    )
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(Conflict)?;
    let repositories: Vec<_> = plan
        .targets
        .iter()
        .map(|target| target.repository_id)
        .collect();
    let rows = sqlx::query!(
        "SELECT r.id, r.project_id FROM repositories r
         JOIN projects p ON p.id = r.project_id AND p.deleted_at IS NULL
         WHERE r.id = ANY($1)",
        &repositories,
    )
    .fetch_all(&mut **tx)
    .await?;
    let projects: HashMap<_, _> = rows.into_iter().map(|r| (r.id, r.project_id)).collect();

    // One snapshot per destination base package, possibly repeated when read
    // back from the canonical per-target rows.
    let mut by_project = HashMap::new();
    for tree in trees {
        if tree.transfer_id != transfer.id || tree.attempt != transfer.attempt {
            return Err(Fenced);
        }
        if tree.source_package_id != revision.package_id
            || tree.source_revision_id != revision.id
            || tree.raw_srcmd5 != revision.srcmd5
            || tree.target_package.as_str() != target_name
        {
            return Err(InvalidInput);
        }
        match by_project.entry(tree.target_project_id) {
            Entry::Vacant(entry) => {
                entry.insert((tree, false));
            }
            Entry::Occupied(entry) if entry.get().0 == tree => {}
            Entry::Occupied(_) => return Err(InvalidInput),
        }
    }

    let service = if let Some(mark) = marked {
        Some(service_result(tx, &revision, &raw, mark).await?)
    } else {
        None
    };
    let mut aligned = Vec::with_capacity(plan.targets.len());
    let mut input_keys = vec![None; plan.inputs.len()];
    for target in &plan.targets {
        let project_id = projects.get(&target.repository_id).ok_or(Conflict)?;
        let (tree, used) = by_project.get_mut(project_id).ok_or(InvalidInput)?;
        let tree = *tree;
        if (tree.expected_package_id, tree.expected_head_id) != (target.package_id, target.head_id)
        {
            return Err(InvalidInput);
        }
        if !*used {
            let expanded;
            let expected = if !virtual_source {
                if tree.effective_srcmd5 != revision.srcmd5 {
                    return Err(InvalidInput);
                }
                raw.as_slice()
            } else if let Some((key, entries)) = service.as_ref()
                && key == &tree.effective_srcmd5
            {
                entries.as_slice()
            } else {
                let (local_key, local) = service
                    .as_ref()
                    .map_or((&revision.srcmd5, raw.as_slice()), |(key, entries)| {
                        (key, entries.as_slice())
                    });
                if !has_file(local, "_link") {
                    return Err(InvalidInput);
                }
                expanded = get_tree(tx, revision.package_id, &tree.effective_srcmd5).await?;
                validate_link(&expanded, &tree.effective_srcmd5, local_key)?;
                expanded.as_slice()
            };
            if virtual_source && (has_file(expected, "_link") || has_file(expected, "_linkerror")) {
                return Err(InvalidInput);
            }
            validate_files(tree, expected)?;
            *used = true;
        }
        if virtual_source {
            for &index in &target.inputs {
                match input_keys[index] {
                    Some(key) if key != &tree.effective_srcmd5 => return Err(Conflict),
                    Some(_) => {}
                    None => {
                        validate_origins(
                            tx,
                            &plan.inputs[index],
                            &revision,
                            tree,
                            loaded.map(|inputs| &inputs[index]),
                        )
                        .await?;
                        input_keys[index] = Some(&tree.effective_srcmd5);
                    }
                }
            }
        }
        aligned.push(Some(tree));
    }
    if by_project.values().any(|(_, used)| !used) {
        return Err(InvalidInput);
    }
    Ok(aligned)
}

async fn validate_origins(
    tx: &mut PgTransaction<'_>,
    input: &TransferInput,
    revision: &SourceRevision,
    tree: &PreparedTree,
    loaded: Option<&LoadedInput>,
) -> Result<(), TransferError> {
    if input.package_id != revision.package_id || input.revision_id != revision.id {
        return Err(InvalidInput);
    }
    let fetched;
    let (live, origins) = if let Some(loaded) = loaded {
        loaded
    } else {
        fetched = inputs::load_with_origins(tx, input).await?;
        &fetched
    };
    let mut jobs = HashSet::new();
    let mut releases = HashSet::new();
    for (file, origin) in live.iter().zip(origins) {
        if let Some(origin) = origin {
            if !releases.insert((origin.transfer_id, origin.position)) {
                continue;
            }
            // A committed release proves the tree written at its destination,
            // not the source checksum of the original job (possibly purged).
            let prior = sqlx::query_scalar!(
                r#"SELECT dst.prepared_tree AS "tree!: Json<PreparedTree>"
                   FROM artifact_transfer_targets dst
                   JOIN artifact_transfers op ON op.id = dst.transfer_id
                   WHERE dst.transfer_id = $1 AND dst.position = $2 AND op.attempt = $3
                     AND op.kind = 'release' AND op.state = 'committed'
                     AND dst.prepared_tree IS NOT NULL"#,
                origin.transfer_id,
                origin.position,
                origin.attempt,
            )
            .fetch_optional(&mut **tx)
            .await?
            .ok_or(Conflict)?
            .0;
            if prior.transfer_id != origin.transfer_id
                || prior.attempt != origin.attempt
                || prior.target_srcmd5 != revision.srcmd5
                || prior.target_srcmd5 != tree.effective_srcmd5
                || prior.files != tree.files
            {
                return Err(Conflict);
            }
        } else {
            let BinaryOrigin::Job { id, attempt } = file.origin else {
                return Err(Conflict);
            };
            if !jobs.insert((id, attempt)) {
                continue;
            }
            let attempt = i32::try_from(attempt.get()).map_err(|_| Conflict)?;
            // inputs::load already matched this exact file to the winning job
            // and revision; now also pin the stable producer and expanded key.
            let valid = sqlx::query_scalar!(
                r#"SELECT EXISTS (
                       SELECT FROM build_jobs j
                       JOIN build_job_producers p ON p.job_id = j.id
                       WHERE j.id = $1 AND j.attempt = $2 AND p.package_id = $3
                         AND j.srcmd5 = $4 AND (j.verifymd5 IS NULL OR j.verifymd5 = $5)
                   ) AS "valid!""#,
                id.get(),
                attempt,
                revision.package_id,
                tree.effective_srcmd5.as_str(),
                tree.target_srcmd5.as_str(),
            )
            .fetch_one(&mut **tx)
            .await?;
            if !valid {
                return Err(Conflict);
            }
        }
    }
    Ok(())
}

async fn service_result(
    conn: &mut PgConnection,
    revision: &SourceRevision,
    raw: &[TreeEntry],
    mark: &Md5,
) -> Result<(SrcMd5, Vec<TreeEntry>), TransferError> {
    let succeeded = sqlx::query_scalar!(
        r#"SELECT EXISTS (
               SELECT FROM source_service_runs
               WHERE package_id = $1 AND revision_id = $2 AND mark = $3 AND result = mark
           ) AS "succeeded!""#,
        revision.package_id,
        revision.id,
        mark.as_str(),
    )
    .fetch_one(&mut *conn)
    .await?;
    if !succeeded {
        return Err(Conflict);
    }
    let key = mark.clone().into();
    let result = get_tree(conn, revision.package_id, &key).await?;
    require_markers(&result, &[PseudoEntry::LService, PseudoEntry::LxService])?;
    if marker(&result, PseudoEntry::LService).map(Md5::as_str) != Some(revision.srcmd5.as_str()) {
        return Err(InvalidInput);
    }

    let linked = marker(&result, PseudoEntry::LxService);
    if has_file(raw, "_link") != linked.is_some() {
        return Err(InvalidInput);
    }
    if let Some(linked) = linked {
        // srcstore freezes the pre-service expansion under this companion key
        // at enqueue. The result must not substitute a later linked input.
        let mut hash = Md5Hasher::new();
        hash.update(b"obsr.source-service.input.v1\0");
        hash.update(mark.as_str());
        let companion = get_tree(conn, revision.package_id, &finish_digest(hash)).await?;
        if marker(&companion, PseudoEntry::LxService) != Some(linked) {
            return Err(InvalidInput);
        }
        let linked_key = linked.clone().into();
        let entries = get_tree(conn, revision.package_id, &linked_key).await?;
        validate_link(&entries, &linked_key, &revision.srcmd5)?;
    }
    Ok((key, result))
}

async fn get_tree(
    conn: &mut PgConnection,
    package: i64,
    key: &SrcMd5,
) -> Result<Vec<TreeEntry>, TransferError> {
    PgSources
        .get_tree(conn, package, key)
        .await?
        .ok_or(Conflict)
}

fn validate_link(entries: &[TreeEntry], key: &SrcMd5, local: &SrcMd5) -> Result<(), TransferError> {
    require_markers(entries, &[PseudoEntry::Link, PseudoEntry::Local])?;
    let inner = marker(entries, PseudoEntry::Link).ok_or(InvalidInput)?;
    if marker(entries, PseudoEntry::Local).map(Md5::as_str) != Some(local.as_str())
        || key == local
        || key.as_str() == inner.as_str()
        || has_file(entries, "_link")
        || has_file(entries, "_linkerror")
    {
        return Err(InvalidInput);
    }
    // /LINK may be another package's exact expansion, or the empty tree for
    // missingok. The persisted root key binds it without consulting a HEAD.
    let mut hash = Md5Hasher::new();
    hash.update(inner.as_str());
    hash.update(b"  /LINK\n");
    hash.update(local.as_str());
    hash.update(b"  /LOCAL\n");
    if finish_digest(hash) != *key {
        return Err(InvalidInput);
    }
    Ok(())
}

fn marker(entries: &[TreeEntry], wanted: PseudoEntry) -> Option<&Md5> {
    entries.iter().find_map(|entry| match entry {
        TreeEntry::Pseudo { kind, md5 } if *kind == wanted => Some(md5),
        _ => None,
    })
}

fn require_markers(entries: &[TreeEntry], permitted: &[PseudoEntry]) -> Result<(), TransferError> {
    if entries
        .iter()
        .any(|entry| matches!(entry, TreeEntry::Pseudo { kind, .. } if !permitted.contains(kind)))
    {
        return Err(InvalidInput);
    }
    Ok(())
}

fn has_file(entries: &[TreeEntry], wanted: &str) -> bool {
    entries.iter().any(|entry| entry.name() == wanted)
}

fn validate_files(tree: &PreparedTree, expected: &[TreeEntry]) -> Result<(), TransferError> {
    if file_digest(&tree.files, Some(expected))? != tree.target_srcmd5 {
        return Err(InvalidInput);
    }
    Ok(())
}

fn file_digest(
    files: &[PreparedFile],
    expected: Option<&[TreeEntry]>,
) -> Result<SrcMd5, TransferError> {
    if files.is_sorted_by(|left, right| left.name <= right.name) {
        manifest_digest(files.iter(), expected)
    } else {
        let mut ordered: Vec<_> = files.iter().collect();
        ordered.sort_unstable_by_key(|file| file.name.as_str());
        manifest_digest(ordered.into_iter(), expected)
    }
}

fn manifest_digest<'file>(
    files: impl Iterator<Item = &'file PreparedFile>,
    expected: Option<&[TreeEntry]>,
) -> Result<SrcMd5, TransferError> {
    let mut stored = expected.map(|entries| {
        entries
            .iter()
            .filter(|entry| matches!(entry, TreeEntry::File { .. }))
    });
    let mut previous = None;
    let mut hash = Md5Hasher::new();
    for file in files {
        let name = file.name.as_str();
        if previous == Some(name) {
            return Err(InvalidInput);
        }
        if let Some(stored) = &mut stored
            && !matches!(stored.next(), Some(TreeEntry::File { name, md5, sha256, size })
                if *name == file.name && *md5 == file.md5 && *sha256 == file.sha256 && *size == file.size)
        {
            return Err(InvalidInput);
        }
        hash.update(file.md5.as_str());
        hash.update(b"  ");
        hash.update(name);
        hash.update(b"\n");
        previous = Some(name);
    }
    if stored.is_some_and(|mut entries| entries.next().is_some()) {
        return Err(InvalidInput);
    }
    Ok(finish_digest(hash))
}

fn finish_digest(hash: Md5Hasher) -> SrcMd5 {
    format!("{:032x}", u128::from_be_bytes(hash.finalize().into()))
        .parse()
        .expect("16 digest bytes form a valid source checksum")
}
