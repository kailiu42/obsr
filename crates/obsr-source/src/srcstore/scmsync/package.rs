use std::collections::{BTreeMap, BTreeSet, HashSet};

use axum::Json;
use axum::body::Body;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use futures_util::{StreamExt as _, TryStreamExt as _};
use md5::{Digest as _, Md5 as Md5Hasher};
use obsr_config::sections::SourceServiceLimits;
use obsr_db::source::packages::{PackageError, PackageRepository, PgPackages};
use obsr_db::source::projects::{PgProjects, ProjectError, ProjectRepository};
use obsr_db::source::revisions::{PgSources, SourceRepository, TreeEntry};
use obsr_db::source::scm::queue::{self, ActiveScmClaim};
use obsr_filestore::{StoreError, VolumePath, WriteOutcome};
use obsr_model::types::{
    FileName, FlagKind, FlagState, Md5, MultibuildName, PackageName, ProjectName,
};
use obsr_proto::dataplane::REPR_DIGEST;
use obsr_storage_client::BlobInfo;
use obsr_storage_client::server::response::ApiError;
use obsr_storage_client::v1::collaboration::{MAX_AGGREGATE_BYTES, SourcePackage};
use obsr_storage_client::v1::decode_repr_digest;
use obsr_storage_client::v1::scmsync::{
    ScmsyncFile, ScmsyncManifest, ScmsyncMissing, ScmsyncPackage, ScmsyncRejection,
};
use serde::Deserialize;
use sha2::Sha256;
use sqlx::PgTransaction;

use super::commit::as_storage;
use super::{TxError, commit, lock_project, recheck, reject, storage};
use crate::srcstore::routes::{blob_path, lower_hex, package_dir};
use crate::srcstore::{BytesWritten, SrcstoreState, expand, multibuild};

const MAX_ATTEMPTS: usize = 3;
const MAX_AGGREGATE_INPUTS: usize = 1024;
const AGGREGATE: &str = "_aggregate";
const OBSINFO: &str = "_scmsync.obsinfo";
const PATCHINFO: &str = "_patchinfo";

pub(super) async fn negotiate(
    state: &SrcstoreState,
    active: &ActiveScmClaim,
    manifest: ScmsyncManifest,
) -> Result<ScmsyncMissing, ApiError> {
    validate_manifest(&manifest.files, state.policy().limits())?;
    let (_, package) = package_identity(state, active).await?;
    let missing = missing_files(state, &package, &manifest.files).await?;
    Ok(ScmsyncMissing { missing })
}

pub(super) async fn upload(
    state: &SrcstoreState,
    active: &ActiveScmClaim,
    md5: Md5,
    name: FileName,
    headers: HeaderMap,
    body: Body,
) -> Result<Response, ApiError> {
    validate_name(&name)?;
    let expected = required_digest(&headers)?;
    let (_, package) = package_identity(state, active).await?;
    let dir = package_dir(&package).map_err(as_storage)?;
    let mut writer = state.volume().writer().await.map_err(storage)?;
    let mut chunks = body.into_data_stream();
    let mut remaining = state.policy().limits().output_bytes;
    while let Some(chunk) = chunks.next().await {
        let chunk = chunk.map_err(|_| invalid_result())?;
        remaining = remaining
            .checked_sub(chunk.len() as u64)
            .ok_or_else(over_limit)?;
        writer.write_bytes(chunk).await.map_err(storage)?;
    }
    let info = writer.info();
    if info.sha256 != expected || lower_hex(&info.md5) != md5.as_str() {
        return Err(invalid_result());
    }
    {
        let mut conn = state.db().pool().acquire().await.map_err(storage)?;
        recheck(&mut conn, active).await?;
    }
    let outcome = writer
        .commit_content_addressed(&dir, name.as_str())
        .await
        .map_err(|error| match error {
            StoreError::Collision => invalid_result(),
            error => storage(error),
        })?;
    let status = match outcome {
        WriteOutcome::Created => StatusCode::CREATED,
        WriteOutcome::Deduplicated => StatusCode::OK,
    };
    let mut response = (
        status,
        Json(BlobInfo {
            md5,
            sha256: lower_hex(&info.sha256)
                .try_into()
                .expect("SHA-256 hex digest"),
            size: info.size,
        }),
    )
        .into_response();
    if outcome == WriteOutcome::Created {
        response.extensions_mut().insert(BytesWritten(info.size));
    }
    Ok(response)
}

pub(super) async fn finish(
    state: &SrcstoreState,
    active: &ActiveScmClaim,
    input: ScmsyncPackage,
) -> Result<Response, ApiError> {
    validate_manifest(&input.files, state.policy().limits())?;
    let (package_id, package) = package_identity(state, active).await?;
    let missing = missing_files(state, &package, &input.files).await?;
    if !missing.is_empty() {
        return Ok((StatusCode::CONFLICT, Json(ScmsyncMissing { missing })).into_response());
    }

    let target = SourcePackage {
        project: active.project.clone(),
        package,
    };
    let mut tree: Vec<_> = input
        .files
        .into_iter()
        .map(|file| TreeEntry::File {
            name: file.name,
            md5: file.md5,
            sha256: file.sha256,
            size: file.size,
        })
        .collect();
    tree.sort_unstable_by(|a, b| a.name().cmp(b.name()));
    multibuild::validate_tree(state, &target.package, &tree)
        .await
        .map_err(|error| {
            let (status, body) = error.into_parts();
            if status.is_server_error() {
                storage(body.message)
            } else {
                invalid_result()
            }
        })?;
    let aggregate = aggregate_inputs(state, &target, &tree).await?;
    let comment = commit_comment(input.info.as_deref());
    let project_id = active.claim.item.project_id;

    for _ in 0..MAX_ATTEMPTS {
        let prepared = commit::prepare(
            state,
            &target,
            project_id,
            package_id,
            &tree,
            comment.as_deref(),
        )
        .await
        .map_err(TxError::into_api)?;
        let result: Result<bool, TxError> = async {
            let mut tx = state.db().pool().begin().await?;
            lock_project(&mut tx, active).await?;
            let head = PgSources
                .lock_for_commit(&mut tx, package_id)
                .await
                .map_err(commit::source_tx_error)?;
            let meta = PgPackages
                .load_meta(&mut tx, package_id)
                .await
                .map_err(package_tx_error)?;
            if meta
                .children
                .flags
                .iter()
                .any(|flag| flag.kind == FlagKind::Lock && flag.state == FlagState::Enable)
            {
                return Err(reject(ScmsyncRejection::PackageLocked).into());
            }
            if !prepared
                .is_current(&mut tx, project_id, head.as_ref())
                .await?
            {
                tx.rollback().await?;
                return Ok(false);
            }
            guard_aggregate(&mut tx, &aggregate).await?;
            prepared
                .register(&mut tx, &target, package_id, &tree, comment.as_deref())
                .await?;
            queue::finish(&mut tx, &active.claim, &input.commit).await?;
            tx.commit().await?;
            Ok(true)
        }
        .await;
        match result {
            Ok(true) => return Ok(StatusCode::NO_CONTENT.into_response()),
            Ok(false) => {}
            Err(error) if error.is_deadlock() => {}
            Err(error) => return Err(error.into_api()),
        }
    }
    Err(storage(
        "SCM package inputs could not be settled after repeated contention",
    ))
}

fn validate_manifest(files: &[ScmsyncFile], limits: &SourceServiceLimits) -> Result<(), ApiError> {
    if files.len() > usize::from(limits.output_files) {
        return Err(over_limit());
    }
    let mut names = HashSet::with_capacity(files.len());
    let mut remaining = limits.output_bytes;
    for file in files {
        validate_name(&file.name)?;
        if !names.insert(file.name.as_str()) {
            return Err(invalid_result());
        }
        remaining = remaining.checked_sub(file.size).ok_or_else(over_limit)?;
    }
    if names.contains(PATCHINFO) && !(names.len() == 2 && names.contains(OBSINFO)) {
        return Err(invalid_result());
    }
    Ok(())
}

fn validate_name(name: &FileName) -> Result<(), ApiError> {
    let name = name.as_str();
    if matches!(name, "_link" | "_meta" | "_serviceerror")
        || name.starts_with("_service:")
        || name.starts_with("_service_")
        || VolumePath::validate_content_addressed_name(name).is_err()
    {
        return Err(reject(ScmsyncRejection::UnsafePath));
    }
    Ok(())
}

fn commit_comment(info: Option<&str>) -> Option<String> {
    let info = info?;
    ((1..=128).contains(&info.len())
        && info
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f')))
    .then(|| format!("[info={info}]"))
}

fn required_digest(headers: &HeaderMap) -> Result<[u8; 32], ApiError> {
    let mut values = headers.get_all(REPR_DIGEST).iter();
    let value = values.next().ok_or_else(invalid_result)?;
    if values.next().is_some() {
        return Err(invalid_result());
    }
    let value = value.to_str().map_err(|_| invalid_result())?;
    decode_repr_digest(value).map_err(|_| invalid_result())
}

async fn package_identity(
    state: &SrcstoreState,
    active: &ActiveScmClaim,
) -> Result<(i64, PackageName), ApiError> {
    let id = active.claim.item.package_id.ok_or_else(invalid_result)?;
    // IDs do not change names, and this read must not acquire write locks
    // during negotiation or before streaming an upload.
    let name: String = sqlx::query_scalar(
        "SELECT name FROM packages WHERE id = $1 AND project_id = $2 AND deleted_at IS NULL",
    )
    .bind(id)
    .bind(active.claim.item.project_id)
    .fetch_optional(state.db().pool())
    .await
    .map_err(storage)?
    .ok_or_else(|| reject(ScmsyncRejection::LeaseLost))?;
    Ok((id, name.try_into().map_err(storage)?))
}

async fn missing_files(
    state: &SrcstoreState,
    package: &PackageName,
    files: &[ScmsyncFile],
) -> Result<Vec<FileName>, ApiError> {
    let mut missing = Vec::new();
    for file in files {
        let path = blob_path(package, &file.md5, &file.name).map_err(as_storage)?;
        let reader = match state.volume().open_object(&path).await {
            Ok(reader) => reader,
            Err(StoreError::NotFound) => {
                missing.push(file.name.clone());
                continue;
            }
            Err(error) => return Err(storage(error)),
        };
        if reader.len() != file.size {
            return Err(invalid_result());
        }
        let mut bytes = reader.range(0, file.size).await.map_err(storage)?;
        let mut md5 = Md5Hasher::new();
        let mut sha256 = Sha256::new();
        let mut size = 0;
        while let Some(chunk) = bytes.try_next().await.map_err(storage)? {
            size += chunk.len() as u64;
            md5.update(&chunk);
            sha256.update(&chunk);
        }
        if size != file.size
            || lower_hex(&md5.finalize()) != file.md5.as_str()
            || lower_hex(&sha256.finalize()) != file.sha256.as_str()
        {
            return Err(invalid_result());
        }
    }
    Ok(missing)
}

#[derive(Deserialize)]
enum AggregateDocument {
    #[serde(rename = "aggregatelist")]
    List(AggregateList),
}

#[derive(Deserialize)]
struct AggregateList {
    #[serde(default)]
    aggregate: Vec<Aggregate>,
}

#[derive(Deserialize)]
struct Aggregate {
    #[serde(rename = "@project")]
    project: Option<ProjectName>,
    #[serde(rename = "package", default)]
    packages: Vec<MultibuildName>,
}

enum AggregatePackages {
    All,
    Named(BTreeSet<PackageName>),
}

type AggregateInputs = BTreeMap<ProjectName, AggregatePackages>;

async fn aggregate_inputs(
    state: &SrcstoreState,
    target: &SourcePackage,
    tree: &[TreeEntry],
) -> Result<AggregateInputs, ApiError> {
    let Some(entry) = tree.iter().find(|entry| entry.name() == AGGREGATE) else {
        return Ok(BTreeMap::new());
    };
    let bytes = expand::read_plan_blob(state, &target.package, entry, MAX_AGGREGATE_BYTES)
        .await
        .map_err(as_storage)?
        .ok_or_else(over_limit)?;
    let text = str::from_utf8(&bytes).map_err(|_| invalid_result())?;
    parse_aggregate_inputs(&target.project, text)
}

fn parse_aggregate_inputs(target: &ProjectName, text: &str) -> Result<AggregateInputs, ApiError> {
    let AggregateDocument::List(AggregateList { aggregate }) =
        obsr_model::xml::from_str(text).map_err(|_| invalid_result())?;
    let mut inputs = BTreeMap::new();
    let mut remaining = MAX_AGGREGATE_INPUTS;
    for entry in aggregate {
        remaining = remaining
            .checked_sub(1 + entry.packages.len())
            .ok_or_else(over_limit)?;
        let Some(project) = entry.project.filter(|project| project != target) else {
            continue;
        };
        let destination = inputs
            .entry(project)
            .or_insert_with(|| AggregatePackages::Named(BTreeSet::new()));
        if entry.packages.is_empty() {
            *destination = AggregatePackages::All;
        } else if let AggregatePackages::Named(names) = destination {
            for package in entry.packages {
                let raw = package.as_str();
                let base = if raw.starts_with("_product:") || raw.starts_with("_patchinfo:") {
                    raw
                } else {
                    raw.rsplit_once(':').map_or(raw, |(base, _)| base)
                };
                names.insert(base.try_into().map_err(|_| invalid_result())?);
            }
        }
    }
    Ok(inputs)
}

async fn guard_aggregate(
    tx: &mut PgTransaction<'_>,
    inputs: &AggregateInputs,
) -> Result<(), TxError> {
    for (name, packages) in inputs {
        let row = PgProjects
            .get_by_name(tx, name)
            .await
            .map_err(project_tx_error)?
            .ok_or_else(invalid_result)?;
        // Package metadata writes take a share lock on their project, so this
        // also stabilizes package flags and wildcard membership through commit.
        PgProjects
            .lock(tx, row.id)
            .await
            .map_err(project_tx_error)?;
        let names = match packages {
            AggregatePackages::All => Vec::new(),
            AggregatePackages::Named(names) => names.iter().map(PackageName::as_str).collect(),
        };
        let allowed: bool = sqlx::query_scalar(
            "SELECT NOT EXISTS (
                SELECT 1 FROM flags f
                LEFT JOIN packages p ON p.id = f.package_id AND p.project_id = f.project_id
                WHERE f.project_id = $1 AND f.state = 'disable'
                  AND f.kind IN ('access', 'sourceaccess', 'binarydownload')
                  AND (f.package_id IS NULL OR (p.id IS NOT NULL AND p.deleted_at IS NULL
                     AND ($2 OR p.name = ANY($3::text[]))))
             ) AND ($2 OR (
                SELECT count(*) FROM packages p
                WHERE p.project_id = $1 AND p.deleted_at IS NULL AND p.name = ANY($3::text[])
             ) = cardinality($3::text[]))",
        )
        .bind(row.id)
        .bind(matches!(packages, AggregatePackages::All))
        .bind(names)
        .fetch_one(&mut **tx)
        .await?;
        if !allowed {
            return Err(invalid_result().into());
        }
    }
    Ok(())
}

fn package_tx_error(error: PackageError) -> TxError {
    match error {
        PackageError::Database(error) => error.into(),
        PackageError::NotFound => reject(ScmsyncRejection::LeaseLost).into(),
        error => storage(error).into(),
    }
}

fn project_tx_error(error: ProjectError) -> TxError {
    match error {
        ProjectError::Database(error) => error.into(),
        ProjectError::NotFound => invalid_result().into(),
        error => storage(error).into(),
    }
}

fn invalid_result() -> ApiError {
    reject(ScmsyncRejection::InvalidResult)
}

fn over_limit() -> ApiError {
    reject(ScmsyncRejection::LimitExceeded)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(name: &str, size: u64) -> ScmsyncFile {
        ScmsyncFile {
            name: name.parse().unwrap(),
            md5: "d41d8cd98f00b204e9800998ecf8427e".parse().unwrap(),
            sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                .parse()
                .unwrap(),
            size,
        }
    }

    #[test]
    fn package_manifest_allows_bridge_archives_but_not_repo_controls() {
        let limits = SourceServiceLimits::default();
        let files = [
            file("src.obscpio", 0),
            file("_service", 0),
            file(OBSINFO, 0),
        ];
        assert!(validate_manifest(&files, &limits).is_ok());
        for reserved in [
            "_link",
            "_meta",
            "_serviceerror",
            "_service:foo",
            "_service_foo",
        ] {
            let error = validate_manifest(&[file(reserved, 0)], &limits).unwrap_err();
            assert_eq!(
                error.into_parts().1.error,
                ScmsyncRejection::UnsafePath.code()
            );
        }
        let duplicate = [file("dup", 0), file("dup", 0)];
        let error = validate_manifest(&duplicate, &limits).unwrap_err();
        assert_eq!(
            error.into_parts().1.error,
            ScmsyncRejection::InvalidResult.code()
        );
    }

    #[test]
    fn patchinfo_pair_cannot_attach_unrelated_sources() {
        let limits = SourceServiceLimits::default();
        assert!(validate_manifest(&[file(PATCHINFO, 0), file(OBSINFO, 0)], &limits).is_ok());
        for files in [
            vec![file(PATCHINFO, 0)],
            vec![file(PATCHINFO, 0), file(OBSINFO, 0), file("src.obscpio", 0)],
        ] {
            let error = validate_manifest(&files, &limits).unwrap_err();
            assert_eq!(
                error.into_parts().1.error,
                ScmsyncRejection::InvalidResult.code()
            );
        }
    }

    #[test]
    fn output_limits_apply_to_manifest_totals_without_overflow() {
        let limits = serde_json::from_value(serde_json::json!({
            "output_bytes": 4,
            "output_files": 2,
        }))
        .unwrap();
        assert!(validate_manifest(&[file("a", 3), file("b", 1)], &limits).is_ok());
        for files in [
            vec![file("a", 4), file("b", u64::MAX)],
            vec![file("a", 0), file("b", 0), file("c", 0)],
        ] {
            let error = validate_manifest(&files, &limits).unwrap_err();
            assert_eq!(
                error.into_parts().1.error,
                ScmsyncRejection::LimitExceeded.code()
            );
        }
    }

    #[test]
    fn comments_only_record_bounded_lowercase_hex() {
        assert_eq!(commit_comment(Some("01a")).as_deref(), Some("[info=01a]"));
        assert!(commit_comment(Some(&"a".repeat(128))).is_some());
        for invalid in ["", "A", "0x123", "123\n", &"a".repeat(129)] {
            assert_eq!(commit_comment(Some(invalid)), None, "{invalid:?}");
        }
    }

    #[test]
    fn aggregate_guard_scopes_external_wildcards_and_flavored_producers() {
        let target: ProjectName = "Same".parse().unwrap();
        let inputs = parse_aggregate_inputs(
            &target,
            r#"<aggregatelist>
                <aggregate><package>unqualified</package></aggregate>
                <aggregate project="Same"/>
                <aggregate project="External"><package>producer:flavor</package></aggregate>
                <aggregate project="External"><package>_patchinfo:product</package></aggregate>
                <aggregate project="Wild"><package>named</package></aggregate>
                <aggregate project="Wild"/>
            </aggregatelist>"#,
        )
        .unwrap();
        assert!(!inputs.contains_key(&target));
        let external: ProjectName = "External".parse().unwrap();
        let wild: ProjectName = "Wild".parse().unwrap();
        let AggregatePackages::Named(names) = &inputs[&external] else {
            panic!("the external project must use named producers");
        };
        assert_eq!(
            names.iter().map(PackageName::as_str).collect::<Vec<_>>(),
            ["_patchinfo:product", "producer"]
        );
        assert!(matches!(inputs[&wild], AggregatePackages::All));
    }
}
