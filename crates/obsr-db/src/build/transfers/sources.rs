//! Source-side registration under the transfer's project and package locks.

use std::collections::{HashMap, hash_map::Entry};

use obsr_model::events::{EventPayload, SourceChange, SourceChangedV1};
use obsr_model::types::{Login, MultibuildName, PackageName, Rev, TransferKind};
use sqlx::PgTransaction;

use crate::build::{Target, TargetInfo, describe_target};
use crate::events::{self, NewEvent};
use crate::source::packages::{PackageError, PackageRepository, PgPackages};
use crate::source::revisions::{
    NewRevision, PgSources, RevisionSelector, SourceError, SourceRepository, SourceRevision,
    TreeEntry,
};

use super::{TransferError, TransferInput, TransferPlan, TransferTarget};

/// Checks pinned sources under the caller's locks and returns destinations in plan order.
pub(super) async fn register(
    tx: &mut PgTransaction<'_>,
    plan: &TransferPlan,
) -> Result<Vec<(i64, i64)>, TransferError> {
    let source = sqlx::query!(
        "SELECT k.project_id, k.name, k.releasename FROM packages k
         JOIN projects p ON p.id = k.project_id AND p.deleted_at IS NULL
         WHERE k.id = $1 AND k.deleted_at IS NULL
           AND NOT EXISTS (SELECT 1 FROM source_uploads u WHERE u.package_id = k.id)",
        plan.source_package_id,
    )
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(TransferError::Conflict)?;

    let revision = PgSources
        .get_revision(tx, plan.source_package_id, RevisionSelector::Latest)
        .await?
        .filter(|head| head.id == plan.source_revision_id)
        .ok_or(TransferError::Conflict)?;
    validate_inputs(tx, &plan.inputs).await?;

    let mut registered = Vec::with_capacity(plan.targets.len());
    match plan.kind {
        TransferKind::Aggregate => {
            for target in &plan.targets {
                if target.package_id != Some(plan.source_package_id)
                    || target.head_id != Some(plan.source_revision_id)
                {
                    return Err(TransferError::InvalidInput);
                }
                flavor_suffix(&source.name, &target.producer)?;
                let info = describe_target(tx, &build_target(target))
                    .await?
                    .ok_or(TransferError::Conflict)?;
                if info.project_id != source.project_id {
                    return Err(TransferError::Conflict);
                }
                registered.push((plan.source_package_id, plan.source_revision_id));
            }
        }
        TransferKind::Release => {
            let name = source.releasename.as_deref().unwrap_or(&source.name);
            validate_release(plan, &source.name, name)?;
            let name = PackageName::try_from(source.releasename.unwrap_or(source.name))?;
            let tree = PgSources
                .get_tree(tx, plan.source_package_id, &revision.srcmd5)
                .await?
                .ok_or(SourceError::TreeNotFound)?;
            let release = Release {
                name,
                actor: &plan.actor,
                revision: &revision,
                tree: &tree,
            };
            let mut packages = HashMap::<i64, RegisteredRelease>::new();
            for target in &plan.targets {
                let info = describe_target(tx, &build_target(target))
                    .await?
                    .ok_or(TransferError::Conflict)?;
                let expected = (target.package_id, target.head_id);
                let package = match packages.entry(info.project_id) {
                    Entry::Occupied(entry) => {
                        let package = entry.get();
                        if package.expected != expected {
                            return Err(TransferError::Conflict);
                        }
                        package.written
                    }
                    Entry::Vacant(entry) => {
                        let written = release.register_package(tx, target, info).await?;
                        entry.insert(RegisteredRelease { expected, written });
                        written
                    }
                };
                registered.push(package);
            }
        }
    }
    Ok(registered)
}

async fn validate_inputs(
    tx: &mut PgTransaction<'_>,
    inputs: &[TransferInput],
) -> Result<(), TransferError> {
    let mut packages = Vec::with_capacity(inputs.len());
    let mut revisions = Vec::with_capacity(inputs.len());
    let mut repositories = Vec::with_capacity(inputs.len());
    let mut arches = Vec::with_capacity(inputs.len());
    let mut producers = Vec::with_capacity(inputs.len());
    for input in inputs {
        packages.push(input.package_id);
        revisions.push(input.revision_id);
        repositories.push(input.repository_id);
        arches.push(input.arch.as_str());
        producers.push(input.producer.as_str());
    }

    let valid = sqlx::query_scalar!(
        r#"SELECT NOT EXISTS (
               SELECT 1
               FROM unnest($1::bigint[], $2::bigint[], $3::bigint[], $4::text[], $5::text[])
                    AS i(package_id, revision_id, repository_id, arch, producer)
               WHERE NOT EXISTS (
                   SELECT 1 FROM packages k
                   JOIN projects p ON p.id = k.project_id AND p.deleted_at IS NULL
                   JOIN repositories r ON r.project_id = p.id AND r.id = i.repository_id
                   JOIN repository_architectures a ON a.repository_id = r.id AND a.arch = i.arch
                   WHERE k.id = i.package_id AND k.deleted_at IS NULL
                     AND (i.producer = k.name OR starts_with(i.producer, k.name || ':'))
                     AND i.revision_id = (SELECT id FROM source_revisions
                                          WHERE package_id = k.id ORDER BY rev DESC LIMIT 1)
                     AND NOT EXISTS (SELECT 1 FROM source_uploads u WHERE u.package_id = k.id)
               )
           ) AS "valid!""#,
        &packages,
        &revisions,
        &repositories,
        &arches as _,
        &producers as _,
    )
    .fetch_one(&mut **tx)
    .await?;
    if !valid {
        return Err(TransferError::Conflict);
    }
    Ok(())
}

fn validate_release(
    plan: &TransferPlan,
    source_name: &str,
    target_name: &str,
) -> Result<(), TransferError> {
    for input in &plan.inputs {
        if input.package_id != plan.source_package_id
            || input.revision_id != plan.source_revision_id
        {
            return Err(TransferError::InvalidInput);
        }
    }
    for target in &plan.targets {
        let target_flavor = flavor_suffix(target_name, &target.producer)?;
        for &index in &target.inputs {
            let input = plan.inputs.get(index).ok_or(TransferError::InvalidInput)?;
            if flavor_suffix(source_name, &input.producer)? != target_flavor {
                return Err(TransferError::InvalidInput);
            }
        }
    }
    Ok(())
}

fn flavor_suffix<'a>(
    package: &str,
    producer: &'a MultibuildName,
) -> Result<&'a str, TransferError> {
    // Match the actual source package first: `_product:foo` can be a base name.
    producer
        .as_str()
        .strip_prefix(package)
        .filter(|suffix| suffix.is_empty() || suffix.starts_with(':'))
        .ok_or(TransferError::InvalidInput)
}

fn build_target(target: &TransferTarget) -> Target {
    Target {
        repository_id: target.repository_id,
        arch: target.arch.clone(),
    }
}

struct RegisteredRelease {
    expected: (Option<i64>, Option<i64>),
    written: (i64, i64),
}

struct Release<'a> {
    name: PackageName,
    actor: &'a Login,
    revision: &'a SourceRevision,
    tree: &'a [TreeEntry],
}

impl Release<'_> {
    async fn register_package(
        &self,
        tx: &mut PgTransaction<'_>,
        target: &TransferTarget,
        info: TargetInfo,
    ) -> Result<(i64, i64), TransferError> {
        let package = PgPackages
            .get_by_name(tx, info.project_id, &self.name)
            .await
            .map_err(package_error)?;
        if package.as_ref().map(|package| package.id) != target.package_id {
            return Err(TransferError::Conflict);
        }
        let (package_id, head) = if let Some(package) = package {
            if PgSources.get_upload(tx, package.id).await?.is_some() {
                return Err(TransferError::Conflict);
            }
            let head = PgSources
                .get_revision(tx, package.id, RevisionSelector::Latest)
                .await?;
            if head.as_ref().map(|head| head.id) != target.head_id {
                return Err(TransferError::Conflict);
            }
            (package.id, head)
        } else {
            if target.head_id.is_some() {
                return Err(TransferError::Conflict);
            }
            let package = PgPackages
                .create(tx, info.project_id, &self.name)
                .await
                .map_err(package_error)?;
            (package.id, None)
        };
        PgSources
            .put_tree(tx, package_id, &self.revision.srcmd5, self.tree)
            .await?;
        let rev = Rev::new(head.map_or(0, |head| head.rev.get()) + 1);
        let revision = PgSources
            .insert_revision(
                tx,
                package_id,
                NewRevision {
                    rev,
                    vrev: self.revision.vrev.as_ref(),
                    srcmd5: &self.revision.srcmd5,
                    version: self.revision.version.as_deref(),
                    user_login: self.actor,
                    comment: None,
                    request_id: None,
                },
                None,
            )
            .await?;

        let (project, _, _) = info.prpa.into_parts();
        let mut event = SourceChangedV1::new(project, self.name.clone(), SourceChange::Commit);
        event.rev = Some(rev);
        event.srcmd5 = Some(revision.srcmd5);
        events::append(
            tx,
            &NewEvent {
                kind: SourceChangedV1::TYPE,
                version: SourceChangedV1::VERSION as i16,
                payload: &serde_json::to_value(event)?,
            },
        )
        .await?;
        Ok((package_id, revision.id))
    }
}

fn package_error(error: PackageError) -> TransferError {
    match error {
        PackageError::NotFound | PackageError::PackageExists => TransferError::Conflict,
        error => error.into(),
    }
}
