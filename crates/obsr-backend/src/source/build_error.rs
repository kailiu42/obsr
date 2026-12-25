use obsr_db::pool::Db;
use obsr_db::source::packages::{PackageRepository, PgPackages};
use obsr_db::source::projects::{PgProjects, ProjectRepository};
use obsr_db::source::revisions::{PseudoEntry, TreeEntry};
use obsr_model::types::{PackageName, ProjectName};
use obsr_storage_client::StorageClient;
use obsr_storage_client::v1::{ExpandRequest, ExpandServiceState, LinkHop, PureExpandRequest};

use super::{
    BlobRead, ServiceAccess, SourceErrorKind, SourceServiceError, collaboration::ReadObservation,
    listing, services,
};

// Limit how much of a stored diagnostic can be buffered for the build log.
const MAX_SOURCE_ERROR_BYTES: u64 = 1024 * 1024;

pub(super) async fn build_source_error(
    db: &Db,
    storage: &StorageClient,
    project: &ProjectName,
    package: &PackageName,
    access: Option<&dyn ServiceAccess>,
) -> Result<Option<String>, SourceServiceError> {
    if package.as_str() == listing::PROJECT_PACKAGE {
        return Ok(None);
    }
    let tree = match listing::select(db, project, package, listing::Selection::Head).await {
        Ok(tree) => tree,
        // The selector reports unsupported when it would need to follow a project link.
        Err(error)
            if matches!(error.code.as_str(), "unknown_project" | "unknown_package")
                || error.kind == SourceErrorKind::Unsupported =>
        {
            return Ok(None);
        }
        Err(error) => return Err(error),
    };
    if !listing::contains_link(&tree.files)
        && services::marker(&tree.files, PseudoEntry::Service).is_none()
    {
        return Ok(None);
    }

    let result = if let Some(access) = access {
        let response = storage
            .expand_package_pure(
                project,
                package,
                &PureExpandRequest {
                    srcmd5: tree.digest,
                    linkrev: None,
                    pin: None,
                },
            )
            .await?;
        let expansion = response.expansion;
        if expansion.error.is_some()
            || expansion
                .service
                .as_ref()
                .is_some_and(|service| service.state == ExpandServiceState::Failed)
        {
            for observation in response.read {
                access
                    .check_observed(&ReadObservation::from(observation))
                    .await?;
            }
            recheck_hops(db, &expansion.hops).await?;
        }
        Ok(expansion)
    } else {
        storage
            .expand_package(
                project,
                package,
                &ExpandRequest {
                    srcmd5: tree.digest,
                    linkrev: None,
                },
            )
            .await
    };
    let mut message = match result {
        Ok(expansion) => {
            if let Some(service) = expansion.service {
                match service.state {
                    ExpandServiceState::Failed => {
                        let summary = services::failure(service.error.as_deref()).summary;
                        return Ok(Some(format!("{summary}\n")));
                    }
                    ExpandServiceState::Pending | ExpandServiceState::Running => return Ok(None),
                    ExpandServiceState::Succeeded => {}
                }
            }
            let Some(error) = expansion.error else {
                return Ok(None);
            };
            error
        }
        Err(error) => {
            let error = SourceServiceError::from(error);
            if matches!(
                error.kind,
                SourceErrorKind::BadRequest
                    | SourceErrorKind::Forbidden
                    | SourceErrorKind::NotFound
            ) {
                error.summary
            } else {
                return Err(error);
            }
        }
    };

    for diagnostic in ["_serviceerror", "_linkerror"] {
        let Some(TreeEntry::File {
            name, md5, size, ..
        }) = tree.files.iter().find(|entry| entry.name() == diagnostic)
        else {
            continue;
        };
        if *size > MAX_SOURCE_ERROR_BYTES {
            continue;
        }
        let request = BlobRead {
            name,
            md5,
            max_len: MAX_SOURCE_ERROR_BYTES,
        };
        match listing::read_blob(storage, project, package, request).await {
            Ok(Some(bytes)) => {
                let text = String::from_utf8(bytes.into())
                    .unwrap_or_else(|error| String::from_utf8_lossy(error.as_bytes()).into_owned());
                return Ok(Some(text));
            }
            Ok(None) => {}
            Err(error) if error.code == "blob_too_large" => {}
            Err(error) => return Err(error),
        }
    }
    if !message.ends_with('\n') {
        message.push('\n');
    }
    Ok(Some(message))
}

async fn recheck_hops(db: &Db, hops: &[LinkHop]) -> Result<(), SourceServiceError> {
    if hops.is_empty() {
        return Ok(());
    }
    // `check` resolves names. Don't use a grant for a replacement package to
    // release a diagnostic from the previously resolved package incarnation.
    let mut tx = db
        .pool()
        .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .await?;
    for hop in hops {
        let current = match PgProjects.get_by_name(&mut tx, &hop.project).await? {
            Some(project) => PgPackages
                .get_by_name(&mut tx, project.id, &hop.package)
                .await?
                .map(|package| package.id),
            None => None,
        };
        if current != hop.package_id {
            return Err(SourceServiceError::new(
                SourceErrorKind::Conflict,
                "expansion_changed",
                "source expansion no longer matches the selected snapshot",
            ));
        }
    }
    tx.commit().await?;
    Ok(())
}
