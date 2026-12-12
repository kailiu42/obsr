//! Resolve one package against current repository inputs, independently of
//! the leader's scheduling filters, state and write transaction.

mod service;
pub(crate) mod upload;

use obsr_model::{
    types::{MultibuildName, Prpa},
    xml::BuildInfo,
};
use obsr_storage_client::buildinfo::{
    MAX_UPLOAD_BYTES,
    proto::{GetBuildInfoRequest, get_build_info_request::Subject},
};
use sqlx::PgPool;
use tonic::Status;

use crate::{
    buildinfo::{self, JobInfo},
    checker::{PathError, search_path},
    expand::{BuildInfoOptions, expand_buildinfo},
    sources::{SetupError, Sources},
    state::load_targets,
};

pub use service::BuildInfoServer;

fn unavailable(error: impl std::fmt::Display) -> Status {
    tracing::warn!(%error, "could not compute build information");
    Status::unavailable("build information is unavailable")
}

pub(crate) async fn compute(
    pool: &PgPool,
    sources: &Sources,
    request: GetBuildInfoRequest,
) -> Result<BuildInfo, Status> {
    let invalid =
        |_: obsr_model::types::NameError| Status::invalid_argument("invalid build target");
    let prpa = Prpa::new(
        request.project.try_into().map_err(invalid)?,
        request.repository.try_into().map_err(invalid)?,
        request.arch.try_into().map_err(invalid)?,
    );
    let upload = request.upload.is_some();
    if request
        .upload
        .as_ref()
        .is_some_and(|body| body.len() > MAX_UPLOAD_BYTES)
    {
        return Err(Status::resource_exhausted("build recipe too large"));
    }
    let (name, repository_upload) = match request.subject {
        Some(Subject::Package(name)) => (name, false),
        Some(Subject::RepositoryFlavor(flavor)) if upload => {
            // A Prepared map needs a valid key even when no OBS package
            // exists. Neither the parser nor the response sees this label.
            let mut key = String::from("repository");
            if !flavor.is_empty() {
                key.push(':');
                key.push_str(&flavor);
            }
            (key, true)
        }
        _ => return Err(Status::invalid_argument("missing package")),
    };
    let name = MultibuildName::try_from(name).map_err(invalid)?;
    let target_error = |error| {
        let mut info = JobInfo::target_error(&prpa, (!repository_upload).then_some(&name), error);
        if !request.internal {
            buildinfo::fixup(&mut info, None);
        }
        Ok(info)
    };
    let mut tx = pool
        .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .await
        .map_err(unavailable)?;
    let targets = load_targets(&mut tx, prpa.arch())
        .await
        .map_err(unavailable)?;
    let target = targets
        .values()
        .find(|t| &t.project == prpa.project() && &t.repository == prpa.repository())
        .ok_or_else(|| Status::not_found("no such repository or architecture"))?;
    let path = match search_path(target.target.repository_id, &targets) {
        Ok(path) => path,
        Err(e @ PathError::Missing(_)) => return Err(Status::invalid_argument(e.to_string())),
        Err(e @ PathError::CrossBuild) => return target_error(e.to_string()),
    };
    drop(targets);
    let target = &path[0];
    let inputs = match request.upload {
        Some(body) => {
            sources
                .prepare_upload(tx, target, &path, name.clone(), body, repository_upload)
                .await
        }
        None => sources
            .prepare_one(pool, tx, target, &path, &name)
            .await
            .map(|prepared| (prepared, None)),
    };
    let (prepared, local_deps) = match inputs {
        Ok(inputs) => inputs,
        Err(error) => match error.downcast::<Status>() {
            Ok(status) => return Err(status),
            Err(error) => match error.downcast_ref::<SetupError>() {
                Some(SetupError::MissingRepository(_)) => {
                    return Err(Status::invalid_argument(error.to_string()));
                }
                Some(SetupError::UnavailableRepository(_)) | None => {
                    return Err(unavailable(error));
                }
                Some(_) => return target_error(error.to_string()),
            },
        },
    };

    let (mut info, prepared, name) = tokio::task::spawn_blocking(move || {
        let options = BuildInfoOptions {
            name: &name,
            upload,
            repository_upload,
            internal: request.internal,
            add: &request.add,
            debug: request.debug,
            local_deps: local_deps.as_ref(),
        };
        let info = expand_buildinfo(&prepared, options)?;
        anyhow::Ok((info, prepared, name))
    })
    .await
    .map_err(unavailable)?
    .map_err(unavailable)?;

    if !upload && info.versrel.is_some() {
        // The source snapshot closes before repository I/O and solving. A build
        // completed in the meantime can advance this advisory counter.
        let mut conn = pool.acquire().await.map_err(unavailable)?;
        buildinfo::add_build_counter(&mut conn, &target.target, &prepared, &name, &mut info)
            .await
            .map_err(unavailable)?;
    }
    Ok(info)
}
