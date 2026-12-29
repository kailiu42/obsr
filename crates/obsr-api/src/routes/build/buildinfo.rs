//! Unlike upstream OBS, `_buildinfo` returns header checksums as provided by
//! the backend, regardless of `User-Agent`. Clients must omit the retired
//! `striphdrmd5` parameter; it is rejected as an unknown parameter.

use axum::{
    Extension,
    body::Bytes,
    extract::{FromRequest, Path, RawQuery, Request, State, rejection::PathRejection},
    http::StatusCode,
    response::Response,
};
use obsr_backend::{BuildInfoRequest, BuildInfoSubject};
use obsr_model::types::Prpa;

use super::{
    binaries::{ListPath, with_visible_project},
    query::{Query, unsupported},
    repository::check_target,
};
use crate::{
    app::AppState, auth::Principal, authz::Subject, build, error::ApiError, source::invalid, xml,
};

pub(super) async fn get(
    State(state): State<AppState>,
    Extension(subject): Extension<Subject>,
    Extension(principal): Extension<Principal>,
    path: Result<Path<ListPath>, PathRejection>,
    RawQuery(raw): RawQuery,
) -> Result<Response, ApiError> {
    let Path(path) = path.map_err(|_| invalid("path"))?;
    respond(&state, &subject, &principal, path, raw.as_deref(), None).await
}

pub(super) async fn post(
    State(state): State<AppState>,
    Extension(subject): Extension<Subject>,
    Extension(principal): Extension<Principal>,
    path: Result<Path<ListPath>, PathRejection>,
    RawQuery(raw): RawQuery,
    request: Request,
) -> Result<Response, ApiError> {
    let Path(path) = path.map_err(|_| invalid("path"))?;
    respond(
        &state,
        &subject,
        &principal,
        path,
        raw.as_deref(),
        Some(request),
    )
    .await
}

async fn respond(
    state: &AppState,
    subject: &Subject,
    principal: &Principal,
    path: ListPath,
    raw: Option<&str>,
    upload: Option<Request>,
) -> Result<Response, ApiError> {
    let prpa = Prpa::new(path.project, path.repository, path.arch);
    let (id, target) = if path.package.split(':').next() == Some("_repository") {
        let id = build::access::results(state, subject, prpa.project()).await?;
        if build::yocto::select(state, principal, &prpa, None)
            .await?
            .is_some()
        {
            return Err(unsupported("_buildinfo"));
        }
        if upload.is_none() {
            return Err(ApiError::new(
                StatusCode::NOT_FOUND,
                "unknown_package",
                format!("Package not found: {}/_repository", prpa.project()),
            ));
        }
        (id, repository_subject(&path.package)?)
    } else {
        let package = path
            .package
            .parse()
            .map_err(|_| illegal_package(&path.package))?;
        if build::yocto::select(state, principal, &prpa, Some(&package))
            .await?
            .is_some()
        {
            return Err(unsupported("_buildinfo"));
        }
        let id = with_visible_project(
            state,
            subject,
            &prpa,
            Some(&package),
            |scope| Ok(scope.id()),
        )
        .await?;
        (id, BuildInfoSubject::Package(package))
    };

    let flags: &[_] = if upload.is_some() {
        &["debug"]
    } else {
        &["internal", "debug"]
    };
    let mut query = Query::parse(raw, &[], &["add"], flags)?;
    check_target(state, id, &prpa).await?;
    let backend = build::buildinfo(state)?;
    // Bound buffered uploads across the entire RPC, not just body extraction.
    let _slot = state.buildinfo_slots.try_acquire().map_err(|_| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "buildinfo_busy",
            "Too many buildinfo requests",
        )
    })?;
    let mut options = BuildInfoRequest::default();
    options.add = query.take_many("add");
    options.internal = query.flag("internal");
    options.debug = query.flag("debug");
    if let Some(request) = upload {
        let bytes = Bytes::from_request(request, state).await.map_err(|error| {
            if error.status() == StatusCode::PAYLOAD_TOO_LARGE {
                ApiError::body_too_large()
            } else {
                invalid("body")
            }
        })?;
        options.upload = Some(bytes.into());
    }
    let info = backend.buildinfo(&prpa, target, options).await?;
    xml::backend_response(&info)
}

fn illegal_package(package: &str) -> ApiError {
    ApiError::backend(
        StatusCode::BAD_REQUEST,
        format!("packid '{package}' is illegal"),
    )
}

fn repository_subject(package: &str) -> Result<BuildInfoSubject, ApiError> {
    // BSVerify::verify_packid_repositorybuild allows more than a package label.
    let flavor = package.split_once(':').map(|(_, flavor)| flavor);
    if flavor.is_some_and(|s| {
        s.is_empty()
            || s.starts_with(['_', '.'])
            || s.bytes().any(|b| matches!(b, 0..=31 | b'/' | b':'))
    }) {
        return Err(illegal_package(package));
    }
    Ok(BuildInfoSubject::Repository {
        flavor: flavor.map(str::to_owned),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repository_flavors_follow_backend_packid_rules() {
        for flavor in ["", "_hidden", ".hidden", "a:b", "a/b", "a\n"] {
            assert_eq!(
                repository_subject(&format!("_repository:{flavor}"))
                    .expect_err("illegal flavor")
                    .status(),
                StatusCode::BAD_REQUEST
            );
        }
        assert_eq!(
            repository_subject("_repository:+test").expect("valid flavor"),
            BuildInfoSubject::Repository {
                flavor: Some("+test".into())
            }
        );
    }
}
