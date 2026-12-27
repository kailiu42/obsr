use axum::{
    Extension,
    body::Bytes,
    extract::{FromRequest, Path, RawQuery, Request, State, rejection::PathRejection},
    http::{HeaderMap, StatusCode, header},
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
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let Path(path) = path.map_err(|_| invalid("path"))?;
    respond(
        &state,
        &subject,
        &principal,
        path,
        raw.as_deref(),
        legacy_osc(&headers),
        None,
    )
    .await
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
        legacy_osc(request.headers()),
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
    legacy: bool,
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
        &["debug", "striphdrmd5"]
    } else {
        &["internal", "debug", "striphdrmd5"]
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
    options.strip_hdrmd5 = legacy || query.flag("striphdrmd5");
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

fn legacy_osc(headers: &HeaderMap) -> bool {
    let Some(version) = headers
        .get(header::USER_AGENT)
        .and_then(|ua| ua.as_bytes().strip_prefix(b"osc/0."))
    else {
        return false;
    };
    // Ruby String#to_i accepts leading whitespace, a sign and digit separators.
    // Only the comparison with 175 matters, even for arbitrarily long versions.
    let version = version.trim_ascii_start();
    let mut digits = version.strip_prefix(b"+").unwrap_or(version);
    let mut minor = 0u16;
    while let [digit @ b'0'..=b'9', rest @ ..] = digits {
        minor = minor * 10 + u16::from(digit - b'0');
        if minor >= 175 {
            return false;
        }
        digits = rest.strip_prefix(b"_").unwrap_or(rest);
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn osc_minor_uses_the_leading_integer_without_overflow() {
        for (ua, legacy) in [
            ("osc/1.0", false),
            ("osc/0.174.1", true),
            ("osc/0.175.0", false),
            ("osc/0.", true),
            ("osc/0.foo", true),
            ("osc/0.-999", true),
            ("osc/0. +001_75rc", false),
            ("osc/0.999999999999999999999999", false),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(header::USER_AGENT, ua.parse().expect("user agent"));
            assert_eq!(legacy_osc(&headers), legacy, "{ua}");
        }
    }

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
