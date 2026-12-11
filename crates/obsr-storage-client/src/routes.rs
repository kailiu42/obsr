//! Route templates and safe URL construction for `obsr.storage.v1`.

use obsr_model::types::{FileName, Md5, PackageName, ProjectName, SrcMd5};
use thiserror::Error;
use url::Url;

/// Service shard identity.
pub const SHARD_PATH: &str = "/v1/shard";
/// Service-side source blob upload.
pub const SOURCE_PUT_PATH: &str = "/v1/src/{project}/{package}/{name}";
/// Service-side source blob download or metadata lookup.
pub const SOURCE_READ_PATH: &str = "/v1/src/{project}/{package}/{md5}/{name}";
/// Capability-authenticated source input access.
pub const WORKER_SOURCE_READ_PATH: &str = "/v1/worker/src/{project}/{package}/{srcmd5}/{name}";

/// A shard endpoint is not a valid HTTP base URL.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("storage base URL must be HTTP(S) with a host and without credentials, query or fragment")]
pub struct RouteError;

/// Appends the shard identity route to a service endpoint.
///
/// # Errors
///
/// Returns [`RouteError`] if `base` is not a valid HTTP base URL.
pub fn shard_url(base: &Url) -> Result<Url, RouteError> {
    append(base, ["v1", "shard"])
}

/// Appends the source blob upload route to a service endpoint.
///
/// # Errors
///
/// Returns [`RouteError`] if `base` is not a valid HTTP base URL.
pub fn source_put_url(
    base: &Url,
    project: &ProjectName,
    package: &PackageName,
    name: &FileName,
) -> Result<Url, RouteError> {
    append(
        base,
        [
            "v1",
            "src",
            project.as_str(),
            package.as_str(),
            name.as_str(),
        ],
    )
}

/// Appends the source blob read route to a service endpoint.
///
/// # Errors
///
/// Returns [`RouteError`] if `base` is not a valid HTTP base URL.
pub fn source_read_url(
    base: &Url,
    project: &ProjectName,
    package: &PackageName,
    md5: &Md5,
    name: &FileName,
) -> Result<Url, RouteError> {
    append(
        base,
        [
            "v1",
            "src",
            project.as_str(),
            package.as_str(),
            md5.as_str(),
            name.as_str(),
        ],
    )
}

/// Appends the capability-only source route without changing the gateway authority or prefix.
///
/// # Errors
///
/// Returns [`RouteError`] if `external_url` is not a valid HTTP base URL.
pub fn worker_source_url(
    external_url: &Url,
    project: &ProjectName,
    package: &PackageName,
    srcmd5: &SrcMd5,
    name: &FileName,
) -> Result<Url, RouteError> {
    append(
        external_url,
        [
            "v1",
            "worker",
            "src",
            project.as_str(),
            package.as_str(),
            srcmd5.as_str(),
            name.as_str(),
        ],
    )
}

fn append<'a>(base: &Url, parts: impl IntoIterator<Item = &'a str>) -> Result<Url, RouteError> {
    if !matches!(base.scheme(), "http" | "https")
        || !base.has_host()
        || !base.username().is_empty()
        || base.password().is_some()
        || base.query().is_some()
        || base.fragment().is_some()
    {
        return Err(RouteError);
    }
    let mut url = base.clone();
    url.path_segments_mut()
        .map_err(|()| RouteError)?
        .pop_if_empty()
        .extend(parts);
    Ok(url)
}
