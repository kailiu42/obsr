//! Resolve a fresh subject for each read, including each SSE delivery.

use obsr_model::types::{MultibuildName, PackageName, ProjectName, Prpa};

use crate::{app::AppState, auth::Principal, error::ApiError, source::invalid};

pub(crate) async fn results(
    state: &AppState,
    principal: &Principal,
    project: &ProjectName,
) -> Result<(), ApiError> {
    let subject = state.authz.subject(principal).await?;
    state.authz.project(&subject, project).await?;
    Ok(())
}

pub(crate) async fn log(
    state: &AppState,
    principal: &Principal,
    prpa: &Prpa,
    package: &MultibuildName,
) -> Result<(), ApiError> {
    // Flavors share their source package's policy. Generated products and
    // patchinfos have a colon in the source package name itself.
    let name = package.as_str();
    let source = match name.split_once(':') {
        Some((base, _)) if !matches!(base, "_product" | "_patchinfo") => base,
        _ => name,
    };
    let source = source
        .parse::<PackageName>()
        .map_err(|_| invalid("package"))?;
    let subject = state.authz.subject(principal).await?;
    let scope = state
        .authz
        .package(&subject, prpa.project(), &source)
        .await?;
    scope.source_access()?;
    scope
        .project()
        .download_binaries(Some(prpa.repository()), Some(prpa.arch()))?;
    Ok(())
}
