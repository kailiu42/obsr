//! Build access checks and source package resolution.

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

pub(crate) fn source_package(package: &MultibuildName) -> Result<PackageName, ApiError> {
    // Flavors share their source package's policy. Generated products and
    // patchinfos have a colon in the source package name itself.
    let name = package.as_str();
    let source = match name.split_once(':') {
        Some((base, _)) if !matches!(base, "_product" | "_patchinfo") => base,
        _ => name,
    };
    source.parse().map_err(|_| invalid("package"))
}

pub(crate) async fn log(
    state: &AppState,
    principal: &Principal,
    prpa: &Prpa,
    package: &MultibuildName,
) -> Result<(), ApiError> {
    let source = source_package(package)?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flavors_share_policy_but_generated_packages_keep_their_names() {
        for (name, source) in [
            ("app:debug", "app"),
            ("_product:demo", "_product:demo"),
            ("_patchinfo:42", "_patchinfo:42"),
        ] {
            let package = name.parse().expect("multibuild name");
            assert_eq!(source_package(&package).expect("source").as_str(), source);
        }
    }
}
