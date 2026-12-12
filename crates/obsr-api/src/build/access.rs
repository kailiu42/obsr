//! Build access checks and source package resolution.

use obsr_model::types::{MultibuildName, PackageName, ProjectName, Prpa};

use crate::{
    app::AppState,
    authz::{Denial, Subject},
    error::ApiError,
    source::invalid,
};

pub(crate) async fn results(
    state: &AppState,
    subject: &Subject,
    project: &ProjectName,
) -> Result<i64, Denial> {
    Ok(state.authz.project(subject, project).await?.id())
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
    subject: &Subject,
    prpa: &Prpa,
    source: &PackageName,
) -> Result<(), Denial> {
    let scope = state.authz.package(subject, prpa.project(), source).await?;
    scope.source_access()?;
    scope
        .project()
        .download_binaries(Some(prpa.repository()), Some(prpa.arch()))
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
