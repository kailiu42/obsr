//! Build access checks and source package resolution.

use std::collections::HashSet;

use obsr_model::types::{MultibuildName, PackageName, ProjectName, Prpa};

use crate::{
    app::AppState,
    authz::{Denial, LockMode, Subject},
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
    source_name(package).parse().map_err(|_| invalid("package"))
}

fn source_name(package: &MultibuildName) -> &str {
    // Flavors share their source package's policy. Generated products and
    // patchinfos have a colon in the source package name itself.
    let name = package.as_str();
    match name.split_once(':') {
        Some((base, _)) if !matches!(base, "_product" | "_patchinfo") => base,
        _ => name,
    }
}

fn distinct_sources(packages: &[MultibuildName]) -> impl Iterator<Item = (&MultibuildName, &str)> {
    let mut seen = HashSet::new();
    packages.iter().filter_map(move |package| {
        let source = source_name(package);
        seen.insert(source).then_some((package, source))
    })
}

pub(crate) struct PackageDenial<'a> {
    pub(crate) package: &'a MultibuildName,
    pub(crate) denial: Denial,
}

/// Check each source once, retaining the first requested flavor for error reporting.
pub(crate) async fn authorize_package_commands<'a>(
    state: &AppState,
    subject: &Subject,
    project: &ProjectName,
    packages: &'a [MultibuildName],
) -> Result<(), PackageDenial<'a>> {
    for (package, source) in distinct_sources(packages) {
        let source = source.parse().map_err(|_| PackageDenial {
            package,
            denial: Denial::Forbidden,
        })?;
        let _authorized = state
            .authz
            .package(subject, project, &source)
            .await
            .and_then(|scope| scope.modify(LockMode::Enforce))
            .map_err(|denial| PackageDenial {
                package,
                // Do not disclose existence or lock state to a non-maintainer.
                denial: match denial {
                    Denial::UnknownPackage { .. } | Denial::Locked => Denial::Forbidden,
                    other => other,
                },
            })?;
    }
    Ok(())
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
    fn command_checks_keep_the_first_flavor_per_source_in_request_order() {
        let packages = ["pkg:debug", "other", "pkg", "pkg:release", "other:debug"]
            .map(|name| name.parse().expect("multibuild name"));
        let checks: Vec<_> = distinct_sources(&packages)
            .map(|(package, source)| (package.as_str(), source))
            .collect();
        assert_eq!(checks, [("pkg:debug", "pkg"), ("other", "other")]);
    }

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
