use std::collections::BTreeSet;

use anyhow::Result;
use obsr_db::build::TargetInfo;
use obsr_db::source::meta::FlagSpec;
use obsr_db::source::packages::{PackageRepository, PgPackages};
use obsr_model::types::{
    Arch, FlagKind, FlagState, MultibuildName, PackageName, Producer, RepoName,
};
use sqlx::PgConnection;

use super::select::Candidate;

pub(super) async fn enabled_producers<'a>(
    conn: &mut PgConnection,
    target: &TargetInfo,
    project_flags: &[FlagSpec],
    candidates: &[Candidate<'a>],
    new_packages: &BTreeSet<&str>,
) -> Result<BTreeSet<&'a str>> {
    let repo = target.prpa.repository();
    let arch = target.prpa.arch();
    let project_default = enabled(project_flags, repo, arch, true);
    let producers: BTreeSet<_> = candidates
        .iter()
        .filter_map(|candidate| candidate.producer.as_package().map(base_package))
        .collect();
    let mut selected = BTreeSet::new();
    for producer in producers {
        let name: PackageName = producer.parse()?;
        let Some(package) = PgPackages
            .get_by_name(conn, target.project_id, &name)
            .await?
        else {
            if project_default && new_packages.contains(producer) {
                selected.insert(producer);
            }
            continue;
        };
        let meta = PgPackages.load_meta(conn, package.id).await?;
        if enabled(&meta.children.flags, repo, arch, project_default) {
            selected.insert(producer);
        }
    }
    Ok(selected)
}

pub(super) fn use_for_build(producer: &Producer, enabled: &BTreeSet<&str>) -> bool {
    producer
        .as_package()
        .is_none_or(|package| enabled.contains(base_package(package)))
}

pub(crate) fn base_package(package: &MultibuildName) -> &str {
    let name = package.as_str();
    match name.split_once(':') {
        Some((base, _)) if !matches!(base, "_product" | "_patchinfo") => base,
        _ => name,
    }
}

fn enabled(flags: &[FlagSpec], repository: &RepoName, arch: &Arch, default: bool) -> bool {
    flags
        .iter()
        .filter(|flag| {
            flag.kind == FlagKind::UseForBuild
                && flag
                    .repository
                    .as_ref()
                    .is_none_or(|repo| repo == repository)
                && flag.arch.as_ref().is_none_or(|scope| scope == arch)
        })
        .max_by_key(|flag| {
            // OBS gives repository scope precedence over architecture; disable breaks ties.
            (
                flag.repository.is_some(),
                flag.arch.is_some(),
                flag.state == FlagState::Disable,
            )
        })
        .map_or(default, |flag| flag.state == FlagState::Enable)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(state: FlagState, repository: Option<&str>, arch: Option<&str>) -> FlagSpec {
        FlagSpec {
            kind: FlagKind::UseForBuild,
            state,
            repository: repository.map(|repo| repo.parse().expect("valid repository")),
            arch: arch.map(|arch| arch.parse().expect("valid architecture")),
        }
    }

    #[test]
    fn flags_respect_specificity_and_inherit_when_no_rule_matches() {
        let repo = "standard".parse().expect("valid repository");
        let arch = "x86_64".parse().expect("valid architecture");
        let project = [
            rule(FlagState::Disable, Some("standard"), None),
            rule(FlagState::Enable, None, Some("x86_64")),
            rule(FlagState::Enable, Some("other"), Some("x86_64")),
        ];
        let parent = enabled(&project, &repo, &arch, true);
        assert!(!parent, "repository scope outranks architecture scope");
        assert!(!enabled(&[], &repo, &arch, parent));
        assert!(enabled(
            &[rule(FlagState::Enable, None, None)],
            &repo,
            &arch,
            parent
        ));
        assert!(!enabled(
            &[
                rule(FlagState::Disable, Some("standard"), Some("x86_64")),
                rule(FlagState::Enable, Some("standard"), Some("x86_64")),
            ],
            &repo,
            &arch,
            parent
        ));
    }

    #[test]
    fn multibuild_inherits_base_flags_but_generated_packages_use_their_own() {
        assert_eq!(
            base_package(&"foo:debug".parse().expect("valid flavored package")),
            "foo"
        );
        assert_eq!(
            base_package(&"_patchinfo:patch".parse().expect("valid patchinfo")),
            "_patchinfo:patch"
        );
    }

    #[test]
    fn uploaded_binaries_remain_eligible_when_build_producers_are_disabled() {
        let disabled = "pkg".parse().expect("valid build producer");
        let enabled = BTreeSet::new();
        assert!(!use_for_build(&disabled, &enabled));
        assert!(use_for_build(&Producer::Volatile, &enabled));
    }
}
