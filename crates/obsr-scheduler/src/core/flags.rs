//! OBS flag specificity and inheritance.

use obsr_db::source::meta::FlagSpec;
use obsr_model::types::{Arch, FlagKind, FlagState, Prpa, RepoName};

/// Resolve a project or package flag for this repository and architecture.
///
/// A repository restriction scores four, an architecture restriction two, and
/// `disable` one. Only matching rules count; equally ranked rules necessarily
/// agree, so declaration order cannot break ties.
#[must_use]
pub fn enabled(
    rules: &[FlagSpec],
    kind: FlagKind,
    repository: &RepoName,
    arch: &Arch,
    default: FlagState,
) -> bool {
    resolve(
        rules.iter().map(|rule| Match {
            kind: rule.kind == kind,
            repository: rule.repository.as_ref().map(|scope| scope == repository),
            arch: rule.arch.as_ref().map(|scope| scope == arch),
            enabled: rule.state == FlagState::Enable,
        }),
        default == FlagState::Enable,
    )
}

/// Resolve recipe checks independently of prjconf and build eligibility.
#[must_use]
pub(crate) fn check(target: &Prpa, project: &[FlagSpec], package: &[FlagSpec]) -> bool {
    let repository = target.repository();
    let arch = target.arch();
    let inherited = enabled(
        project,
        FlagKind::Check,
        repository,
        arch,
        FlagState::Enable,
    );
    enabled(package, FlagKind::Check, repository, arch, state(inherited))
}

// An absent scope is a wildcard, not an unsuccessful comparison.
#[derive(Clone, Copy)]
struct Match {
    kind: bool,
    repository: Option<bool>,
    arch: Option<bool>,
    enabled: bool,
}

fn resolve(rules: impl Iterator<Item = Match>, default: bool) -> bool {
    rules
        .filter(|r| r.kind && r.repository != Some(false) && r.arch != Some(false))
        .max_by_key(|r| {
            4 * u8::from(r.repository.is_some())
                + 2 * u8::from(r.arch.is_some())
                + u8::from(!r.enabled)
        })
        .map_or(default, |r| r.enabled)
}

/// Convert a resolved flag into the inherited default for the next scope.
#[must_use]
pub fn state(enabled: bool) -> FlagState {
    if enabled {
        FlagState::Enable
    } else {
        FlagState::Disable
    }
}

#[cfg(kani)]
mod verification;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repository_match_outweighs_arch_only_but_disable_wins_equal_scope() {
        let repo = RepoName::try_from("standard").expect("valid repository");
        let arch = Arch::try_from("x86_64").expect("valid architecture");
        let kind = FlagKind::Build;
        let rules = [
            FlagSpec {
                kind,
                state: FlagState::Disable,
                repository: None,
                arch: Some(arch.clone()),
            },
            FlagSpec {
                kind,
                state: FlagState::Enable,
                repository: Some(repo.clone()),
                arch: None,
            },
            FlagSpec {
                kind,
                state: FlagState::Disable,
                repository: Some(repo.clone()),
                arch: None,
            },
        ];
        assert!(enabled(&rules[..2], kind, &repo, &arch, FlagState::Disable));
        assert!(!enabled(&rules, kind, &repo, &arch, FlagState::Enable));
    }
}
