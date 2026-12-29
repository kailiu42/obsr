use obsr_db::source::meta::FlagSpec;
use obsr_model::types::{Arch, FlagKind, FlagState, RepoName};

#[derive(Debug, Clone, Copy)]
pub(super) struct FlagRules<'a>(pub(super) &'a [FlagSpec]);

impl FlagRules<'_> {
    pub(super) fn effective(
        self,
        kind: FlagKind,
        repo: Option<&RepoName>,
        arch: Option<&Arch>,
    ) -> FlagState {
        self.find(kind, repo, arch).unwrap_or_else(|| default(kind))
    }

    pub(super) fn find(
        self,
        kind: FlagKind,
        repo: Option<&RepoName>,
        arch: Option<&Arch>,
    ) -> Option<FlagState> {
        let mut best = None;
        for rule in self.0.iter().filter(|rule| rule.kind == kind) {
            let rule_repo = rule.repository.as_ref();
            let rule_arch = rule.arch.as_ref();
            if (rule_repo.is_some() && rule_repo != repo)
                || (rule_arch.is_some() && rule_arch != arch)
            {
                continue;
            }

            // Repository specificity wins even over a matching architecture-only rule.
            let rank = (rule_repo.is_some(), rule_arch.is_some());
            if rank == (true, true) {
                return Some(rule.state);
            }
            if best.is_none_or(|(best_rank, _)| rank > best_rank) {
                best = Some((rank, rule.state));
            }
        }
        best.map(|(_, state)| state)
    }

    pub(super) fn hidden(self) -> bool {
        self.contains(FlagKind::Access, FlagState::Disable)
    }

    pub(super) fn locked(self) -> bool {
        self.contains(FlagKind::Lock, FlagState::Enable)
    }

    pub(super) fn source_protected(self) -> bool {
        self.effective(FlagKind::SourceAccess, None, None) == FlagState::Disable
    }

    fn contains(self, kind: FlagKind, state: FlagState) -> bool {
        self.0
            .iter()
            .any(|rule| rule.kind == kind && rule.state == state)
    }
}

pub(super) fn inherited(
    package: FlagRules<'_>,
    project: FlagRules<'_>,
    kind: FlagKind,
    repo: Option<&RepoName>,
    arch: Option<&Arch>,
) -> FlagState {
    package
        .find(kind, repo, arch)
        .unwrap_or_else(|| project.effective(kind, repo, arch))
}

const fn default(kind: FlagKind) -> FlagState {
    match kind {
        FlagKind::Lock | FlagKind::Debuginfo => FlagState::Disable,
        FlagKind::Access
        | FlagKind::BinaryDownload
        | FlagKind::Build
        | FlagKind::Check
        | FlagKind::Publish
        | FlagKind::SourceAccess
        | FlagKind::UseForBuild => FlagState::Enable,
    }
}
