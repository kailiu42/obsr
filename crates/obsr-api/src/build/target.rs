use axum::http::StatusCode;
use obsr_db::source::projects::ProjectMetaSpec;
use obsr_model::types::Prpa;

use crate::error::ApiError;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum MissingTarget {
    Repository,
    Architecture,
}

impl MissingTarget {
    fn summary(self, target: &Prpa) -> String {
        let project = target.project();
        let repo = target.repository();
        match self {
            Self::Repository => format!("project '{project}' has no repository '{repo}'"),
            Self::Architecture => format!(
                "repository '{project}/{repo}' has no architecture '{}'",
                target.arch()
            ),
        }
    }

    pub(crate) fn backend(self, target: &Prpa) -> ApiError {
        ApiError::backend(StatusCode::NOT_FOUND, self.summary(target))
    }
}

// OBS checkprojrepoarch runs after project visibility has been checked.
pub(crate) fn check(meta: &ProjectMetaSpec, target: &Prpa) -> Result<(), MissingTarget> {
    let repository = meta
        .children
        .repositories
        .iter()
        .find(|repo| &repo.name == target.repository())
        .ok_or(MissingTarget::Repository)?;
    if !repository.architectures.contains(target.arch()) {
        return Err(MissingTarget::Architecture);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use obsr_db::source::meta::RepositorySpec;

    use super::*;

    #[test]
    fn checks_configured_targets_and_describes_missing_components() {
        let mut meta = ProjectMetaSpec::default();
        meta.children.repositories.push(RepositorySpec {
            name: "standard".parse().expect("repository name"),
            rebuild: None,
            block: None,
            linked_build: None,
            paths: Vec::new(),
            architectures: vec!["x86_64".parse().expect("architecture")],
        });
        let configured = "Core/standard/x86_64".parse().expect("configured target");
        assert_eq!(check(&meta, &configured), Ok(()));

        for (prpa, expected, summary) in [
            (
                "Core/missing/x86_64",
                MissingTarget::Repository,
                "project 'Core' has no repository 'missing'",
            ),
            (
                "Core/standard/aarch64",
                MissingTarget::Architecture,
                "repository 'Core/standard' has no architecture 'aarch64'",
            ),
        ] {
            let target = prpa.parse().expect("build target");
            let missing = check(&meta, &target).expect_err("target is not configured");
            assert_eq!(missing, expected, "{prpa}");
            assert_eq!(missing.summary(&target), summary, "{prpa}");
        }
    }
}
