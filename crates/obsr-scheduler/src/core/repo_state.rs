//! Repository completion and publication decisions.

use obsr_model::types::{PackageCode, RepoStateCode};

use super::Decision;

pub(super) fn aggregate<'a>(
    decisions: impl IntoIterator<Item = &'a Decision>,
    publish_enabled: bool,
) -> RepoStateCode {
    let mut blocked = false;
    for decision in decisions {
        match decision {
            Decision::Build(_) => return RepoStateCode::Building,
            Decision::NeedsMeta => blocked = true,
            Decision::Status(status) => match status.code {
                PackageCode::Scheduled => return RepoStateCode::Building,
                PackageCode::Blocked => blocked = true,
                _ => {}
            },
        }
    }
    if blocked {
        RepoStateCode::Blocked
    } else if publish_enabled {
        RepoStateCode::Finished
    } else {
        RepoStateCode::Unpublished
    }
}

/// Emit `repo.finished` on entering `finished` or when its contents advance.
///
/// `published_generation` is the generation recorded when the last
/// `repo.finished` was emitted, not the publisher's asynchronous state.
#[must_use]
pub fn should_publish(
    previous: Option<&RepoStateCode>,
    current: &RepoStateCode,
    full_generation: Option<i64>,
    published_generation: Option<i64>,
) -> bool {
    *current == RepoStateCode::Finished
        && (previous != Some(current) || full_generation > published_generation)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn publication_requires_completion_and_an_unpublished_generation_or_transition() {
        let finished = &RepoStateCode::Finished;
        assert!(should_publish(None, finished, None, None));
        assert!(!should_publish(Some(finished), finished, Some(3), Some(3)));
        assert!(should_publish(Some(finished), finished, Some(4), Some(3)));
        assert!(!should_publish(
            Some(finished),
            &RepoStateCode::Unpublished,
            Some(4),
            Some(3),
        ));
    }
}
