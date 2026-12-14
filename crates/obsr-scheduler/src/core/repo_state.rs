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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Publication {
    Keep,
    Pending,
    Finished,
}

/// The changes relevant to the last completion signalled by the scheduler.
pub(crate) struct PublicationChanges {
    pub(crate) clean: bool,
    pub(crate) pending: bool,
    pub(crate) policy: bool,
}

/// Signal completion only after a clean check, including policy-only changes.
pub(crate) fn publication(
    previous: Option<&RepoStateCode>,
    current: &RepoStateCode,
    full_generation: i64,
    published_generation: Option<i64>,
    changes: PublicationChanges,
) -> Publication {
    if !matches!(current, RepoStateCode::Finished) {
        Publication::Keep
    } else if !changes.clean {
        Publication::Pending
    } else if !matches!(previous, Some(RepoStateCode::Finished))
        || Some(full_generation) > published_generation
        || changes.pending
        || changes.policy
    {
        Publication::Finished
    } else {
        Publication::Keep
    }
}

#[cfg(kani)]
#[kani::proof]
#[kani::unwind(3)]
fn completion_requires_clean_finished_and_an_unannounced_change() {
    let clean = kani::any();
    let pending = kani::any();
    let policy = kani::any();
    let prior_finished = kani::any::<bool>();
    let finished = kani::any::<bool>();
    let generation = kani::any::<i64>();
    let published = kani::any::<bool>().then(kani::any::<i64>);
    let previous = prior_finished.then_some(&RepoStateCode::Finished);
    let current = if finished {
        &RepoStateCode::Finished
    } else {
        &RepoStateCode::Building
    };
    let result = publication(
        previous,
        current,
        generation,
        published,
        PublicationChanges {
            clean,
            pending,
            policy,
        },
    );
    assert_eq!(result == Publication::Pending, finished && !clean);
    assert_eq!(
        result == Publication::Finished,
        clean
            && finished
            && (!prior_finished
                || pending
                || policy
                || published.is_none_or(|old| generation > old))
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn publication_requires_completion_and_an_unpublished_generation_or_transition() {
        let finished = &RepoStateCode::Finished;
        let decision = |previous, current, full, published, clean, pending, policy| {
            publication(
                previous,
                current,
                full,
                published,
                PublicationChanges {
                    clean,
                    pending,
                    policy,
                },
            )
        };
        assert_eq!(
            decision(None, finished, 0, None, true, false, false),
            Publication::Finished
        );
        assert_eq!(
            decision(Some(finished), finished, 3, Some(3), true, false, false),
            Publication::Keep
        );
        assert_eq!(
            decision(Some(finished), finished, 3, Some(3), true, false, true),
            Publication::Finished
        );
        assert_eq!(
            decision(Some(finished), finished, 3, Some(3), true, true, false),
            Publication::Finished
        );
        assert_eq!(
            decision(Some(finished), finished, 4, Some(3), true, false, false),
            Publication::Finished
        );
        assert_eq!(
            decision(Some(finished), finished, 3, Some(3), false, false, true),
            Publication::Pending
        );
        assert_eq!(
            decision(
                Some(finished),
                &RepoStateCode::Unpublished,
                4,
                Some(3),
                true,
                false,
                true
            ),
            Publication::Keep,
        );
    }
}
