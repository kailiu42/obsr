//! Blocking policy for unavailable build dependencies.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use obsr_model::types::{BlockMode, MultibuildName};

use super::Dependency;

/// OBS displays at most this many blocking binaries before an ellipsis.
const MAX_BLOCKING_BINARIES: usize = 10;

/// During the second cycle pass, a member can ignore peers at its own or greater change depth.
pub(super) struct CycleLevels<'a> {
    pub depth: usize,
    pub members: &'a BTreeMap<&'a MultibuildName, usize>,
}

pub(super) fn details(
    mode: BlockMode,
    dependencies: &[Dependency<'_>],
    notready: &BTreeSet<MultibuildName>,
    cycle: Option<CycleLevels<'_>>,
) -> Option<String> {
    let check_remote = match mode {
        BlockMode::Never => return None,
        BlockMode::Local => false,
        BlockMode::All => true,
    };

    let mut blocked = dependencies.iter().filter(|dependency| {
        // Wait for the local source even while the pool still supplies its
        // binaries from a repository on the search path.
        (notready.contains(dependency.source) || (check_remote && dependency.remote_notready))
            && !cycle.as_ref().is_some_and(|cycle| {
                cycle
                    .members
                    .get(dependency.source)
                    .is_some_and(|level| *level >= cycle.depth)
            })
    });

    let mut details = blocked.next()?.binary.to_owned();
    for dependency in blocked.by_ref().take(MAX_BLOCKING_BINARIES - 1) {
        let _ = write!(details, ", {}", dependency.binary);
    }
    if blocked.next().is_some() {
        details.push_str(", ...");
    }
    Some(details)
}

#[cfg(kani)]
mod verification;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_all_reports_remote_blockers_and_caps_details() {
        let source = MultibuildName::try_from("source").expect("valid package name");
        let dependencies = [
            "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten", "eleven",
        ]
        .map(|binary| Dependency {
            binary,
            source: &source,
            local: false,
            remote_notready: true,
        });
        let notready = BTreeSet::new();
        assert_eq!(
            details(BlockMode::Local, &dependencies, &notready, None),
            None
        );
        assert_eq!(
            details(BlockMode::Never, &dependencies, &notready, None),
            None
        );
        assert_eq!(
            details(BlockMode::All, &dependencies[..10], &notready, None).as_deref(),
            Some("one, two, three, four, five, six, seven, eight, nine, ten"),
        );
        assert_eq!(
            details(BlockMode::All, &dependencies, &notready, None).as_deref(),
            Some("one, two, three, four, five, six, seven, eight, nine, ten, ..."),
        );
    }
}
