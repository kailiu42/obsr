//! Blocking policy for unavailable build dependencies.

use std::collections::BTreeMap;

use obsr_model::types::{BlockMode, MultibuildName};

use super::Dependency;

/// OBS displays at most this many blocking binaries before an ellipsis.
const MAX_BLOCKING_BINARIES: usize = 10;

/// During the second cycle pass, a member can ignore peers at its own or greater change depth.
#[derive(Clone, Copy)]
pub(super) struct CycleLevels<'a> {
    pub depth: usize,
    pub members: &'a BTreeMap<&'a MultibuildName, usize>,
}

pub(super) fn blocking<'a>(
    mode: BlockMode,
    dependencies: &'a [Dependency<'a>],
    local_notready: impl Fn(&MultibuildName) -> bool + Clone + 'a,
    cycle: Option<CycleLevels<'a>>,
) -> impl Iterator<Item = (&'a Dependency<'a>, bool)> + Clone + 'a {
    let (check_local, check_remote) = match mode {
        BlockMode::Never => (false, false),
        BlockMode::Local => (true, false),
        BlockMode::All => (true, true),
    };
    dependencies.iter().filter_map(move |dependency| {
        // Wait for the local source even while the pool still supplies
        // its binaries from a repository on the search path.
        let local = check_local && local_notready(dependency.source);
        ((local || (check_remote && dependency.remote_notready))
            && !cycle.is_some_and(|cycle| {
                cycle
                    .members
                    .get(dependency.source)
                    .is_some_and(|level| *level >= cycle.depth)
            }))
        .then_some((dependency, local))
    })
}

pub(super) fn details(mut blocked: impl Iterator<Item = impl AsRef<str>>) -> Option<String> {
    let mut details = blocked.next()?.as_ref().to_owned();
    for binary in blocked.by_ref().take(MAX_BLOCKING_BINARIES - 1) {
        details.push_str(", ");
        details.push_str(binary.as_ref());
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
        let render = |mode, deps: &[Dependency<'_>]| {
            details(blocking(mode, deps, |_| false, None).map(|(dep, _)| dep.binary))
        };
        assert_eq!(render(BlockMode::Local, &dependencies), None);
        assert_eq!(render(BlockMode::Never, &dependencies), None);
        assert_eq!(
            render(BlockMode::All, &dependencies[..10]).as_deref(),
            Some("one, two, three, four, five, six, seven, eight, nine, ten"),
        );
        assert_eq!(
            render(BlockMode::All, &dependencies).as_deref(),
            Some("one, two, three, four, five, six, seven, eight, nine, ten, ..."),
        );
    }
}
