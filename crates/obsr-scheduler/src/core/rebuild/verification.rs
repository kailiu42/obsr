//! Metadata decision table, including the four-hour boundary and signed clock extremes.

use super::*;

fn mode() -> RebuildMode {
    match kani::any::<u8>() % 3 {
        0 => RebuildMode::Transitive,
        1 => RebuildMode::Direct,
        _ => RebuildMode::Local,
    }
}

#[kani::proof]
fn unchanged_missing_and_source_changed_metadata() {
    let mode = mode();
    let now = kani::any();
    assert_eq!(
        decide(mode, MetaComparison::Unchanged, now, None),
        Rebuild::Done
    );
    assert_eq!(
        decide(mode, MetaComparison::Missing, now, None),
        Rebuild::Build(RebuildReason::NewBuild),
    );
    assert_eq!(
        decide(mode, MetaComparison::SourceChanged, now, None),
        Rebuild::Build(RebuildReason::SourceChange),
    );
}

#[kani::proof]
fn fake_metadata_retries_only_after_four_hours() {
    let mode = mode();
    let updated_at: i64 = kani::any();
    let now: i64 = kani::any();
    let elapsed = i128::from(now) - i128::from(updated_at);
    let expected = if elapsed >= 14_400 {
        Rebuild::Build(RebuildReason::RetryingBadBuild)
    } else {
        Rebuild::Failed
    };
    assert_eq!(
        decide(mode, MetaComparison::Fake { updated_at }, now, None),
        expected
    );
}

#[kani::proof]
fn dependency_changes_do_not_rebuild_local_packages() {
    let changed = MetaComparison::Changed {
        depth: kani::any(),
        packagechange: &[],
    };
    assert_eq!(
        decide(RebuildMode::Local, changed, kani::any(), None),
        Rebuild::Done
    );
}
