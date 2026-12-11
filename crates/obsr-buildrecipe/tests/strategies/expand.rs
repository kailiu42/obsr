//! Expansion requests in the canonical form `to_upstream_args` produces.

use bstr::BString;
use obsr_buildrecipe::expand::{ConflictKind, ExpandFlags, ExpandRequest, JobConflict};
use proptest::prelude::*;

/// A dependency token that starts with neither `-` nor `!`.
fn plain() -> impl Strategy<Value = BString> {
    prop_oneof![
        3 => "[a-z0-9][a-z0-9._:+]{0,7}",
        1 => "[a-z0-9][a-z0-9._:+]{0,7} >= [0-9.]{1,4}",
        1 => "\\([a-z]{1,4} (or|and) [a-z]{1,4}\\)",
    ]
    .prop_map(BString::from)
}

pub fn request() -> impl Strategy<Value = ExpandRequest> {
    (
        prop::collection::vec(plain(), 0..4),
        prop::collection::vec(plain(), 0..4),
        any::<bool>(),
        prop::collection::vec(plain(), 0..3),
        prop::collection::vec((plain(), any::<bool>()), 0..3),
        any::<[bool; 5]>(),
        any::<bool>(),
    )
        .prop_map(
            |(direct, deferred, boundary, ignores, conflicts, flags, extract_native)| {
                let [
                    ignore_conflicts,
                    keep_file_requires,
                    recommends,
                    supplements,
                    ignore_config_ignores,
                ] = flags;
                ExpandRequest {
                    direct_boundary: boundary || !deferred.is_empty(),
                    direct,
                    deferred,
                    ignores,
                    conflicts: conflicts
                        .into_iter()
                        .map(|(dependency, package)| JobConflict {
                            dependency,
                            kind: if package {
                                ConflictKind::Package
                            } else {
                                ConflictKind::Capability
                            },
                        })
                        .collect(),
                    flags: ExpandFlags {
                        ignore_conflicts,
                        keep_file_requires,
                        recommends,
                        supplements,
                        ignore_config_ignores,
                    },
                    extract_native,
                }
            },
        )
}
