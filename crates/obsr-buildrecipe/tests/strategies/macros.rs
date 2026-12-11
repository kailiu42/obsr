//! Macro definitions and documents that use them.

use proptest::prelude::*;

/// `%define` lines for distinct names, with bodies that may refer to each other.
pub fn definitions() -> impl Strategy<Value = Vec<(String, String)>> {
    prop::collection::btree_map(
        super::name(),
        prop::collection::vec(
            prop_oneof![
                "[a-z0-9 ]{1,4}",
                super::name().prop_map(|name| format!("%{{{name}}}")),
                super::name().prop_map(|name| format!("%{{?{name}:x}}")),
                Just("%%".to_owned()),
                (0_u8..10, 0_u8..10).prop_map(|(a, b)| format!("%[{a} + {b}]")),
            ],
            0..4,
        )
        .prop_map(|parts| parts.concat()),
        1..8,
    )
    .prop_map(|map| map.into_iter().collect())
}

/// A normalized `%define` line as accepted by `MacroTable::from_definitions`.
pub fn define_line(name: &str, body: &str) -> String {
    format!("%define {name} {body}")
}

/// A line that refers to each name in turn.
pub fn probe_line(names: &[&str]) -> String {
    names.iter().map(|name| format!("<%{{{name}}}>")).collect()
}

/// A document of definitions that double in size, then uses of the largest.
///
/// Each use of level `n` expands to `2^n` bytes, which exhausts small budgets.
pub fn exponential_document() -> impl Strategy<Value = Vec<String>> {
    (1_usize..16, prop::collection::vec(0_usize..16, 1..6)).prop_map(|(levels, uses)| {
        let mut lines = vec!["%define e0 x".to_owned()];
        for level in 1..=levels {
            let previous = level - 1;
            lines.push(format!("%define e{level} %{{e{previous}}}%{{e{previous}}}"));
        }
        for level in uses {
            lines.push(format!("use %{{e{}}}", level.min(levels)));
        }
        lines
    })
}
