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

/// A spec-like macro document: definitions, then lines that use them through
/// conditionals, expressions, build conditionals and escapes.
///
/// Each line is one macro call for the `macros` oracle kind.
pub fn spec_macro_document() -> impl Strategy<Value = String> {
    let use_line = prop_oneof![
        3 => super::name().prop_map(|name| format!("%{{{name}}}")),
        2 => (super::name(), "[a-z0-9 ]{0,4}").prop_map(|(name, text)| format!("%{{?{name}:{text}}}")),
        2 => (super::name(), "[a-z0-9 ]{0,4}").prop_map(|(name, text)| format!("%{{!?{name}:{text}}}")),
        2 => (0_u8..20, super::expr::comparison(), 0_u8..20)
            .prop_map(|(a, op, b)| format!("%[{a} {op} {b}]")),
        2 => (super::expr::version_literal(), super::expr::comparison(), super::expr::version_literal())
            .prop_map(|(a, op, b)| format!("%[v\"{a}\" {op} v\"{b}\"]")),
        1 => (prop::sample::select(&["bcond_with", "bcond_without"][..]), super::name())
            .prop_map(|(bcond, name)| format!("%{bcond} {name}")),
        1 => super::name().prop_map(|name| format!("%{{with {name}}}")),
        1 => Just("%%".to_owned()),
        1 => "[a-z0-9 %{}?:!]{0,8}",
    ];
    (definitions(), prop::collection::vec(use_line, 0..8)).prop_map(|(definitions, uses)| {
        let mut out = String::new();
        for (name, body) in &definitions {
            out.push_str(&define_line(name, body));
            out.push('\n');
        }
        for line in uses {
            out.push_str(&line);
            out.push('\n');
        }
        out
    })
}
