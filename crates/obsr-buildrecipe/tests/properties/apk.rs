//! APKBUILD parser properties.

use bstr::BString;
use obsr_buildrecipe::prjconf::read_config;
use obsr_buildrecipe::recipe::{RecipeError, apk};
use proptest::prelude::*;

use crate::strategies::{
    apk as model, scaled_config,
    shell::{Format, ORPHAN_ELIF, conditional, render_conditional},
};

proptest! {
    #![proptest_config(scaled_config(4))]

    /// R1: arbitrary bytes parse without panicking and with deterministic results.
    #[test]
    fn arbitrary_apkbuild_is_deterministic(input in model::bytes()) {
        let config = read_config(b"x86_64", b"");
        prop_assert_eq!(apk::parse(&config, &input), apk::parse(&config, &input));
    }

    /// R1/C1: generated conditionals are deterministic and keep exactly their active assignments.
    #[test]
    fn apkbuild_conditionals_keep_visible_assignments(item in conditional()) {
        let (text, expected) = render_conditional(&item, Format::Apkbuild);
        let config = read_config(b"x86_64", b"");
        let first = apk::parse(&config, text.as_bytes());
        let second = apk::parse(&config, text.as_bytes());
        prop_assert_eq!(&first, &second, "input: {:?}", text);
        let parsed = first?;
        let expected: Vec<_> = expected.into_iter().map(BString::from).collect();
        prop_assert_eq!(parsed.deps, expected, "input: {:?}", text);
    }
}

proptest! {
    /// K2: dependency groups, check suppression, and fuzzy versions follow package semantics.
    #[test]
    fn apkbuild_dependencies_follow_group_precedence(model in model::dependency_document()) {
        let text = model.render();
        let config = read_config(b"x86_64", b"");
        let parsed = apk::parse(&config, text.as_bytes())?;
        prop_assert_eq!(parsed.deps, model.expected(), "input: {:?}", text);
    }

    /// K3: a truthy subpackage list preserves names and strips function suffixes.
    #[test]
    fn apkbuild_subpackages_keep_names_without_functions(model in model::subpackage_document()) {
        let text = model.render();
        let config = read_config(b"x86_64", b"");
        let parsed = apk::parse(&config, text.as_bytes())?;
        prop_assert_eq!(parsed.subpacks, model.expected(), "input: {:?}", text);
        prop_assert!(parsed.exclarch.is_none(), "input: {:?}", text);
    }
}

#[test]
fn apkbuild_rejects_orphan_elif() {
    let config = read_config(b"x86_64", b"");
    let parsed = apk::parse(&config, ORPHAN_ELIF);
    assert!(
        matches!(parsed, Err(RecipeError::Malformed(_))),
        "{parsed:?}"
    );
}
