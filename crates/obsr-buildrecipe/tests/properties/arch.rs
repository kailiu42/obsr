//! PKGBUILD parser properties.

use bstr::BString;
use obsr_buildrecipe::prjconf::read_config;
use obsr_buildrecipe::recipe::{RecipeError, arch};
use proptest::prelude::*;

use crate::strategies::{
    arch as model, scaled_config,
    shell::{Format, ORPHAN_ELIF, conditional, render_conditional},
};

proptest! {
    #![proptest_config(scaled_config(4))]

    /// R1: arbitrary bytes parse without panicking and with deterministic results.
    #[test]
    fn arbitrary_pkgbuild_is_deterministic(input in model::bytes()) {
        let config = read_config(b"x86_64", b"");
        prop_assert_eq!(arch::parse(&config, &input), arch::parse(&config, &input));
    }

    /// R1/C1: generated conditionals are deterministic and keep exactly their active assignments.
    #[test]
    fn pkgbuild_conditionals_keep_visible_assignments(item in conditional()) {
        let (text, expected) = render_conditional(&item, Format::Pkgbuild);
        let config = read_config(b"x86_64", b"");
        let first = arch::parse(&config, text.as_bytes());
        let second = arch::parse(&config, text.as_bytes());
        prop_assert_eq!(&first, &second, "input: {:?}", text);
        let parsed = first?;
        let expected: Vec<_> = expected.into_iter().map(BString::from).collect();
        prop_assert_eq!(parsed.deps, expected, "input: {:?}", text);
    }
}

proptest! {
    /// A2: array quoting, continuation, appending, and references preserve dependency words.
    #[test]
    fn pkgbuild_arrays_preserve_words_and_dependency_order(model in model::arrays()) {
        let text = model.render();
        let config = read_config(model.target.as_bytes(), b"");
        let parsed = arch::parse(&config, text.as_bytes())?;
        prop_assert_eq!(parsed.deps, model.expected(), "input: {:?}", text);
    }

    /// A3: the package name is the first array element and architectures form a sorted set.
    #[test]
    fn pkgbuild_name_and_architecture_projection(model in model::packages()) {
        let text = model.render();
        let config = read_config(b"x86_64", b"");
        let parsed = arch::parse(&config, text.as_bytes())?;
        prop_assert_eq!(parsed.name, model.expected_name());
        prop_assert_eq!(parsed.exclarch, model.expected_arches(), "input: {:?}", text);
        prop_assert!(parsed.subpacks.is_empty(), "input: {:?}", text);
    }
}

#[test]
fn pkgbuild_rejects_orphan_elif() {
    let config = read_config(b"x86_64", b"");
    let parsed = arch::parse(&config, ORPHAN_ELIF);
    assert!(
        matches!(parsed, Err(RecipeError::Malformed(_))),
        "{parsed:?}"
    );
}
