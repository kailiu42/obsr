//! PKGBUILD parser properties.

use std::fmt::Write as _;

use bstr::BString;
use obsr_buildrecipe::prjconf::read_config;
use obsr_buildrecipe::recipe::{RecipeError, arch};
use proptest::prelude::*;

use crate::strategies::{
    bytes_from, scaled_config,
    shell::{Format, ORPHAN_ELIF, Reference, conditional, render_conditional, variable, word},
    token,
};

const X86: [&str; 4] = ["i386", "i486", "i586", "i686"];
const ARCHES: &[&str] = &[
    "any", "i386", "i486", "i586", "i686", "x86_64", "aarch64", "riscv64",
];
const TARGETS: &[(&str, &str)] = &[
    ("i386", "i686"),
    ("i486", "i686"),
    ("i586", "i686"),
    ("i686", "i686"),
    ("x86_64", "x86_64"),
    ("aarch64", "aarch64"),
];

proptest! {
    #![proptest_config(scaled_config(4))]

    /// R1: arbitrary bytes parse without panicking and with deterministic results.
    #[test]
    fn arbitrary_pkgbuild_is_deterministic(
        input in bytes_from(b"pkgnamearchmakedependsifelsefi()+=_'\"$%{}#; \t\n\r", 512),
    ) {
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
    fn pkgbuild_arrays_preserve_words_and_dependency_order(
        first in prop::collection::vec(word(), 1..=5),
        appended in prop::collection::vec(word(), 1..=4),
        plain in variable(Reference::Plain),
        braced in variable(Reference::Braced),
        (target, suffix) in prop::sample::select(TARGETS),
    ) {
        let mut text = format!("_plain={}\n_braced={}\n", plain.value, braced.value);
        writeln!(
            text,
            "depends_{suffix}=(target-run)\n\
             checkdepends_{suffix}=(target-check)\n\
             makedepends_{suffix}=(target-make)\n\
             depends_other=(wrong-target)\n\
             depends=(run)\n\
             checkdepends=(check)\n\
             makedepends=(",
        )
        .expect("writing to a String cannot fail");
        for word in &first {
            word.render_into(&mut text);
            text.push('\n');
        }
        plain.render_into(&mut text, "_plain");
        text.push_str("\n)\nmakedepends+=(");
        braced.render_into(&mut text, "_braced");
        for word in &appended {
            text.push(' ');
            word.render_into(&mut text);
        }
        text.push_str(")\n");

        let config = read_config(target.as_bytes(), b"");
        let parsed = arch::parse(&config, text.as_bytes())?;
        let mut expected: Vec<_> = first.into_iter().map(|word| BString::from(word.value)).collect();
        expected.extend([BString::from(plain.value), BString::from(braced.value)]);
        expected.extend(appended.into_iter().map(|word| BString::from(word.value)));
        expected.extend(["check", "run", "target-make", "target-check", "target-run"].map(BString::from));
        prop_assert_eq!(parsed.deps, expected, "input: {:?}", text);
    }

    /// A3: the package name is the first array element and architectures form a sorted set.
    #[test]
    fn pkgbuild_name_and_architecture_projection(
        names in prop::collection::vec(token(), 1..=4),
        arches in prop::option::of(prop::collection::vec(prop::sample::select(ARCHES), 0..=6)),
    ) {
        let mut text = format!("pkgname=({})\n", names.join(" "));
        if let Some(arches) = &arches {
            writeln!(text, "arch=({})", arches.join(" ")).expect("writing to a String cannot fail");
        }
        let expected_arches = arches
            .filter(|arches| !arches.is_empty() && !arches.contains(&"any"))
            .map(|mut arches| {
                if arches.iter().any(|arch| X86.contains(arch)) {
                    arches.extend(X86);
                }
                arches.sort_unstable();
                arches.dedup();
                arches.into_iter().map(BString::from).collect::<Vec<_>>()
            });

        let config = read_config(b"x86_64", b"");
        let parsed = arch::parse(&config, text.as_bytes())?;
        prop_assert_eq!(parsed.name, names.first().map(|name| BString::from(name.as_str())));
        prop_assert_eq!(parsed.exclarch, expected_arches, "input: {:?}", text);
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
