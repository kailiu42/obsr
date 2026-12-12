//! APKBUILD parser properties.

use std::fmt::Write as _;

use bstr::BString;
use obsr_buildrecipe::prjconf::read_config;
use obsr_buildrecipe::recipe::{RecipeError, apk};
use proptest::prelude::*;

use crate::strategies::{
    bytes_from, name, scaled_config,
    shell::{Format, ORPHAN_ELIF, conditional, render_conditional},
    token,
};

#[derive(Debug)]
struct Dependency {
    name: String,
    fuzzy_version: Option<u8>,
}

impl Dependency {
    fn normalized(&self) -> BString {
        match self.fuzzy_version {
            Some(version) => BString::from(format!("{}=~{version}", self.name)),
            None => BString::from(self.name.as_str()),
        }
    }
}

fn dependencies(min: usize) -> impl Strategy<Value = Vec<Dependency>> {
    prop::collection::vec(
        (token(), prop::option::of(1..=20_u8)).prop_map(|(name, fuzzy_version)| Dependency {
            name,
            fuzzy_version,
        }),
        min..=4,
    )
}

fn render_dependencies(
    text: &mut String,
    key: &str,
    deps: &[Dependency],
    separator: &str,
    quote: char,
) {
    write!(text, "{key}={quote}").expect("writing to a String cannot fail");
    for (i, dependency) in deps.iter().enumerate() {
        if i != 0 {
            text.push_str(separator);
        }
        text.push_str(&dependency.name);
        if let Some(version) = dependency.fuzzy_version {
            write!(text, "~{version}").expect("writing to a String cannot fail");
        }
    }
    writeln!(text, "{quote}").expect("writing to a String cannot fail");
}

#[derive(Clone, Debug)]
enum Subpackages {
    Unset,
    Empty,
    Zero,
    List(Vec<(String, Option<String>)>),
}

fn subpackages() -> impl Strategy<Value = Subpackages> {
    prop_oneof![
        1 => Just(Subpackages::Unset),
        1 => Just(Subpackages::Empty),
        1 => Just(Subpackages::Zero),
        3 => prop::collection::vec((name(), prop::option::of(name())), 1..=5)
            .prop_map(Subpackages::List),
    ]
}

proptest! {
    #![proptest_config(scaled_config(4))]

    /// R1: arbitrary bytes parse without panicking and with deterministic results.
    #[test]
    fn arbitrary_apkbuild_is_deterministic(
        input in bytes_from(b"pkgnamesubpackagesdependscheckoptions!~=_'\"$%{}()[]#; \t\n\r", 512),
    ) {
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
    fn apkbuild_dependencies_follow_group_precedence(
        depends in dependencies(2),
        make in prop::option::of(dependencies(0)),
        build in dependencies(1),
        host in dependencies(1),
        check in dependencies(1),
        no_check in prop::option::of(any::<bool>()),
        quote in prop_oneof![Just('\''), Just('"')],
    ) {
        let mut text = String::new();
        render_dependencies(&mut text, "makedepends_host", &host, " ", quote);
        render_dependencies(&mut text, "checkdepends", &check, "\t ", quote);
        render_dependencies(&mut text, "makedepends_build", &build, " ", quote);
        if let Some(make) = &make {
            render_dependencies(&mut text, "makedepends", make, "\t", quote);
        }
        match no_check {
            Some(true) => text.push_str("options='strip\t!check\ndebug'\n"),
            Some(false) => text.push_str("options='!check-extra debug'\n"),
            None => {}
        }
        render_dependencies(&mut text, "depends", &depends, "\n\t", quote);

        let [make_first, make_second] = match make.as_deref() {
            Some(make) => [make, &[]],
            None => [build.as_slice(), host.as_slice()],
        };
        let check = if no_check == Some(true) { &[] } else { check.as_slice() };
        let expected: Vec<_> = [depends.as_slice(), make_first, make_second, check]
            .into_iter()
            .flatten()
            .map(Dependency::normalized)
            .collect();

        let config = read_config(b"x86_64", b"");
        let parsed = apk::parse(&config, text.as_bytes())?;
        prop_assert_eq!(parsed.deps, expected, "input: {:?}", text);
    }

    /// K3: a truthy subpackage list preserves names and strips function suffixes.
    #[test]
    fn apkbuild_subpackages_keep_names_without_functions(
        pkgname in prop::option::of(name()),
        subpackages in subpackages(),
    ) {
        let mut text = String::from("arch='x86_64 aarch64'\n");
        if let Some(name) = &pkgname {
            writeln!(text, "pkgname={name}").expect("writing to a String cannot fail");
        }
        let expected: Vec<BString> = match subpackages {
            Subpackages::Unset => Vec::new(),
            Subpackages::Empty => {
                text.push_str("subpackages=''\n");
                Vec::new()
            }
            Subpackages::Zero => {
                text.push_str("subpackages='0'\n");
                Vec::new()
            }
            Subpackages::List(entries) => {
                text.push_str("subpackages='");
                let mut names = vec![BString::from(pkgname.unwrap_or_default())];
                for (index, (name, function)) in entries.into_iter().enumerate() {
                    if index != 0 {
                        text.push(' ');
                    }
                    text.push_str(&name);
                    if let Some(function) = function {
                        text.push(':');
                        text.push_str(&function);
                    }
                    names.push(BString::from(name));
                }
                text.push_str("'\n");
                names
            }
        };

        let config = read_config(b"x86_64", b"");
        let parsed = apk::parse(&config, text.as_bytes())?;
        prop_assert_eq!(parsed.subpacks, expected, "input: {:?}", text);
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
