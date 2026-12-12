//! RPM spec input models and renderers.

use std::fmt::Write as _;

use bstr::BString;
use proptest::prelude::*;

use super::{bytes_from, name, preprocess, rich, token};

const SPEC_BYTES: &[u8] = b"Name:VersionBuildRequires%#{}()[]!,=<>-_0123456789 \t\r\n";
const ARCHES: &[&str] = &["x86_64", "i586", "aarch64", "ppc64le"];
const SEPARATORS: &[&str] = &[",", ", ", " ", "\t"];

pub fn target_arch() -> impl Strategy<Value = &'static str> {
    prop::sample::select(ARCHES)
}

pub fn input() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        bytes_from(SPEC_BYTES, 512),
        (package_metadata(), build_dependencies()).prop_map(|(packages, deps)| {
            let mut text = packages.render();
            text.push_str(&deps.render());
            text.into_bytes()
        }),
    ]
}

#[derive(Debug)]
struct Qualifier {
    positive: Vec<&'static str>,
    negative: Vec<&'static str>,
}

impl Qualifier {
    fn render(&self, text: &mut String) {
        text.push_str(" [");
        for (i, term) in self.positive.iter().chain(&self.negative).enumerate() {
            if i != 0 {
                text.push(',');
            }
            if i == self.positive.len() {
                text.push('!');
            }
            text.push_str(term);
        }
        text.push(']');
    }

    fn applies_to(&self, arch: &str) -> bool {
        // A negated match restores the dependency even after a positive match.
        self.negative.contains(&arch)
            || (!self.positive.is_empty() && !self.positive.contains(&arch))
    }
}

fn qualifier() -> impl Strategy<Value = Qualifier> {
    prop_oneof![
        (
            prop::collection::vec(target_arch(), 1..=3),
            prop::collection::vec(target_arch(), 0..=3),
        ),
        (
            Just(Vec::new()),
            prop::collection::vec(target_arch(), 1..=3)
        ),
    ]
    .prop_map(|(positive, negative)| Qualifier { positive, negative })
}

type Comparison = ((&'static str, &'static str), String);

#[derive(Debug)]
struct Dependency {
    name: String,
    version: Option<Comparison>,
    qualifier: Option<Qualifier>,
    separator: &'static str,
}

impl Dependency {
    fn render(&self, text: &mut String) {
        text.push_str(&self.name);
        if let Some(((written, _), version)) = &self.version {
            write!(text, " {written} {version}").expect("writing to a String cannot fail");
        }
        if let Some(qualifier) = &self.qualifier {
            qualifier.render(text);
        }
    }

    fn canonical(&self, prefix: &str) -> BString {
        let name = &self.name;
        match &self.version {
            Some(((_, operator), version)) => format!("{prefix}{name} {operator} {version}"),
            None => format!("{prefix}{name}"),
        }
        .into()
    }
}

fn dependency() -> impl Strategy<Value = Dependency> {
    (
        token(),
        prop::option::of((
            prop::sample::select(
                &[
                    ("<", "<"),
                    ("=<", "<="),
                    ("=", "="),
                    ("=>", ">="),
                    (">", ">"),
                ][..],
            ),
            "[0-9][0-9a-z.:~^+-]{0,5}",
        )),
        prop::option::of(qualifier()),
        prop::sample::select(SEPARATORS),
    )
        .prop_map(|(name, version, qualifier, separator)| Dependency {
            name,
            version,
            qualifier,
            separator,
        })
}

#[derive(Debug)]
pub struct BuildDependencies {
    before_rich: Vec<Dependency>,
    rich: String,
    rich_separator: &'static str,
    after_rich: Vec<Dependency>,
    conflicts: Vec<Dependency>,
    ignores: Vec<Dependency>,
}

pub fn build_dependencies() -> impl Strategy<Value = BuildDependencies> {
    (
        prop::collection::vec(dependency(), 1..=4),
        rich::rich_dep(),
        prop::sample::select(SEPARATORS),
        prop::collection::vec(dependency(), 0..=3),
        prop::collection::vec(dependency(), 1..=4),
        prop::collection::vec(dependency(), 1..=4),
    )
        .prop_map(
            |(before_rich, rich, rich_separator, after_rich, conflicts, ignores)| {
                BuildDependencies {
                    before_rich,
                    rich: String::from_utf8(rich::render_parenthesized(&rich))
                        .expect("the rich dependency strategy emits ASCII"),
                    rich_separator,
                    after_rich,
                    conflicts,
                    ignores,
                }
            },
        )
}

fn render_list(deps: &[Dependency], text: &mut String) {
    for (i, dep) in deps.iter().enumerate() {
        if i != 0 {
            text.push_str(dep.separator);
        }
        dep.render(text);
    }
}

fn accepted<'a>(
    deps: &'a [Dependency],
    arch: &'a str,
    prefix: &'a str,
) -> impl Iterator<Item = BString> + 'a {
    deps.iter()
        .filter(move |dep| dep.qualifier.as_ref().is_none_or(|q| q.applies_to(arch)))
        .map(move |dep| dep.canonical(prefix))
}

impl BuildDependencies {
    pub fn render(&self) -> String {
        let mut text = String::from("BuildRequires: ");
        render_list(&self.before_rich, &mut text);
        text.push_str(self.rich_separator);
        text.push_str(&self.rich);
        // Whitespace delimits a rich dependency as a whole; a comma would be
        // part of its last whitespace-delimited token.
        text.push('\t');
        render_list(&self.after_rich, &mut text);
        text.push_str("\nBuildConflicts: ");
        render_list(&self.conflicts, &mut text);
        text.push_str("\n#!BuildIgnore: ");
        render_list(&self.ignores, &mut text);
        text.push('\n');
        text
    }

    pub fn expected(&self, arch: &str, conflict_prefix: &str) -> Vec<BString> {
        accepted(&self.before_rich, arch, "")
            .chain(std::iter::once(BString::from(self.rich.as_str())))
            .chain(accepted(&self.after_rich, arch, ""))
            .chain(accepted(&self.conflicts, arch, conflict_prefix))
            .chain(accepted(&self.ignores, arch, "-"))
            .collect()
    }
}

#[derive(Debug)]
pub struct PackageMetadata {
    pub main: Option<String>,
    packages: Vec<(String, bool)>,
    pub exclusive: Option<Vec<&'static str>>,
    pub excluded: Option<Vec<&'static str>>,
}

pub fn package_metadata() -> impl Strategy<Value = PackageMetadata> {
    (
        prop::option::of(name()),
        prop::collection::vec((name(), any::<bool>()), 0..=5),
        prop::option::of(prop::collection::vec(target_arch(), 0..=4)),
        prop::option::of(prop::collection::vec(target_arch(), 1..=4)),
    )
        .prop_map(|(main, packages, exclusive, excluded)| PackageMetadata {
            main,
            packages,
            exclusive,
            excluded,
        })
}

impl PackageMetadata {
    pub fn render(&self) -> String {
        self.render_arch_tags(false)
    }

    pub fn render_with_ignored_arch_tags(&self) -> String {
        self.render_arch_tags(true)
    }

    fn render_arch_tags(&self, extra: bool) -> String {
        let mut text = String::new();
        if let Some(main) = &self.main {
            writeln!(text, "Name: {main}").expect("writing to a String cannot fail");
        }
        for (tag, arches) in [
            ("ExclusiveArch", &self.exclusive),
            ("ExcludeArch", &self.excluded),
        ] {
            if let Some(arches) = arches {
                text.push_str(tag);
                text.push(':');
                for arch in arches {
                    text.push('\t');
                    text.push_str(arch);
                }
                text.push('\n');
            }
        }
        if extra {
            text.push_str("BuildArch: noarch\n");
        }
        for (name, explicit) in &self.packages {
            let option = if *explicit { "-n " } else { "" };
            writeln!(text, "%package {option}{name}").expect("writing to a String cannot fail");
            if extra {
                text.push_str("ExclusiveArch: s390x\nExcludeArch: armv7hl\nBuildArch: noarch\n");
            }
        }
        text
    }

    pub fn expected_subpacks(&self) -> Vec<BString> {
        let prefix = self.main.as_deref().unwrap_or("unknown");
        self.main
            .iter()
            .map(|main| BString::from(main.as_str()))
            .chain(self.packages.iter().map(|(name, explicit)| {
                if *explicit {
                    BString::from(name.as_str())
                } else {
                    BString::from(format!("{prefix}-{name}"))
                }
            }))
            .collect()
    }
}

pub fn render_conditionals(block: &[preprocess::Item]) -> (String, Vec<BString>, bool) {
    let (markers, visible) = preprocess::render(block);
    let mut text = String::new();
    let mut saw_if = false;
    let mut config_dependent = false;
    for line in markers.lines() {
        if line.starts_with('L') {
            writeln!(text, "BuildRequires: {line}").expect("writing to a String cannot fail");
            // The first top-level %if is always evaluated. Any later dependency
            // is either skipped or found after an evaluated condition.
            config_dependent |= saw_if;
        } else {
            text.push_str(line);
            text.push('\n');
            saw_if |= line.starts_with("%if ");
        }
    }
    let expected = visible.into_iter().map(BString::from).collect();
    (text, expected, config_dependent)
}
