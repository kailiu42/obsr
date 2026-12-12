//! Debian dependency and source metadata generators.

use std::{collections::BTreeSet, fmt::Write as _};

use proptest::prelude::*;

use super::bytes_from;

const DEPENDENCY_FIELDS: [&str; 4] = [
    "Build-Depends",
    "Build-Depends-Indep",
    "Build-Depends-Arch",
    "Build-Conflicts",
];

const PROFILES: [&str; 3] = ["stage1", "nocheck", "cross"];

const PGP_HEADER: &[u8] = b"-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n";
const PGP_TRAILER: &[u8] =
    b"\n-----BEGIN PGP SIGNATURE-----\n\ndGVzdA==\n-----END PGP SIGNATURE-----\n";
const SECOND_PARAGRAPH: &[u8] = b"\nPackage: binary-package\nSource: ignored\nVersion: 98-3\nBuild-Depends: ignored-dependency\n";

/// Wraps a source paragraph in the cleartext PGP envelope found in `.dsc` files.
pub fn signed(source: &[u8]) -> Vec<u8> {
    let mut text = Vec::with_capacity(PGP_HEADER.len() + source.len() + PGP_TRAILER.len());
    text.extend_from_slice(PGP_HEADER);
    text.extend_from_slice(source);
    text.extend_from_slice(PGP_TRAILER);
    text
}

/// Appends a binary stanza which must not affect the parsed source fields.
pub fn control(mut source: Vec<u8>) -> Vec<u8> {
    source.extend_from_slice(SECOND_PARAGRAPH);
    source
}

pub fn profile_config(profiles: &[&str]) -> Vec<u8> {
    format!(
        "Macros:\n%deb_build_profiles {}\n:Macros\n",
        profiles.join(" ")
    )
    .into_bytes()
}

pub fn target_os_config(os: &str) -> Vec<u8> {
    format!("Macros:\n%_target_os {os}\n:Macros\n").into_bytes()
}

/// Debian names and the corresponding OBS aliases, including a passthrough name.
const ARCH_ALIASES: &[(&str, &[&str])] = &[
    ("amd64", &["x86_64"]),
    ("arm64", &["aarch64"]),
    ("armel", &["armv4l", "armv5l", "armv6l", "armv7el"]),
    ("armhf", &["armv7hl", "armv7l"]),
    ("i386", &["i486", "i586", "i686"]),
    ("powerpc", &["ppc"]),
    ("ppc64el", &["ppc64le"]),
    ("riscv64", &["riscv64"]),
];

type Comparison = ((&'static str, &'static str), String);
type ProfileTerm = (&'static str, bool);
type ArchQualifier = (&'static str, bool);
type Fold = (&'static str, &'static str);

#[derive(Debug)]
struct ArchRestriction {
    negated: bool,
    qualifiers: Vec<ArchQualifier>,
}

#[derive(Debug)]
struct Alternative {
    name: String,
    multiarch: &'static str,
    version: Option<Comparison>,
    arch: Option<ArchRestriction>,
    profiles: Vec<Vec<ProfileTerm>>,
}

impl Alternative {
    fn render(&self, text: &mut String) {
        text.push_str(&self.name);
        text.push_str(self.multiarch);
        if let Some(((written, _), version)) = &self.version {
            write!(text, " ({written} {version})").expect("writing to a String cannot fail");
        }
        if let Some(arch) = &self.arch {
            text.push_str(" [");
            for (i, &(name, _)) in arch.qualifiers.iter().enumerate() {
                if i != 0 {
                    text.push(' ');
                }
                if arch.negated {
                    text.push('!');
                }
                text.push_str(name);
            }
            text.push(']');
        }
        for clause in &self.profiles {
            text.push_str(" <");
            for (i, &(name, negated)) in clause.iter().enumerate() {
                if i != 0 {
                    text.push(' ');
                }
                if negated {
                    text.push('!');
                }
                text.push_str(name);
            }
            text.push('>');
        }
    }

    fn expected(&self, active_profiles: &[&str]) -> Option<String> {
        if self
            .arch
            .as_ref()
            .is_some_and(|arch| arch.qualifiers.iter().any(|&(_, matches)| matches) == arch.negated)
        {
            return None;
        }
        if !self.profiles.is_empty()
            && !self.profiles.iter().any(|clause| {
                clause
                    .iter()
                    .all(|&(name, negated)| active_profiles.contains(&name) != negated)
            })
        {
            return None;
        }
        Some(match &self.version {
            Some(((_, canonical), version)) => format!("{} {canonical} {version}", self.name),
            None => self.name.clone(),
        })
    }
}

fn alternative() -> impl Strategy<Value = Alternative> {
    let version = (
        prop::sample::select(
            &[
                ("=", "="),
                (">=", ">="),
                ("<=", "<="),
                (">>", ">"),
                ("<<", "<"),
            ][..],
        ),
        (0..100u8, 0..10u8).prop_map(|(major, minor)| format!("{major}.{minor}")),
    );
    // The boolean is whether this qualifier matches the linux-amd64 target.
    let qualifier = prop::sample::select(
        &[
            ("amd64", true),
            ("arm64", false),
            ("linux-amd64", true),
            ("linux-any", true),
            ("any-amd64", true),
            ("any-arm64", false),
            ("kfreebsd-any", false),
        ][..],
    );
    let arch = (any::<bool>(), prop::collection::vec(qualifier, 1..=2)).prop_map(
        |(negated, qualifiers)| ArchRestriction {
            negated,
            qualifiers,
        },
    );
    let term = (prop::sample::select(&PROFILES[..]), any::<bool>());
    (
        "[a-z][a-z0-9+.-]{1,7}",
        prop::sample::select(&["", ":any", ":native"][..]),
        prop::option::of(version),
        prop::option::of(arch),
        prop::collection::vec(prop::collection::vec(term, 1..=3), 0..=2),
    )
        .prop_map(|(name, multiarch, version, arch, profiles)| Alternative {
            name,
            multiarch,
            version,
            arch,
            profiles,
        })
}

/// The dependency fields of one source paragraph.
#[derive(Debug)]
pub struct DependencyFields([Vec<Vec<Alternative>>; DEPENDENCY_FIELDS.len()]);

impl DependencyFields {
    /// Renders the paragraph, optionally folding around comma and pipe separators.
    pub fn render(&self, folds: &[Fold]) -> String {
        let mut text = String::from("Source: deb-model\nVersion: 1.0-1\n");
        let field_start = if folds.is_empty() { ": " } else { ":\n " };
        let mut folds = folds.iter().copied().cycle();
        for (field, groups) in DEPENDENCY_FIELDS.into_iter().zip(&self.0) {
            text.push_str(field);
            text.push_str(field_start);
            for (group_index, group) in groups.iter().enumerate() {
                if group_index != 0 {
                    separator(&mut text, ',', folds.next());
                }
                for (index, alternative) in group.iter().enumerate() {
                    if index != 0 {
                        separator(&mut text, '|', folds.next());
                    }
                    alternative.render(&mut text);
                }
            }
            text.push('\n');
        }
        text
    }

    /// Models the visible dependencies for an x86_64 build with the given profiles.
    pub fn expected(&self, active_profiles: &[&str]) -> Vec<String> {
        DEPENDENCY_FIELDS
            .into_iter()
            .zip(&self.0)
            .flat_map(|(field, groups)| {
                groups.iter().filter_map(move |group| {
                    let alternatives: Vec<_> = group
                        .iter()
                        .filter_map(|alternative| alternative.expected(active_profiles))
                        .collect();
                    if alternatives.is_empty() {
                        return None;
                    }
                    let prefix = if field == "Build-Conflicts" { "-" } else { "" };
                    Some(format!("{prefix}{}", alternatives.join(" | ")))
                })
            })
            .collect()
    }
}

fn separator(text: &mut String, delimiter: char, fold: Option<Fold>) {
    let (before, after) = fold.unwrap_or(("", " "));
    text.push_str(before);
    text.push(delimiter);
    text.push_str(after);
}

pub fn dependency_fields() -> impl Strategy<Value = DependencyFields> {
    let groups = || prop::collection::vec(prop::collection::vec(alternative(), 1..=3), 1..=3);
    (groups(), groups(), groups(), groups()).prop_map(|(depends, indep, arch, conflicts)| {
        DependencyFields([depends, indep, arch, conflicts])
    })
}

pub fn folds() -> impl Strategy<Value = Vec<Fold>> {
    // Keep individual alternatives intact: dependency tokens are folded at separators.
    let fold = prop::sample::select(&[("", " "), (" ", " "), ("\n ", " "), ("", "\n\t")][..]);
    prop::collection::vec(fold, 1..=8)
}

pub fn profiles() -> impl Strategy<Value = Vec<&'static str>> {
    any::<[bool; PROFILES.len()]>().prop_map(|enabled| {
        PROFILES
            .into_iter()
            .zip(enabled)
            .filter_map(|(name, enabled)| enabled.then_some(name))
            .collect()
    })
}

/// Arbitrary bytes biased toward deb822 syntax, or a generated source paragraph.
pub fn input() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        bytes_from(
            b"Source:Version:Architecture:Build-Depends:abcde01289-+=<>(),|[]! \t\n\r",
            512,
        ),
        (dependency_fields(), folds())
            .prop_map(|(fields, folds)| fields.render(&folds).into_bytes()),
    ]
}

pub fn arch_alias() -> impl Strategy<Value = (&'static str, &'static [&'static str])> {
    prop::sample::select(ARCH_ALIASES)
}

/// The rendered `Architecture` field and its expected OBS allowlist.
#[derive(Debug)]
pub struct Architecture {
    pub os: &'static str,
    pub value: String,
    pub expected: Option<Vec<&'static str>>,
}

impl Architecture {
    pub fn render(&self, version: &str) -> String {
        format!(
            "Source: deb-model\nArchitecture: {}\nVersion: {version}\n",
            self.value,
        )
    }
}

pub fn architecture() -> impl Strategy<Value = Architecture> {
    let arch = prop_oneof![
        6 => arch_alias(),
        1 => Just(("any", &[][..])),
        1 => Just(("all", &[][..])),
    ];
    let token = (0..3u8, arch);
    let os = prop::sample::select(&["linux", "kfreebsd"][..]);
    (os, prop::collection::vec(token, 1..=8)).prop_map(|(os, tokens)| {
        let mut value = String::new();
        let mut unrestricted = false;
        let mut expected = BTreeSet::new();
        for (prefix, (name, aliases)) in tokens {
            if !value.is_empty() {
                value.push(' ');
            }
            match prefix {
                0 => {}
                1 => value.push_str("any-"),
                _ => {
                    value.push_str(os);
                    value.push('-');
                }
            }
            value.push_str(name);
            unrestricted |= aliases.is_empty();
            expected.extend(aliases.iter().copied());
        }
        Architecture {
            os,
            value,
            expected: (!unrestricted).then(|| expected.into_iter().collect()),
        }
    })
}

/// The written `Version` field and the part retained by the source parser.
pub fn version() -> impl Strategy<Value = (String, String)> {
    (0..100u8, 0..10u8, prop::option::of(1..100u8), any::<bool>()).prop_map(
        |(major, minor, revision, hyphen)| {
            let version = format!("{major}.{minor}");
            match (revision, hyphen) {
                (Some(revision), true) => (
                    format!("{version}-rc1-{revision}"),
                    format!("{version}-rc1"),
                ),
                (Some(revision), false) => (format!("{version}-{revision}"), version),
                (None, true) => {
                    let trailing = format!("{version}-");
                    (trailing.clone(), trailing)
                }
                (None, false) => (version.clone(), version),
            }
        },
    )
}
