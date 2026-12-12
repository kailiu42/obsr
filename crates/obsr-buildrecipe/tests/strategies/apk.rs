//! APKBUILD input models for dependency groups and subpackage declarations.

use std::fmt::Write as _;

use bstr::BString;
use proptest::prelude::*;

use super::{bytes_from, name, token};

const APKBUILD_BYTES: &[u8] = b"pkgnamesubpackagesdependscheckoptions!~=_'\"$%{}()[]#; \t\n\r";

/// Arbitrary bytes biased toward APKBUILD syntax.
pub fn bytes() -> impl Strategy<Value = Vec<u8>> {
    bytes_from(APKBUILD_BYTES, 512)
}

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

/// Dependency declarations with overlapping groups and optional check suppression.
#[derive(Debug)]
pub struct DependencyDocument {
    depends: Vec<Dependency>,
    make: Option<Vec<Dependency>>,
    build: Vec<Dependency>,
    host: Vec<Dependency>,
    check: Vec<Dependency>,
    no_check: Option<bool>,
    quote: char,
}

pub fn dependency_document() -> impl Strategy<Value = DependencyDocument> {
    (
        dependencies(2),
        prop::option::of(dependencies(0)),
        dependencies(1),
        dependencies(1),
        dependencies(1),
        prop::option::of(any::<bool>()),
        prop_oneof![Just('\''), Just('"')],
    )
        .prop_map(
            |(depends, make, build, host, check, no_check, quote)| DependencyDocument {
                depends,
                make,
                build,
                host,
                check,
                no_check,
                quote,
            },
        )
}

impl DependencyDocument {
    pub fn render(&self) -> String {
        let mut text = String::new();
        let quote = self.quote;
        render_dependencies(&mut text, "makedepends_host", &self.host, " ", quote);
        render_dependencies(&mut text, "checkdepends", &self.check, "\t ", quote);
        render_dependencies(&mut text, "makedepends_build", &self.build, " ", quote);
        if let Some(make) = &self.make {
            render_dependencies(&mut text, "makedepends", make, "\t", quote);
        }
        match self.no_check {
            Some(true) => text.push_str("options='strip\t!check\ndebug'\n"),
            Some(false) => text.push_str("options='!check-extra debug'\n"),
            None => {}
        }
        render_dependencies(&mut text, "depends", &self.depends, "\n\t", quote);
        text
    }

    pub fn expected(&self) -> Vec<BString> {
        let [make_first, make_second] = match self.make.as_deref() {
            Some(make) => [make, &[]],
            None => [self.build.as_slice(), self.host.as_slice()],
        };
        let check = if self.no_check == Some(true) {
            &[]
        } else {
            self.check.as_slice()
        };
        [self.depends.as_slice(), make_first, make_second, check]
            .into_iter()
            .flatten()
            .map(Dependency::normalized)
            .collect()
    }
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

/// Package and subpackage names with optional function suffixes.
#[derive(Debug)]
pub struct SubpackageDocument {
    pkgname: Option<String>,
    subpackages: Subpackages,
}

pub fn subpackage_document() -> impl Strategy<Value = SubpackageDocument> {
    (prop::option::of(name()), subpackages()).prop_map(|(pkgname, subpackages)| {
        SubpackageDocument {
            pkgname,
            subpackages,
        }
    })
}

impl SubpackageDocument {
    pub fn render(&self) -> String {
        let mut text = String::from("arch='x86_64 aarch64'\n");
        if let Some(name) = &self.pkgname {
            writeln!(text, "pkgname={name}").expect("writing to a String cannot fail");
        }
        match &self.subpackages {
            Subpackages::Unset => {}
            Subpackages::Empty => text.push_str("subpackages=''\n"),
            Subpackages::Zero => text.push_str("subpackages='0'\n"),
            Subpackages::List(entries) => {
                text.push_str("subpackages='");
                for (index, (name, function)) in entries.iter().enumerate() {
                    if index != 0 {
                        text.push(' ');
                    }
                    text.push_str(name);
                    if let Some(function) = function {
                        text.push(':');
                        text.push_str(function);
                    }
                }
                text.push_str("'\n");
            }
        }
        text
    }

    pub fn expected(self) -> Vec<BString> {
        let Subpackages::List(entries) = self.subpackages else {
            return Vec::new();
        };
        std::iter::once(self.pkgname.unwrap_or_default())
            .chain(entries.into_iter().map(|(name, _)| name))
            .map(BString::from)
            .collect()
    }
}
