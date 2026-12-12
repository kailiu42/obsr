//! PKGBUILD input models for dependency arrays and package metadata.

use std::fmt::Write as _;

use bstr::BString;
use proptest::prelude::*;

use super::shell::{Reference, Variable, Word, variable, word};
use super::{bytes_from, token};

const PKGBUILD_BYTES: &[u8] = b"pkgnamearchmakedependsifelsefi()+=_'\"$%{}#; \t\n\r";
const X86: [&str; 4] = ["i386", "i486", "i586", "i686"];
const ARCHES: &[&str] = &[
    "any", "i386", "i486", "i586", "i686", "x86_64", "aarch64", "riscv64",
];

/// OBS target architectures and their PKGBUILD array suffixes.
pub const TARGETS: &[(&str, &str)] = &[
    ("i386", "i686"),
    ("i486", "i686"),
    ("i586", "i686"),
    ("i686", "i686"),
    ("x86_64", "x86_64"),
    ("aarch64", "aarch64"),
];

/// Arbitrary bytes biased toward PKGBUILD syntax.
pub fn bytes() -> impl Strategy<Value = Vec<u8>> {
    bytes_from(PKGBUILD_BYTES, 512)
}

/// A document with dependency arrays, appends, and scalar references.
#[derive(Debug)]
pub struct ArrayDocument {
    first: Vec<Word>,
    appended: Vec<Word>,
    plain: Variable,
    braced: Variable,
    pub target: &'static str,
    suffix: &'static str,
}

pub fn arrays() -> impl Strategy<Value = ArrayDocument> {
    (
        prop::collection::vec(word(), 1..=5),
        prop::collection::vec(word(), 1..=4),
        variable(Reference::Plain),
        variable(Reference::Braced),
        prop::sample::select(TARGETS),
    )
        .prop_map(
            |(first, appended, plain, braced, (target, suffix))| ArrayDocument {
                first,
                appended,
                plain,
                braced,
                target,
                suffix,
            },
        )
}

impl ArrayDocument {
    pub fn render(&self) -> String {
        let mut text = format!(
            "_plain={}\n_braced={}\n",
            self.plain.value, self.braced.value
        );
        let suffix = self.suffix;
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
        for word in &self.first {
            word.render_into(&mut text);
            text.push('\n');
        }
        self.plain.render_into(&mut text, "_plain");
        text.push_str("\n)\nmakedepends+=(");
        self.braced.render_into(&mut text, "_braced");
        for word in &self.appended {
            text.push(' ');
            word.render_into(&mut text);
        }
        text.push_str(")\n");
        text
    }

    pub fn expected(self) -> Vec<BString> {
        let word_value = |word: Word| BString::from(word.value);
        self.first
            .into_iter()
            .map(word_value)
            .chain([self.plain.value, self.braced.value].map(BString::from))
            .chain(self.appended.into_iter().map(word_value))
            .chain(["check", "run", "target-make", "target-check", "target-run"].map(BString::from))
            .collect()
    }
}

/// Package name and architecture arrays, including the unrestricted forms.
#[derive(Debug)]
pub struct PackageDocument {
    names: Vec<String>,
    arches: Option<Vec<&'static str>>,
}

pub fn packages() -> impl Strategy<Value = PackageDocument> {
    (
        prop::collection::vec(token(), 1..=4),
        prop::option::of(prop::collection::vec(prop::sample::select(ARCHES), 0..=6)),
    )
        .prop_map(|(names, arches)| PackageDocument { names, arches })
}

impl PackageDocument {
    pub fn render(&self) -> String {
        let mut text = format!("pkgname=({})\n", self.names.join(" "));
        if let Some(arches) = &self.arches {
            writeln!(text, "arch=({})", arches.join(" ")).expect("writing to a String cannot fail");
        }
        text
    }

    pub fn expected_name(&self) -> Option<BString> {
        self.names.first().map(|name| BString::from(name.as_str()))
    }

    pub fn expected_arches(self) -> Option<Vec<BString>> {
        self.arches
            .filter(|arches| !arches.is_empty() && !arches.contains(&"any"))
            .map(|mut arches| {
                if arches.iter().any(|arch| X86.contains(arch)) {
                    arches.extend(X86);
                }
                arches.sort_unstable();
                arches.dedup();
                arches.into_iter().map(BString::from).collect()
            })
    }
}
