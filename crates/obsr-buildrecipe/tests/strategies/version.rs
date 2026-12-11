//! Version strings, including near-duplicates that land in one equivalence class.

use proptest::prelude::*;

const VERSION_BYTES: &[u8] = b"0123456789abcxyz.-_+~^:";

/// One edit that often keeps a version in the same comparison class.
#[derive(Debug, Clone)]
enum Mutation {
    Keep,
    InsertSeparator(prop::sample::Index, u8),
    LeadingZero(prop::sample::Index),
    Replace(prop::sample::Index, u8),
    Truncate(prop::sample::Index),
}

fn mutation() -> impl Strategy<Value = Mutation> {
    prop_oneof![
        2 => Just(Mutation::Keep),
        2 => (any::<prop::sample::Index>(), prop::sample::select(b"._+-".as_slice()))
            .prop_map(|(at, b)| Mutation::InsertSeparator(at, b)),
        2 => any::<prop::sample::Index>().prop_map(Mutation::LeadingZero),
        2 => (any::<prop::sample::Index>(), prop::sample::select(VERSION_BYTES))
            .prop_map(|(at, b)| Mutation::Replace(at, b)),
        1 => any::<prop::sample::Index>().prop_map(Mutation::Truncate),
    ]
}

fn apply(base: &[u8], mutation: &Mutation) -> Vec<u8> {
    let mut version = base.to_vec();
    let position = |at: &prop::sample::Index, len: usize| at.index(len + 1);
    match mutation {
        Mutation::Keep => {}
        Mutation::InsertSeparator(at, b) => version.insert(position(at, base.len()), *b),
        Mutation::LeadingZero(at) => {
            // Insert before a digit run so the numeric value is unchanged.
            let digit_starts: Vec<_> = (0..base.len())
                .filter(|&i| base[i].is_ascii_digit() && (i == 0 || !base[i - 1].is_ascii_digit()))
                .collect();
            if !digit_starts.is_empty() {
                version.insert(digit_starts[at.index(digit_starts.len())], b'0');
            }
        }
        Mutation::Replace(at, b) => {
            if !base.is_empty() {
                version[at.index(base.len())] = *b;
            }
        }
        Mutation::Truncate(at) => version.truncate(position(at, base.len())),
    }
    version
}

/// A version of up to 12 bytes: either arbitrary or from version characters.
pub fn version() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        3 => super::bytes_from(VERSION_BYTES, 12),
        1 => prop::collection::vec(any::<u8>(), 0..=12),
    ]
}

/// `n` versions derived from one base, so equal and adjacent versions are common.
pub fn related_versions(n: usize) -> impl Strategy<Value = Vec<Vec<u8>>> {
    (version(), prop::collection::vec(mutation(), n))
        .prop_map(|(base, mutations)| mutations.iter().map(|m| apply(&base, m)).collect())
}

/// An RPM `[epoch:]version[-release]` with a nonempty version.
pub fn rpm_evr() -> impl Strategy<Value = (Option<String>, String, Option<String>)> {
    (
        prop::option::of("[0-9]{1,2}"),
        "[0-9a-z][0-9a-z.+~^]{0,5}",
        prop::option::of("[0-9a-z][0-9a-z.+~^]{0,3}"),
    )
}

/// Renders an RPM EVR; an absent release leaves the version unsplit.
pub fn render_rpm(evr: &(Option<String>, String, Option<String>)) -> String {
    let (epoch, version, release) = evr;
    let mut out = String::new();
    if let Some(epoch) = epoch {
        out.push_str(epoch);
        out.push(':');
    }
    out.push_str(version);
    if let Some(release) = release {
        out.push('-');
        out.push_str(release);
    }
    out
}

/// An Alpine version: numbers, a letter, suffixes, a commit and a revision.
///
/// A commit or suffix is never directly followed by a letter. Digit runs have
/// at most 19 digits, so every number fits in a `u64`.
pub fn apk_version() -> impl Strategy<Value = String> {
    let number = "[0-9]{1,19}";
    (
        prop::collection::vec(number, 1..=3),
        prop::option::of("[a-z]"),
        prop::collection::vec(
            (
                prop::sample::select(
                    &["alpha", "beta", "pre", "rc", "cvs", "svn", "git", "hg", "p"][..],
                ),
                "[0-9]{0,3}",
            ),
            0..=2,
        ),
        prop::option::of("[0-9a-f]{1,4}"),
        prop::option::of("[0-9]{1,3}"),
    )
        .prop_map(|(numbers, letter, suffixes, commit, revision)| {
            let mut out = numbers.join(".");
            if let Some(letter) = letter {
                out.push_str(&letter);
            }
            for (name, digits) in suffixes {
                out.push('_');
                out.push_str(name);
                out.push_str(&digits);
            }
            if let Some(commit) = commit {
                out.push('~');
                out.push_str(&commit);
            }
            if let Some(revision) = revision {
                out.push_str("-r");
                out.push_str(&revision);
            }
            out
        })
}

/// Text that extends an Alpine version at a token boundary.
pub fn apk_extension() -> impl Strategy<Value = String> {
    prop_oneof![
        "\\.[0-9]{1,3}",
        "_(alpha|beta|rc|p|git)[0-9]{0,2}",
        "-r[0-9]{1,2}",
        "~[0-9a-f]{1,3}",
    ]
}

/// Replaces the line and field separators of the `version` oracle format.
fn without_separators(mut bytes: Vec<u8>) -> Vec<u8> {
    for byte in &mut bytes {
        if matches!(*byte, b'\t' | b'\n') {
            *byte = b' ';
        }
    }
    bytes
}

/// Two versions to compare with every scheme, as used by the differential
/// tests: near-duplicates, RPM EVRs, Alpine versions, or arbitrary bytes.
///
/// Neither side contains a TAB or LF.
pub fn version_pair() -> impl Strategy<Value = (Vec<u8>, Vec<u8>)> {
    let apk = || {
        (apk_version(), prop::option::of(apk_extension()))
            .prop_map(|(base, extension)| base + extension.as_deref().unwrap_or(""))
    };
    prop_oneof![
        4 => related_versions(2).prop_map(|mut pair| {
            let right = pair.pop().unwrap_or_default();
            (pair.pop().unwrap_or_default(), right)
        }),
        2 => (rpm_evr(), rpm_evr()).prop_map(|(a, b)| (render_rpm(&a).into_bytes(), render_rpm(&b).into_bytes())),
        2 => (apk(), apk()).prop_map(|(a, b)| (a.into_bytes(), b.into_bytes())),
        1 => (version(), version()),
    ]
    .prop_map(|(left, right)| (without_separators(left), without_separators(right)))
}
