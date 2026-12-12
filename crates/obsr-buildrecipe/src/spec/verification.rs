//! Kani harnesses for byte scanning and metadata kernels in the spec parser.
//!
//! Proven, within the stated bounds:
//! - Sections start with `%` (8 bytes) and depend only on the following word
//!   (up to 4 word bytes in an 8-byte line).
//! - Trimming, first-word extraction and splitting at the first delimiter
//!   return exactly the corresponding slices (6 bytes; first word nightly).
//! - A recipe stem corresponds to the last line's `.spec` suffix (8 bytes).
//! - Explicit and relative subpackage naming charge exactly the returned
//!   length, or reject insufficient budgets (nightly, 2×≤3 bytes, any `usize`).
//! - Build qualifiers agree with a term-based model, given the shape of a
//!   regex capture (nightly, one leading whitespace byte, body of 6 bytes,
//!   one-byte arch and project).
//! - Dependency rendering preserves the optional prefix, name and version
//!   except for the first reversed operator (nightly, name and version each 3 bytes).
//! - Asset number successors never decrease; exact numbers promote only at
//!   `u64::MAX`. The comparison is reflexive for exact and finite nonnegative
//!   floating-point numbers.
//!
//! Not proven here: regex recognition of tags, packages, dependencies or
//! assets; rich dependency parsing and normalization, macro expansion or full spec parsing; and
//! parsing and formatting of asset numbers.

#[cfg(obsr_kani_deep)]
use std::borrow::Cow;

#[cfg(obsr_kani_deep)]
use super::{
    SpecError, Subpackage,
    dependencies::{Dependency, keep},
    first_word, subpackage_name,
};
use super::{assets::Number, is_section, recipe_stem, split_first, trim_end, trim_start};
use crate::perl::is_space;

fn bytes<const N: usize>(array: &[u8; N]) -> &[u8] {
    let len: usize = kani::any_where(|&len| len <= N);
    &array[..len]
}

#[kani::proof]
#[kani::unwind(10)]
fn section_starts_with_percent() {
    let line: [u8; 8] = kani::any();
    let line = bytes(&line);
    if is_section(line) {
        assert_eq!(line.first(), Some(&b'%'));
    }
}

#[kani::proof]
#[kani::unwind(10)]
fn section_depends_only_on_first_word() {
    let mut line: [u8; 8] = kani::any();
    let word_end: usize = kani::any_where(|&end| (1..=5).contains(&end));
    let len: usize = kani::any_where(|&len| word_end < len && len <= line.len());
    let is_word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    line[0] = b'%';
    kani::assume(line[1..word_end].iter().copied().all(is_word));
    kani::assume(!is_word(line[word_end]));
    assert_eq!(is_section(&line[..word_end]), is_section(&line[..len]));
}

#[kani::proof]
#[kani::unwind(8)]
fn trim_start_removes_only_leading_whitespace() {
    let input: [u8; 6] = kani::any();
    let input = bytes(&input);
    let trimmed = trim_start(input);
    let start = input.len() - trimmed.len();
    assert!(std::ptr::eq(trimmed, &input[start..]));
    assert!(input[..start].iter().copied().all(is_space));
    assert!(trimmed.first().is_none_or(|&b| !is_space(b)));
}

#[kani::proof]
#[kani::unwind(8)]
fn trim_end_removes_only_trailing_whitespace() {
    let input: [u8; 6] = kani::any();
    let input = bytes(&input);
    let trimmed = trim_end(input);
    assert!(std::ptr::eq(trimmed, &input[..trimmed.len()]));
    assert!(input[trimmed.len()..].iter().copied().all(is_space));
    assert!(trimmed.last().is_none_or(|&b| !is_space(b)));
}

#[cfg(all(kani, obsr_kani_deep))]
#[kani::proof]
#[kani::unwind(8)]
fn first_word_is_the_first_maximal_non_whitespace_slice_deep() {
    let input: [u8; 6] = kani::any();
    let input = bytes(&input);
    let word = first_word(input);
    let (prefix, rest) = trim_start(input).split_at(word.len());
    if !word.is_empty() {
        assert!(std::ptr::eq(word, prefix));
    }
    assert!(word.iter().copied().all(|b| !is_space(b)));
    assert!(rest.first().is_none_or(|&b| is_space(b)));
}

#[kani::proof]
#[kani::unwind(8)]
fn split_first_splits_at_first_delimiter() {
    let input: [u8; 6] = kani::any();
    let input = bytes(&input);
    let delimiter: u8 = kani::any();
    match split_first(input, delimiter) {
        Some((left, right)) => {
            assert!(left.len() < input.len());
            assert!(!left.contains(&delimiter));
            assert_eq!(input[left.len()], delimiter);
            assert!(std::ptr::eq(left, &input[..left.len()]));
            assert!(std::ptr::eq(right, &input[left.len() + 1..]));
        }
        None => {
            assert!(!input.contains(&delimiter));
        }
    }
}

#[kani::proof]
#[kani::unwind(10)]
fn recipe_stem_matches_last_line() {
    let name: [u8; 8] = kani::any();
    let name = bytes(&name);
    let chomped = name.strip_suffix(b"\n").unwrap_or(name);
    match recipe_stem(name) {
        Some(stem) => {
            assert!(!stem.contains(&b'\n'));
            assert!(chomped.len() >= stem.len() + b".spec".len());
            let start = chomped.len() - stem.len() - b".spec".len();
            assert!(start == 0 || chomped[start - 1] == b'\n');
            assert_eq!(stem, &chomped[start..start + stem.len()]);
            assert_eq!(&chomped[start + stem.len()..], b".spec");
        }
        None => {
            assert!(!chomped.ends_with(b".spec"));
        }
    }
}

#[cfg(all(kani, obsr_kani_deep))]
#[kani::proof]
#[kani::unwind(14)]
fn subpackage_name_charges_exact_length_deep() {
    let main: [u8; 3] = kani::any();
    let suffix: [u8; 3] = kani::any();
    let main = kani::any::<bool>().then(|| bytes(&main));
    let suffix = bytes(&suffix);
    let explicit = kani::any();
    let package = if explicit {
        Subpackage::Explicit(suffix)
    } else {
        Subpackage::Relative(suffix)
    };
    let original: usize = kani::any();
    let mut budget = original;
    let prefix_len = if explicit {
        0
    } else {
        main.map_or(b"unknown".len(), <[u8]>::len) + 1
    };
    let expected_len = prefix_len + suffix.len();
    match subpackage_name(main, package, &mut budget) {
        Ok(name) => {
            assert!(expected_len <= original);
            assert_eq!(budget, original - expected_len);
            assert_eq!(name.len(), expected_len);
            if !explicit {
                assert_eq!(&name[..prefix_len - 1], main.unwrap_or(b"unknown"));
                assert_eq!(name[prefix_len - 1], b'-');
            }
            assert_eq!(&name[prefix_len..], suffix);
        }
        Err(SpecError::ResourceLimit) => {
            assert!(original < expected_len);
            assert_eq!(budget, original);
        }
    }
}

#[cfg(obsr_kani_deep)]
fn keep_model(body: &[u8], arch: u8, project: u8) -> bool {
    let is_separator = |b| matches!(b, b',' | b'\t'..=b'\r' | b' ');
    let mut len = body.len();
    while len > 0 && is_separator(body[len - 1]) {
        len -= 1;
    }
    if len == 0 {
        return false;
    }

    let mut has_positive = false;
    let mut positive_match = false;
    let mut negative_match = false;
    let mut negated = false;
    let mut start = 0;
    for end in 0..=len {
        if end != len && !is_separator(body[end]) {
            continue;
        }
        let term = match &body[start..end] {
            [b'!', rest @ ..] => {
                negated = true;
                rest
            }
            term => term,
        };
        let matches = matches!(term, [b] if *b == arch || *b == project);
        if negated {
            negative_match |= matches;
        } else {
            has_positive = true;
            positive_match |= matches;
        }
        start = end + 1;
    }
    negative_match || (has_positive && !positive_match)
}

#[cfg(all(kani, obsr_kani_deep))]
#[kani::proof]
#[kani::unwind(8)]
fn keep_matches_qualifier_model_deep() {
    const N: usize = 9;
    let mut qualifier: [u8; N] = kani::any();
    kani::assume(is_space(qualifier[0]));
    qualifier[1] = b'[';
    qualifier[N - 1] = b']';
    let body = &qualifier[2..N - 1];
    kani::assume(!body.contains(&b']'));
    let (arch, project): (u8, u8) = kani::any();
    assert_eq!(
        keep(&qualifier, &[arch], &[project]),
        keep_model(body, arch, project)
    );
}

#[cfg(all(kani, obsr_kani_deep))]
#[kani::proof]
#[kani::unwind(9)]
fn dependency_render_rewrites_only_first_reversed_operator_deep() {
    let name: [u8; 3] = kani::any();
    let version: [u8; 3] = kani::any();
    let (name, version) = (name.as_slice(), version.as_slice());
    let prefix: Option<u8> = kani::any();
    let rendered = Dependency {
        name: Cow::Borrowed(name),
        version,
        qualifier: None,
    }
    .render(prefix);
    let rendered = rendered.as_slice();
    let prefix_len = usize::from(prefix.is_some());
    let version_start = prefix_len + name.len();
    assert_eq!(rendered.len(), version_start + version.len());
    if let Some(prefix) = prefix {
        assert_eq!(rendered[0], prefix);
    }
    assert_eq!(&rendered[prefix_len..version_start], name);

    let swap = (0..version.len().saturating_sub(1)).find(|&i| {
        let (left, right) = (version[i], version[i + 1]);
        (left == b'=' && right == b'>') || (left == b'=' && right == b'<')
    });
    for (i, &byte) in rendered[version_start..].iter().enumerate() {
        let expected = match swap {
            Some(index) if i == index => version[index + 1],
            Some(index) if i == index + 1 => version[index],
            _ => version[i],
        };
        assert_eq!(byte, expected);
    }
}

#[kani::proof]
fn exact_asset_number_successor_promotes_only_at_max() {
    let value: u64 = kani::any();
    let number = Number::Exact(value);
    let next = number.successor();
    match next {
        Number::Exact(next) => {
            assert_ne!(value, u64::MAX);
            assert_eq!(next, value + 1);
        }
        Number::Float(next) => {
            assert_eq!(value, u64::MAX);
            assert_eq!(next, u64::MAX as f64);
        }
    }
    assert!(number.at_least(number));
    assert!(next.at_least(number));
}

#[kani::proof]
fn float_asset_number_successor_is_monotonic() {
    let value = f64::from_bits(kani::any());
    kani::assume(value.is_finite() && value >= 0.0);
    let number = Number::Float(value);
    assert!(number.at_least(number));
    assert!(number.successor().at_least(number));
}
