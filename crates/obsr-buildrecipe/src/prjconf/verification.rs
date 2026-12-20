//! Kani harnesses for single-line project config kernels.
//!
//! Proven, within the stated input bounds:
//! - `ListOp::parse` maps `!*` to a clear, `!name` to removing `name`, and any
//!   other word to an addition (4 bytes).
//! - `ListField::parse` accepts exactly the list keywords, and every ASCII
//!   case variant of a keyword lowercases to the same field (every keyword
//!   and case mask; arbitrary input up to 14 bytes).
//! - `trim_space` and `trim_space_start` return a subslice with only whitespace
//!   removed (8 bytes); `from_scratch_prefix` does not panic (3 bytes; 6 bytes
//!   in the deep tier), and its split point stays within the input (a directive
//!   with an arbitrary two-byte leading line and one trailing byte).
//!   `starts_with_ignore_case` agrees with a byte-wise ASCII case-insensitive
//!   prefix test (6-byte input, 3-byte prefix).
//! - The deep tier checks `update_list` against a list model (one item and
//!   one edit of up to 2 bytes each), and that `after_last_macro_close` (6
//!   bytes) and `last_open_macro_block` (8 bytes) return subslices of their
//!   input without panicking.
//! - Format validation accepts only the supported matching triplets, across
//!   missing and up to two repository names after option separation. APK
//!   requires a repository name.
//!
//! Not proven here: preprocessing, whole-config parsing, and `combine_configs`
//! (see the proptest properties for idempotence and layer order).

use super::{
    RepositoryFormat,
    combine::{from_scratch_prefix, starts_with_ignore_case, trim_space},
    directives::{ListField, ListOp},
    format::validate_formats,
    trim_space_start,
};
use crate::perl::{is_space, lc_ascii};

#[kani::proof]
#[kani::unwind(15)]
fn validates_recipe_binary_and_publication_format_combinations() {
    let recipes: [&[u8]; 5] = [b"spec", b"dsc", b"arch", b"apk", b"UNDEFINED"];
    let binaries: [&[u8]; 5] = [b"rpm", b"deb", b"arch", b"apk", b"UNDEFINED"];
    let publications: [&[u8]; 6] = [
        b"rpm-md-legacy",
        b"debian",
        b"arch",
        b"apk",
        b"rpm-md",
        b"unknown",
    ];
    let recipe = kani::any_where(|&i: &usize| i < recipes.len());
    let binary = kani::any_where(|&i: &usize| i < binaries.len());
    let first = kani::any_where(|&i: &usize| i < publications.len());
    let second = kani::any_where(|&i: &usize| i < publications.len());
    let count = kani::any_where(|&i: &usize| i <= 2);
    let values = [publications[first], publications[second]];
    let result = validate_formats(
        recipes[recipe],
        binaries[binary],
        values[..count].iter().copied(),
    );

    let expected = if recipe == binary
        && recipe < 4
        && (recipe != 3 || count != 0)
        && (count == 0 || first == recipe || (recipe == 0 && first == 4))
        && (count < 2 || second == recipe || (recipe == 0 && second == 4))
    {
        Some(
            [
                RepositoryFormat::Rpm,
                RepositoryFormat::Debian,
                RepositoryFormat::Arch,
                RepositoryFormat::Apk,
            ][recipe],
        )
    } else {
        None
    };
    assert!(result.ok() == expected);
}

fn bytes<const N: usize>(array: &[u8; N]) -> &[u8] {
    let len: usize = kani::any_where(|&len| len <= N);
    &array[..len]
}

/// Returns the offset of `inner` within `outer`, if it is a subslice.
fn offset_in(outer: &[u8], inner: &[u8]) -> Option<usize> {
    let (outer, inner) = (outer.as_ptr_range(), inner.as_ptr_range());
    (outer.start <= inner.start && inner.end <= outer.end)
        .then(|| inner.start as usize - outer.start as usize)
}

fn assert_trimmed(input: &[u8], output: &[u8], end: bool) {
    let start = offset_in(input, output).expect("trimming returns a subslice");
    assert!(input[..start].iter().all(|&b| is_space(b)));
    assert!(output.first().is_none_or(|&b| !is_space(b)));
    let rest = &input[start + output.len()..];
    if end {
        assert!(rest.iter().all(|&b| is_space(b)));
        assert!(output.last().is_none_or(|&b| !is_space(b)));
    } else {
        assert!(rest.is_empty());
    }
}

#[kani::proof]
#[kani::unwind(6)]
fn list_op_parse_classifies_edits() {
    let input: [u8; 4] = kani::any();
    let input = bytes(&input);
    match ListOp::parse(input) {
        ListOp::Clear => assert_eq!(input, b"!*"),
        ListOp::Remove(name) => {
            assert_ne!(input, b"!*");
            assert_eq!(input.first(), Some(&b'!'));
            assert_eq!(name, &input[1..]);
        }
        ListOp::Push(name) => {
            assert_ne!(input.first(), Some(&b'!'));
            assert_eq!(name, input);
        }
    }
}

#[kani::proof]
#[kani::unwind(16)]
fn list_field_keywords_are_case_insensitive() {
    let field = ListField::ALL[kani::any_where(|&i: &usize| i < ListField::ALL.len())];
    let keyword = field.keyword();
    let mask: u16 = kani::any();
    let mut mixed = [0_u8; 16];
    for (i, &b) in keyword.iter().enumerate() {
        mixed[i] = if mask & (1 << i) != 0 {
            b.to_ascii_uppercase()
        } else {
            b
        };
    }
    let lowered = lc_ascii(&mixed[..keyword.len()]);
    assert_eq!(ListField::parse(&lowered), Some(field));
}

#[kani::proof]
#[kani::unwind(16)]
fn list_field_parse_accepts_only_keywords() {
    let input: [u8; 14] = kani::any();
    let input = bytes(&input);
    if let Some(field) = ListField::parse(input) {
        assert_eq!(input, field.keyword());
    }
}

#[kani::proof]
#[kani::unwind(10)]
fn trim_space_removes_only_whitespace() {
    let input: [u8; 8] = kani::any();
    let input = bytes(&input);
    assert_trimmed(input, trim_space(input), true);
    assert_trimmed(input, trim_space_start(input), false);
}

#[kani::proof]
#[kani::unwind(5)]
fn from_scratch_does_not_panic() {
    let input: [u8; 3] = kani::any();
    let _ = from_scratch_prefix(bytes(&input));
}

#[cfg(all(kani, obsr_kani_deep))]
#[kani::proof]
#[kani::unwind(8)]
fn from_scratch_does_not_panic_deep() {
    let input: [u8; 6] = kani::any();
    let _ = from_scratch_prefix(bytes(&input));
}

#[kani::proof]
#[kani::unwind(18)]
fn from_scratch_prefix_split_is_in_bounds() {
    let mut input = *b"  \nfRoMsCrAtCh:\0";
    let leading_line: [u8; 2] = kani::any();
    input[..2].copy_from_slice(&leading_line);
    input[15] = kani::any();
    let input = if kani::any() { &input[..] } else { &input[3..] };
    if let Some(prefix) = from_scratch_prefix(input) {
        assert!(prefix.len() <= input.len());
        assert!(prefix.is_empty() || prefix.ends_with(b"\n"));
        assert!(input[prefix.len()..].starts_with(b"fRoMsCrAtCh:"));
    }
}

#[kani::proof]
#[kani::unwind(8)]
fn starts_with_ignore_case_compares_lowercased_prefix() {
    let (input, prefix): ([u8; 6], [u8; 3]) = kani::any();
    let (input, prefix) = (bytes(&input), bytes(&prefix));
    let expected = prefix.len() <= input.len()
        && prefix
            .iter()
            .zip(input)
            .all(|(a, b)| a.to_ascii_lowercase() == b.to_ascii_lowercase());
    assert_eq!(starts_with_ignore_case(input, prefix), expected);
}

#[cfg(all(kani, obsr_kani_deep))]
#[kani::proof]
#[kani::unwind(5)]
fn update_list_matches_model_deep() {
    use bstr::BString;

    let (item, edit): ([u8; 2], [u8; 2]) = kani::any();
    let (item, edit) = (bytes(&item), bytes(&edit));
    let mut list = vec![BString::from(item)];
    super::directives::update_list(&mut list, std::iter::once(edit));
    let expected: Vec<&[u8]> = match ListOp::parse(edit) {
        ListOp::Clear => vec![],
        ListOp::Remove(name) if name == item => vec![],
        ListOp::Remove(_) => vec![item],
        ListOp::Push(name) => vec![item, name],
    };
    assert_eq!(list.len(), expected.len());
    for (actual, expected) in list.iter().zip(expected) {
        assert_eq!(actual.as_slice(), expected);
    }
}

#[cfg(all(kani, obsr_kani_deep))]
#[kani::proof]
#[kani::unwind(8)]
fn after_last_macro_close_returns_a_suffix_deep() {
    let input: [u8; 6] = kani::any();
    let input = bytes(&input);
    if let Some(rest) = super::combine::after_last_macro_close(input) {
        assert!(input.ends_with(rest));
    }
}

#[cfg(all(kani, obsr_kani_deep))]
#[kani::proof]
#[kani::unwind(10)]
fn last_open_macro_block_splits_the_input_deep() {
    let input: [u8; 8] = kani::any();
    let input = bytes(&input);
    if let Some((prefix, body)) = super::combine::last_open_macro_block(input) {
        assert!(input.starts_with(prefix) && input.ends_with(body));
        assert!(prefix.len() + body.len() <= input.len());
    }
}
