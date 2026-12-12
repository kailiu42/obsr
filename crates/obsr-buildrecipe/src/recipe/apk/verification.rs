//! Kani harnesses for the APKBUILD expansion and arithmetic kernels.
//!
//! Proven, within the stated input bounds:
//! - `reference` consumes 2 to `input.len()` bytes on a match at `$`; names
//!   contain only letters, digits, and `_`, and braced and command references
//!   have nonempty, newline-free bodies (6 bytes; 8 bytes in the deep tier).
//! - `References::at` agrees with a fresh `reference` across monotone queries
//!   at `$` (any subset; 6 bytes, 8 in the deep tier).
//! - `substr` returns the requested slice, clipped at the end, or an empty
//!   result when the offset is out of bounds (3 bytes; one decimal digit each
//!   for the offset and optional length).
//! - `QuoteScan::balanced` agrees with a fresh scan when continuing from an
//!   unbalanced prefix (8 bytes, any split point).
//! - `Number::add` does not overflow and keeps exact integer results in the
//!   combined IV/UV range, promoting all others (all IV/UV integer pairs,
//!   both addition and subtraction).
//!
//! Not proven here: `reference` recognition completeness, `substr` parsing
//! for longer offsets and lengths, floating-point coercion and arithmetic,
//! `do_test`, glob translation, or end-to-end expansion and parsing
//! (including the regular expressions).

use super::{
    QuoteScan,
    cond::Number,
    words::{Reference, References, reference, substr},
};

fn check_reference<const N: usize>() {
    let input: [u8; N] = kani::any();
    let len: usize = kani::any_where(|&len| (1..=N).contains(&len));
    kani::assume(input[0] == b'$');
    let Some((reference, consumed)) = reference(&input[..len]) else {
        return;
    };

    assert!((2..=len).contains(&consumed));
    match reference {
        Reference::Name(name) => {
            assert!(!name.is_empty());
            assert!(name.iter().all(|&b| b.is_ascii_alphanumeric() || b == b'_'));
            assert_eq!(consumed, name.len() + 1);
        }
        Reference::Braced(_, body) | Reference::Command(body) => {
            assert!(!body.is_empty());
            assert!(body.iter().all(|&b| b != b'\n'));
            assert_eq!(consumed, body.len() + 3);
        }
    }
}

#[kani::proof]
#[kani::unwind(8)]
fn reference_has_bounded_consumption_and_valid_body() {
    check_reference::<6>();
}

#[cfg(all(kani, obsr_kani_deep))]
#[kani::proof]
#[kani::unwind(10)]
fn reference_has_bounded_consumption_and_valid_body_deep() {
    check_reference::<8>();
}

fn check_sequential_references<const N: usize>() {
    let input: [u8; N] = kani::any();
    let len: usize = kani::any_where(|&len| (1..=N).contains(&len));
    let input = &input[..len];
    // Induct over queries rather than unrolling a scan inside a scan.
    // Increasing the index only removes candidates from the invariant.
    let target: usize = kani::any_where(|&i| i < len);
    kani::assume(input[target] == b'$');
    assert!(References::new(input).valid_at(target));
    let mut references = References::arbitrary(input);
    kani::assume(references.valid_at(target));
    assert!(references.at(target) == reference(&input[target..]));
    assert!(references.valid_at(target));
}

#[kani::proof]
#[kani::unwind(8)]
fn sequential_references_agree_with_fresh_scanner() {
    check_sequential_references::<6>();
}

#[cfg(all(kani, obsr_kani_deep))]
#[kani::proof]
#[kani::unwind(10)]
fn sequential_references_agree_with_fresh_scanner_deep() {
    check_sequential_references::<8>();
}

#[kani::proof]
#[kani::unwind(5)]
fn substr_matches_bounded_slice() {
    let value: [u8; 3] = kani::any();
    let value_len: usize = kani::any_where(|&len| len <= value.len());
    let value = &value[..value_len];
    let offset: u8 = kani::any_where(|&digit| digit <= 9);
    let length: u8 = kani::any_where(|&digit| digit <= 9);
    let has_length: bool = kani::any();
    let length_text = [b'0' + length];
    let actual = substr(
        value,
        &[b'0' + offset],
        has_length.then_some(length_text.as_slice()),
    );

    let start = usize::from(offset);
    if start > value_len {
        assert!(actual.is_empty());
    } else {
        let end = if has_length {
            (start + usize::from(length)).min(value_len)
        } else {
            value_len
        };
        assert!(actual.as_slice() == &value[start..end]);
    }
}

#[kani::proof]
#[kani::unwind(10)]
fn quote_scan_resumes_equivalently_after_unbalanced_prefix() {
    let text: [u8; 8] = kani::any();
    let len: usize = kani::any_where(|&len| len <= text.len());
    let split: usize = kani::any_where(|&split| split <= len);
    let mut incremental = QuoteScan::default();
    // The caller only appends more text after an unbalanced scan.
    if !incremental.balanced(&text[..split]) {
        assert_eq!(
            incremental.balanced(&text[..len]),
            QuoteScan::default().balanced(&text[..len])
        );
    }
}

#[kani::proof]
fn number_add_is_exact_or_promotes() {
    let (left, right, subtract): (i128, i128, bool) = kani::any();
    let iv_uv = i128::from(i64::MIN)..=i128::from(u64::MAX);
    kani::assume(iv_uv.contains(&left) && iv_uv.contains(&right));
    let exact = if subtract { left - right } else { left + right };
    let actual = Number::Int(left).add(Number::Int(right), subtract);
    if iv_uv.contains(&exact) {
        assert_eq!(actual, Number::Int(exact));
    } else {
        assert!(matches!(actual, Number::Float(_)));
    }
}
