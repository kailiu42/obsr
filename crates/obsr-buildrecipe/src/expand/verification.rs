//! Kani harnesses for expansion request tokens and trimming.
//!
//! Proven, within the stated input bounds:
//! - `ExpandRequest::from_upstream_args` files a single token under at most
//!   one of the direct requests, deferred requests, ignores and conflicts
//!   (4 bytes).
//! - `trim`, `trim_start` and `trim_end` return a subslice with only
//!   whitespace removed (8 bytes).
//!
//! Not proven here: the solver, repository queries and rich dependency
//! evaluation, or the `to_upstream_args` round trip (see the proptest
//! properties).

use super::{ExpandRequest, trim, trim_end, trim_start};
use crate::perl::is_space;

fn bytes<const N: usize>(array: &[u8; N]) -> &[u8] {
    let len: usize = kani::any_where(|&len| len <= N);
    &array[..len]
}

#[kani::proof]
#[kani::unwind(6)]
fn single_token_lands_in_at_most_one_list() {
    let token: [u8; 4] = kani::any();
    let request = ExpandRequest::from_upstream_args([bytes(&token)]);
    let entries = request.direct.len()
        + request.deferred.len()
        + request.ignores.len()
        + request.conflicts.len();
    assert!(entries <= 1);
    assert!(request.deferred.is_empty());
}

fn offset_in(outer: &[u8], inner: &[u8]) -> Option<usize> {
    let (outer, inner) = (outer.as_ptr_range(), inner.as_ptr_range());
    (outer.start <= inner.start && inner.end <= outer.end)
        .then(|| inner.start as usize - outer.start as usize)
}

fn assert_trimmed(input: &[u8], output: &[u8], start: bool, end: bool) {
    let offset = offset_in(input, output).expect("trimming returns a subslice");
    let (before, after) = (&input[..offset], &input[offset + output.len()..]);
    assert!(before.iter().all(|&b| is_space(b)));
    assert!(after.iter().all(|&b| is_space(b)));
    if start {
        assert!(output.first().is_none_or(|&b| !is_space(b)));
    } else {
        assert!(before.is_empty());
    }
    if end {
        assert!(output.last().is_none_or(|&b| !is_space(b)));
    } else {
        assert!(after.is_empty());
    }
}

fn check_trim(trimmer: fn(&[u8]) -> &[u8], start: bool, end: bool) {
    let input: [u8; 8] = kani::any();
    let input = bytes(&input);
    assert_trimmed(input, trimmer(input), start, end);
}

#[kani::proof]
#[kani::unwind(10)]
fn trim_removes_only_whitespace() {
    check_trim(trim, true, true);
}

#[kani::proof]
#[kani::unwind(10)]
fn trim_start_removes_only_leading_whitespace() {
    check_trim(trim_start, true, false);
}

#[kani::proof]
#[kani::unwind(10)]
fn trim_end_removes_only_trailing_whitespace() {
    check_trim(trim_end, false, true);
}
