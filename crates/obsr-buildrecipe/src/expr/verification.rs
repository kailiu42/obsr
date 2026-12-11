//! Kani harnesses for single expression evaluation steps.
//!
//! Proven, within the stated input bounds:
//! - `Operator::read` consumes between one byte and the whole input, with a
//!   binary precedence between 2 and 5 (2 bytes).
//! - Integer `+`, `-` and `*` through `PerlNum::arithmetic` are exact when the
//!   result fits in `i64` and promote to a float otherwise, never wrapping (all
//!   `i64` pairs; the float operation is a stub).
//! - `compare` is antisymmetric for two integers (all `i64` pairs) and for two
//!   strings (2 bytes each).
//! - `macro_token_len` returns a length between one byte and the whole input
//!   for a token that starts with `%` (8 bytes).
//!
//! Not proven here: floating-point results, mixed-type comparisons (these
//! mimic Perl and are not antisymmetric: `Num(-1)` and a string each compare
//! `Less`), the recursive-descent parser as a whole, and Lua string functions.

use std::cmp::Ordering;

use bstr::BString;

use super::{Operator, PerlNum, Value, compare, macro_token_len};

fn bytes<const N: usize>(array: &[u8; N]) -> &[u8] {
    let len: usize = kani::any_where(|&len| len <= N);
    &array[..len]
}

#[kani::proof]
fn operator_read_consumes_within_bounds() {
    let input: [u8; 2] = kani::any();
    let input = bytes(&input);
    if let Some((_, precedence, width)) = Operator::read(input) {
        assert!((1..=input.len()).contains(&width));
        assert!((2..=5).contains(&precedence));
    }
}

fn check_arithmetic(int: fn(i64, i64) -> Option<i64>, exact: fn(i128, i128) -> i128) {
    let (left, right): (i64, i64) = kani::any();
    let result = PerlNum::Int(left).arithmetic(PerlNum::Int(right), int, |_, _| 0.0);
    match i64::try_from(exact(i128::from(left), i128::from(right))) {
        Ok(value) => assert_eq!(result, PerlNum::Int(value)),
        Err(_) => assert!(matches!(result, PerlNum::Float(_))),
    }
}

#[kani::proof]
fn integer_addition_is_exact_or_promoted() {
    check_arithmetic(i64::checked_add, |a, b| a + b);
}

#[kani::proof]
fn integer_subtraction_is_exact_or_promoted() {
    check_arithmetic(i64::checked_sub, |a, b| a - b);
}

// Kissat solves the 64-bit multiplication in about half the time of the default.
#[kani::proof]
#[kani::solver(kissat)]
fn integer_multiplication_is_exact_or_promoted() {
    check_arithmetic(i64::checked_mul, |a, b| a * b);
}

#[kani::proof]
fn integer_compare_is_antisymmetric() {
    let (left, right): (i64, i64) = kani::any();
    let (left, right) = (
        Value::Num(PerlNum::Int(left)),
        Value::Num(PerlNum::Int(right)),
    );
    let forward = compare(&left, &right);
    assert_eq!(forward, compare(&right, &left).map(Ordering::reverse));
    assert!(forward.is_some());
}

#[kani::proof]
#[kani::unwind(4)]
fn string_compare_is_antisymmetric() {
    let (left, right): ([u8; 2], [u8; 2]) = kani::any();
    let left = Value::Str(BString::from(bytes(&left)));
    let right = Value::Str(BString::from(bytes(&right)));
    assert_eq!(
        compare(&left, &right),
        compare(&right, &left).map(Ordering::reverse)
    );
}

#[kani::proof]
#[kani::unwind(10)]
fn macro_token_len_stays_in_bounds() {
    let input: [u8; 8] = kani::any();
    let input = bytes(&input);
    kani::assume(input.first() == Some(&b'%'));
    let length = macro_token_len(input);
    assert!((1..=input.len()).contains(&length));
}
