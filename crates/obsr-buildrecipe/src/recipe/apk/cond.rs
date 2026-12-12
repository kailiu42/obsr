//! `test` / `[` evaluation and Perl numeric coercion, as upstream `do_test`.

use std::cmp::Ordering;

use bstr::BString;

use crate::perl::{PerlNum, is_space};

/// Evaluates `test` arguments, splitting on `&& [` and `&& test` like upstream.
pub(super) fn do_test(args: Vec<BString>) -> bool {
    let mut args = args.as_slice();
    let mut index = 1;
    while index + 1 < args.len() {
        if args[index] == "&&" && (args[index + 1] == "[" || args[index + 1] == "test") {
            let mut first = &args[..index];
            if first.last().is_some_and(|last| last == "]") {
                first = &first[..first.len() - 1];
            }
            // This was the first separator, so the prefix cannot contain another.
            if !eval_clause(first) {
                return false;
            }
            args = &args[index + 2..];
            index = 1;
        } else {
            index += 1;
        }
    }
    eval_clause(args)
}

fn eval_clause(args: &[BString]) -> bool {
    let arg = |index: usize| args.get(index).map(|arg| arg.as_slice());
    let binary = |op: &[u8]| args.len() > 2 && arg(1) == Some(op);
    let compare = || numeric(&args[0]).compare(numeric(&args[2]));
    match arg(0) {
        Some(b"-z") if args.len() > 1 => return args[1].is_empty(),
        Some(b"-n") if args.len() > 1 => return !args[1].is_empty(),
        _ => {}
    }
    if binary(b"=") || binary(b"==") {
        args[0] == args[2]
    } else if binary(b"!=") {
        args[0] != args[2]
    } else if binary(b"-ne") {
        compare() != Some(Ordering::Equal)
    } else if binary(b"-eq") {
        compare() == Some(Ordering::Equal)
    } else if binary(b"-lt") {
        compare() == Some(Ordering::Less)
    } else if binary(b"-le") {
        matches!(compare(), Some(Ordering::Less | Ordering::Equal))
    } else if binary(b"-gt") {
        compare() == Some(Ordering::Greater)
    } else if binary(b"-ge") {
        matches!(compare(), Some(Ordering::Greater | Ordering::Equal))
    } else {
        args.len() == 1 && !args[0].is_empty()
    }
}

/// A Perl scalar number: an integer in the combined IV/UV range, or an NV.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) enum Number {
    /// A value representable as a Perl IV or UV.
    Int(i128),
    /// A floating-point value.
    Float(f64),
}

const IV_MIN: i128 = i64::MIN as i128;
const UV_MAX: i128 = u64::MAX as i128;

impl Number {
    fn integer(value: i128) -> Self {
        if (IV_MIN..=UV_MAX).contains(&value) {
            Self::Int(value)
        } else {
            Self::Float(value as f64)
        }
    }

    fn as_float(self) -> f64 {
        match self {
            Self::Int(value) => value as f64,
            Self::Float(value) => value,
        }
    }

    fn compare(self, other: Self) -> Option<Ordering> {
        match (self, other) {
            (Self::Int(left), Self::Int(right)) => Some(left.cmp(&right)),
            (left, right) => left.as_float().partial_cmp(&right.as_float()),
        }
    }

    /// Perl `+`/`-`: exact while the result fits an IV or UV.
    pub(super) fn add(self, other: Self, negate: bool) -> Self {
        match (self, other) {
            (Self::Int(left), Self::Int(right)) => {
                Self::integer(if negate { left - right } else { left + right })
            }
            (left, right) => Self::Float(if negate {
                left.as_float() - right.as_float()
            } else {
                left.as_float() + right.as_float()
            }),
        }
    }

    /// The integer `sprintf("%d")` prints, following Perl's NV to IV cast.
    pub(super) fn as_iv(self) -> i64 {
        match self {
            Self::Int(value) => value as u64 as i64,
            Self::Float(value) if value.is_nan() => 0,
            // Values at or above 2**63 are converted through an unsigned integer.
            Self::Float(value) if value >= 9_223_372_036_854_775_808.0 => value as u64 as i64,
            Self::Float(value) => value as i64,
        }
    }
}

impl std::fmt::Display for Number {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match *self {
            Self::Int(value) => value.fmt(f),
            Self::Float(value) => PerlNum::Float(value).fmt(f),
        }
    }
}

/// Coerces a string to a number the way Perl's numeric operators do.
pub(super) fn numeric(value: &[u8]) -> Number {
    let start = value
        .iter()
        .position(|&b| !is_space(b))
        .unwrap_or(value.len());
    let rest = &value[start..];
    let (negative, unsigned) = match rest.first() {
        Some(b'-') => (true, &rest[1..]),
        Some(b'+') => (false, &rest[1..]),
        _ => (false, rest),
    };
    let lower = unsigned
        .get(..3)
        .map(<[u8]>::to_ascii_lowercase)
        .unwrap_or_default();
    match lower.as_slice() {
        b"inf" => {
            return Number::Float(if negative {
                f64::NEG_INFINITY
            } else {
                f64::INFINITY
            });
        }
        b"nan" => return Number::Float(f64::NAN),
        _ => {}
    }
    let digits = unsigned.iter().take_while(|b| b.is_ascii_digit()).count();
    let integral = digits > 0 && !matches!(unsigned.get(digits), Some(b'.' | b'e' | b'E'));
    if integral
        && let Some(magnitude) = std::str::from_utf8(&unsigned[..digits])
            .ok()
            .and_then(|d| d.parse::<i128>().ok())
    {
        let value = if negative { -magnitude } else { magnitude };
        if (IV_MIN..=UV_MAX).contains(&value) {
            return Number::Int(value);
        }
    }
    match PerlNum::from_prefix(value) {
        PerlNum::Int(value) => Number::Int(value.into()),
        PerlNum::Float(value) => Number::Float(value),
    }
}

#[cfg(test)]
mod tests {
    use proptest::{prelude::*, sample::select};

    use super::*;

    fn test(args: &[&str]) -> bool {
        do_test(args.iter().map(|&arg| BString::from(arg)).collect())
    }

    // Keep the original splitter as an oracle for delimiter and bracket handling.
    fn do_test_drain(mut args: Vec<BString>) -> bool {
        let mut index = 1;
        while index + 1 < args.len() {
            if args[index] == "&&" && (args[index + 1] == "[" || args[index + 1] == "test") {
                let mut first: Vec<BString> = args.drain(..index).collect();
                if first.last().is_some_and(|last| last == "]") {
                    first.pop();
                }
                if !do_test_drain(first) {
                    return false;
                }
                args.drain(..2);
                index = 0;
            }
            index += 1;
        }
        eval_clause(&args)
    }

    // True prefixes let evaluation reach the later separators and tail.
    const TRUE_PREFIXES: &[&[&str]] = &[
        &["a"],
        &["&&"],
        &["a", "]"],
        &["]", "]"],
        &["-z", ""],
        &["1", "-lt", "2"],
        &["a", "=", "a", "]"],
    ];

    proptest! {
        #[test]
        fn conjunctions_match_drain_oracle(
            prefixes in prop::collection::vec(
                (select(TRUE_PREFIXES), select(&["[", "test"][..])),
                0..16,
            ),
            tail in prop_oneof![
                1 => Just(vec!["a"]),
                1 => Just(vec!["a", "]"]),
                3 => prop::collection::vec(
                    select(&["", "a", "&&", "[", "test", "]", "-z", "-n", "=", "-lt"][..]),
                    0..16,
                ),
            ],
        ) {
            let mut args = Vec::new();
            for (clause, command) in prefixes {
                args.extend(clause.iter().copied().map(BString::from));
                args.extend(["&&", command].map(BString::from));
            }
            args.extend(tail.into_iter().map(BString::from));
            prop_assert_eq!(do_test(args.clone()), do_test_drain(args));
        }
    }

    #[test]
    fn operators_follow_upstream() {
        assert!(test(&["-z", ""]));
        assert!(test(&["-n", "x"]));
        assert!(test(&["x86_64", "=", "x86_64"]));
        assert!(test(&["a", "!=", "b"]));
        assert!(test(&["10", "-gt", "9"]));
        assert!(test(&["12abc", "-eq", "12"]));
        assert!(test(&["nan", "-ne", "nan"]));
        assert!(!test(&["nan", "-eq", "nan"]));
        assert!(test(&["x"]));
        assert!(!test(&[]));
        assert!(!test(&["a", "b"]));
    }

    #[test]
    fn conjunctions_split_on_test_commands() {
        assert!(test(&["a", "=", "a", "]", "&&", "[", "b", "=", "b"]));
        assert!(!test(&["a", "=", "b", "]", "&&", "[", "b", "=", "b"]));
        assert!(!test(&["a", "=", "a", "]", "&&", "test", "b", "=", "c"]));
    }

    #[test]
    fn integer_conversion_matches_perl_casts() {
        assert_eq!(numeric(b"1e20").as_iv(), -1);
        assert_eq!(numeric(b"-1e20").as_iv(), i64::MIN);
        assert_eq!(numeric(b"-1.9").as_iv(), -1);
        assert_eq!(numeric(b" 12abc").as_iv(), 12);
        assert_eq!(numeric(b"9223372036854775808"), Number::Int(1 << 63));
        assert_eq!(
            numeric(b"18446744073709551615").add(Number::Int(1), false),
            Number::Float(18_446_744_073_709_551_616.0)
        );
        assert_eq!(numeric(b"1e3"), Number::Float(1000.0));
    }
}
