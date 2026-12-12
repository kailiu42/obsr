//! Byte-string and numeric operations shared by the obs-build-compatible parsers.

use std::{collections::HashSet, hash::Hash};

#[cfg(kani)]
mod verification;

/// Tests for whitespace in an unflagged Perl byte string.
pub fn is_space(byte: u8) -> bool {
    byte.is_ascii_whitespace() || byte == b'\x0b'
}

/// Splits on runs of whitespace, discarding leading and trailing empty fields.
pub fn split_ws(input: &[u8]) -> impl Iterator<Item = &[u8]> {
    input
        .split(|&b| is_space(b))
        .filter(|part| !part.is_empty())
}

/// Removes duplicate items, keeping their first occurrence and original order.
pub fn unify<T: Eq + Hash>(items: impl IntoIterator<Item = T>) -> Vec<T> {
    // Index first occurrences by reference rather than cloning each retained item.
    let mut items: Vec<_> = items.into_iter().collect();
    let mut seen = HashSet::new();
    let duplicate: Vec<_> = items
        .iter()
        .enumerate()
        .filter_map(|(i, item)| (!seen.insert(item)).then_some(i))
        .collect();
    drop(seen);
    let mut duplicate = duplicate.into_iter().peekable();
    let mut index = 0;
    items.retain(|_| {
        let keep = duplicate.next_if_eq(&index).is_none();
        index += 1;
        keep
    });
    items
}

/// Lowercases ASCII characters without converting or validating the encoding.
pub fn lc_ascii(input: &[u8]) -> bstr::BString {
    input.to_ascii_lowercase().into()
}

/// A Perl expression number, preserving integer precision until promotion is needed.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum PerlNum {
    /// A signed machine-independent integer.
    Int(i64),
    /// A floating-point number (including values promoted by overflow).
    Float(f64),
}

impl PerlNum {
    /// Interprets the numeric prefix of a byte string as Perl's numeric coercion does.
    pub fn from_prefix(mut bytes: &[u8]) -> Self {
        bytes = bytes.trim_ascii_start();
        if let [b'\x0b', ..] = bytes {
            bytes = &bytes[bytes
                .iter()
                .position(|&b| !is_space(b))
                .unwrap_or(bytes.len())..];
        }
        let sign = usize::from(matches!(bytes.first(), Some(b'+' | b'-')));
        let mut end = sign;
        let mut digits = 0;
        while bytes.get(end).is_some_and(u8::is_ascii_digit) {
            end += 1;
            digits += 1;
        }
        if bytes.get(end) == Some(&b'.') {
            end += 1;
            while bytes.get(end).is_some_and(u8::is_ascii_digit) {
                end += 1;
                digits += 1;
            }
        }
        if digits == 0 {
            return Self::Int(0);
        }
        if matches!(bytes.get(end), Some(b'e' | b'E')) {
            let mut exponent = end + 1;
            exponent += usize::from(matches!(bytes.get(exponent), Some(b'+' | b'-')));
            let start = exponent;
            while bytes.get(exponent).is_some_and(u8::is_ascii_digit) {
                exponent += 1;
            }
            if exponent != start {
                end = exponent;
            }
        }
        let number = std::str::from_utf8(&bytes[..end]).unwrap_or_default();
        if let Ok(integer) = number.parse() {
            Self::Int(integer)
        } else {
            Self::Float(number.parse().unwrap_or(0.0))
        }
    }

    /// Returns the floating-point form used by mixed arithmetic and division.
    pub fn as_float(self) -> f64 {
        match self {
            Self::Int(i) => i as f64,
            Self::Float(n) => n,
        }
    }

    pub(crate) fn as_int(self) -> i64 {
        match self {
            Self::Int(i) => i,
            Self::Float(n) => n as i64,
        }
    }

    pub(crate) fn arithmetic(
        self,
        right: Self,
        int: impl FnOnce(i64, i64) -> Option<i64>,
        float: impl FnOnce(f64, f64) -> f64,
    ) -> Self {
        if let (Self::Int(left), Self::Int(right)) = (self, right)
            && let Some(result) = int(left, right)
        {
            return Self::Int(result);
        }
        Self::Float(float(self.as_float(), right.as_float()))
    }
}

impl std::fmt::Display for PerlNum {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let n = match *self {
            Self::Int(i) => return i.fmt(f),
            Self::Float(n) => n,
        };
        if !n.is_finite() {
            return f.write_str(if n.is_nan() {
                "NaN"
            } else if n.is_sign_negative() {
                "-Inf"
            } else {
                "Inf"
            });
        }
        if n == 0.0 {
            return f.write_str("0");
        }
        if n.is_sign_negative() {
            f.write_str("-")?;
        }
        // Round once to 15 significant digits, then place the decimal point as %g does.
        let scientific = format!("{:.14e}", n.abs());
        let (mantissa, exponent) = scientific.split_once('e').ok_or(std::fmt::Error)?;
        let exponent: i32 = exponent.parse().map_err(|_| std::fmt::Error)?;
        let mantissa = mantissa.trim_end_matches('0').trim_end_matches('.');
        if !(-4..15).contains(&exponent) {
            return write!(f, "{mantissa}e{exponent:+03}");
        }
        let (first, fraction) = mantissa.split_at(1);
        let fraction = fraction.trim_start_matches('.');
        if exponent < 0 {
            return write!(
                f,
                "0.{:0>width$}{first}{fraction}",
                "",
                width = (-1 - exponent) as usize
            );
        }
        let place = exponent as usize;
        if place >= fraction.len() {
            write!(
                f,
                "{first}{fraction}{:0>width$}",
                "",
                width = place - fraction.len()
            )
        } else {
            let (whole, rest) = fraction.split_at(place);
            write!(f, "{first}{whole}.{rest}")
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn split_discards_empty_fields(input in prop::collection::vec(any::<u8>(), 0..=256)) {
            let mut rest = input.as_slice();
            let mut words = super::split_ws(rest);
            while let Some(start) = rest.iter().position(|&b| !matches!(b, 9..=13 | 32)) {
                rest = &rest[start..];
                let end = rest.iter().position(|&b| matches!(b, 9..=13 | 32)).unwrap_or(rest.len());
                prop_assert_eq!(words.next(), Some(&rest[..end]));
                rest = &rest[end..];
            }
            prop_assert_eq!(words.next(), None);
        }

        #[test]
        fn unify_preserves_first_occurrences(items in prop::collection::vec(any::<u8>(), 0..=128)) {
            let mut expected = Vec::new();
            for &item in &items {
                if !expected.contains(&item) {
                    expected.push(item);
                }
            }
            prop_assert_eq!(super::unify(items), expected);
        }
    }
}
