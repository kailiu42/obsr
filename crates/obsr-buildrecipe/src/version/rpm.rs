use std::cmp::Ordering;

use super::{VersionMode, evr, number, take};

/// Compares RPM epoch, version and release in obs-build order.
#[must_use]
pub fn rpm(left: &[u8], right: &[u8], mode: VersionMode) -> Ordering {
    let (le, lv, lr) = evr(left);
    let (re, rv, rr) = evr(right);
    number(le, re).then_with(|| {
        if mode == VersionMode::Dependency && (lv.is_empty() || rv.is_empty()) {
            Ordering::Equal
        } else {
            segment_cmp(lv, rv).then_with(|| {
                if mode == VersionMode::Dependency && (lr.is_empty() || rr.is_empty()) {
                    Ordering::Equal
                } else {
                    segment_cmp(lr, rr)
                }
            })
        }
    })
}

fn segment_cmp(mut left: &[u8], mut right: &[u8]) -> Ordering {
    loop {
        (_, left) = take(left, separator);
        (_, right) = take(right, separator);
        // A snapshot follows the base version but precedes the next ordinary
        // segment. A prerelease precedes even the end of a version.
        let order = class(left.first()).cmp(&class(right.first()));
        if order != Ordering::Equal || left.is_empty() {
            return order;
        }
        match left[0] {
            b'~' | b'^' => {
                left = &left[1..];
                right = &right[1..];
            }
            _ => {
                let digits = left[0].is_ascii_digit();
                let predicate: fn(&u8) -> bool = if digits {
                    u8::is_ascii_digit
                } else {
                    u8::is_ascii_alphabetic
                };
                let (a, l) = take(left, predicate);
                let (b, r) = take(right, predicate);
                let order = if digits { number(a, b) } else { a.cmp(b) };
                if order != Ordering::Equal {
                    return order;
                }
                left = l;
                right = r;
            }
        }
    }
}

fn separator(byte: &u8) -> bool {
    !byte.is_ascii_alphanumeric() && !matches!(byte, b'~' | b'^')
}

fn class(byte: Option<&u8>) -> u8 {
    match byte {
        Some(b'~') => 0,
        None => 1,
        Some(b'^') => 2,
        Some(b'0'..=b'9') => 4,
        Some(_) => 3,
    }
}
