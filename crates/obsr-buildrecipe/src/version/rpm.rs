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
        let (a, l) = next_segment(left);
        let (b, r) = next_segment(right);
        let order = segment_order(a, b);
        if order != Ordering::Equal || a.class == Class::End {
            return order;
        }
        left = l;
        right = r;
    }
}

/// The kind of an RPM version segment, in ascending sort order.
///
/// A snapshot (`^`) follows the base version but precedes the next ordinary
/// segment. A prerelease (`~`) precedes even the end of a version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Class {
    Tilde,
    End,
    Caret,
    Alpha,
    Digits,
}

/// One comparable unit of an RPM version, after leading separators.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Segment<'version> {
    pub(super) class: Class,
    pub(super) text: &'version [u8],
}

/// Splits the next segment from a version, skipping leading separators.
pub(super) fn next_segment(input: &[u8]) -> (Segment<'_>, &[u8]) {
    let (_, rest) = take(input, separator);
    let class = class(rest.first());
    let (text, rest) = match class {
        Class::End => (rest, rest),
        Class::Tilde | Class::Caret => rest.split_at(1),
        Class::Alpha => take(rest, u8::is_ascii_alphabetic),
        Class::Digits => take(rest, u8::is_ascii_digit),
    };
    (Segment { class, text }, rest)
}

/// Orders two segments by class, then numerically or by bytes.
pub(super) fn segment_order(left: Segment<'_>, right: Segment<'_>) -> Ordering {
    left.class.cmp(&right.class).then_with(|| match left.class {
        Class::Digits => number(left.text, right.text),
        Class::Alpha => left.text.cmp(right.text),
        Class::Tilde | Class::End | Class::Caret => Ordering::Equal,
    })
}

pub(super) fn separator(byte: &u8) -> bool {
    !byte.is_ascii_alphanumeric() && !matches!(byte, b'~' | b'^')
}

pub(super) fn class(byte: Option<&u8>) -> Class {
    match byte {
        Some(b'~') => Class::Tilde,
        None => Class::End,
        Some(b'^') => Class::Caret,
        Some(b'0'..=b'9') => Class::Digits,
        Some(_) => Class::Alpha,
    }
}
