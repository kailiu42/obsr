use std::cmp::Ordering;

use super::{number, take};

/// Compares Alpine versions; a leading tilde enables obs-build's prefix match.
#[must_use]
pub fn apk(left: &[u8], right: &[u8]) -> Ordering {
    let (mut left, fuzzy_left) = strip_fuzzy(left);
    let (mut right, fuzzy_right) = strip_fuzzy(right);
    if left == right {
        return Ordering::Equal;
    }
    let mut initial = true;
    loop {
        let (a, l) = segment(left, initial);
        let (b, r) = segment(right, initial);
        (left, right) = (l, r);
        initial = false;
        match (a, b) {
            (Segment::End, _) if fuzzy_left => return Ordering::Equal,
            (_, Segment::End) if fuzzy_right => return Ordering::Equal,
            (Segment::End, Segment::End) | (Segment::Invalid, Segment::Invalid) => {
                return Ordering::Equal;
            }
            _ => {
                let order = compare(a, b);
                if order != Ordering::Equal {
                    return order;
                }
            }
        }
    }
}

pub(super) fn strip_fuzzy(input: &[u8]) -> (&[u8], bool) {
    input
        .strip_prefix(b"~")
        .map_or((input, false), |v| (v, true))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Segment<'version> {
    Digits(&'version [u8]),
    Letter(u8),
    Suffix(&'version [u8], &'version [u8]),
    Commit(&'version [u8]),
    Revision(&'version [u8]),
    End,
    Invalid,
}

impl Segment<'_> {
    pub(super) fn class(self) -> u8 {
        match self {
            Self::Digits(_) => 1,
            Self::Letter(_) => 2,
            Self::Suffix(..) => 3,
            Self::Commit(_) => 4,
            Self::Revision(_) => 5,
            Self::End => 6,
            Self::Invalid => 7,
        }
    }

    pub(super) fn prerelease(self) -> bool {
        matches!(self, Self::Suffix(b"alpha" | b"beta" | b"pre" | b"rc", _))
    }
}

pub(super) fn segment(input: &[u8], initial: bool) -> (Segment<'_>, &[u8]) {
    let token = if initial {
        Some((b'.', input))
    } else {
        input.split_first().map(|(&head, tail)| (head, tail))
    };
    match token {
        None => (Segment::End, b""),
        Some((b'.', tail)) => {
            let (digits, rest) = take(tail, u8::is_ascii_digit);
            if digits.is_empty() {
                (Segment::Invalid, input)
            } else {
                (Segment::Digits(digits), rest)
            }
        }
        Some((letter @ b'a'..=b'z', tail)) => (Segment::Letter(letter), tail),
        Some((b'_', tail)) => {
            let (word, rest) = take(tail, u8::is_ascii_lowercase);
            let (digits, rest) = take(rest, u8::is_ascii_digit);
            if word.is_empty() {
                (Segment::Invalid, input)
            } else {
                (Segment::Suffix(word, digits), rest)
            }
        }
        Some((b'~', tail)) => {
            let (commit, rest) = take(tail, |b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'));
            if commit.is_empty() {
                (Segment::Invalid, input)
            } else {
                (Segment::Commit(commit), rest)
            }
        }
        Some((b'-', [b'r', tail @ ..])) => {
            let (digits, rest) = take(tail, u8::is_ascii_digit);
            if digits.is_empty() {
                (Segment::Invalid, input)
            } else {
                (Segment::Revision(digits), rest)
            }
        }
        _ => (Segment::Invalid, input),
    }
}

pub(super) fn compare(left: Segment<'_>, right: Segment<'_>) -> Ordering {
    use Segment::{Commit, Digits, Letter, Revision, Suffix};
    match (left, right) {
        (Digits(a), Digits(b)) if a.starts_with(b"0") || b.starts_with(b"0") => a.cmp(b),
        (Digits(a), Digits(b)) | (Revision(a), Revision(b)) => numeric(a, b),
        (Letter(a), Letter(b)) => a.cmp(&b),
        (Commit(a), Commit(b)) => a.cmp(b),
        (Suffix(a, ai), Suffix(b, bi)) => suffix_rank(a)
            .cmp(&suffix_rank(b))
            .then_with(|| a.cmp(b))
            .then_with(|| numeric(ai, bi)),
        _ => cross_class(left, right),
    }
}

/// Orders segments of different kinds: a prerelease suffix sorts first, then
/// a kind that ends a version earlier sorts later.
pub(super) fn cross_class(left: Segment<'_>, right: Segment<'_>) -> Ordering {
    if left.prerelease() {
        Ordering::Less
    } else if right.prerelease() {
        Ordering::Greater
    } else {
        right.class().cmp(&left.class())
    }
}

pub(super) fn numeric(left: &[u8], right: &[u8]) -> Ordering {
    let (_, left) = take(left, |&b| b == b'0');
    let (_, right) = take(right, |&b| b == b'0');
    let max = b"18446744073709551615".as_slice();
    let overflows = |digits: &[u8]| {
        digits
            .len()
            .cmp(&max.len())
            .then_with(|| digits.cmp(max))
            .is_gt()
    };
    if overflows(left) || overflows(right) {
        // Perl retains unsigned integers when possible and uses an NV once
        // either operand exceeds that range. The parser only yields digits.
        let float = |digits: &[u8]| {
            std::str::from_utf8(digits)
                .ok()
                .and_then(|s| s.parse::<f64>().ok())
                .unwrap_or(0.0)
        };
        float(left).total_cmp(&float(right))
    } else {
        number(left, right)
    }
}

pub(super) fn suffix_rank(name: &[u8]) -> u8 {
    match name {
        b"alpha" => 1,
        b"beta" => 2,
        b"pre" => 3,
        b"rc" => 4,
        b"cvs" => 5,
        b"svn" => 6,
        b"git" => 7,
        b"hg" => 8,
        b"p" => 9,
        _ => 99,
    }
}
