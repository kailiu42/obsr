use std::cmp::Ordering;

use super::{evr, take};

/// Compares Debian versions using obs-build's fixed-width numeric runs.
#[must_use]
pub fn deb(left: &[u8], right: &[u8]) -> Ordering {
    let (le, lv, lr) = evr(left);
    let (re, rv, rr) = evr(right);
    segment_cmp(le, re)
        .then_with(|| segment_cmp(lv, rv))
        .then_with(|| segment_cmp(lr, rr))
}

fn segment_cmp(left: &[u8], right: &[u8]) -> Ordering {
    if left == right {
        return Ordering::Equal;
    }
    Collation::new(left).cmp(Collation::new(right))
}

struct Collation<'version> {
    rest: &'version [u8],
    digits: &'version [u8],
    zeros: usize,
    ended: bool,
}

impl<'version> Collation<'version> {
    fn new(rest: &'version [u8]) -> Self {
        Self {
            rest,
            digits: b"",
            zeros: 0,
            ended: false,
        }
    }
}

impl Iterator for Collation<'_> {
    type Item = u8;

    fn next(&mut self) -> Option<u8> {
        const WIDTH: usize = 32;
        loop {
            if self.zeros > 0 {
                self.zeros -= 1;
                return Some(rank(b'0'));
            }
            if let Some((&head, tail)) = self.digits.split_first() {
                self.digits = tail;
                return Some(rank(head));
            }
            match self.rest.split_first() {
                Some((b'0'..=b'9', _)) => {
                    let (digits, rest) = take(self.rest, u8::is_ascii_digit);
                    self.zeros = WIDTH.saturating_sub(digits.len());
                    self.digits = &digits[digits.len().saturating_sub(WIDTH)..];
                    self.rest = rest;
                }
                Some((&head, tail)) => {
                    self.rest = tail;
                    return Some(rank(head));
                }
                None if !self.ended => {
                    self.ended = true;
                    return Some(rank(0));
                }
                None => return None,
            }
        }
    }
}

pub(super) fn rank(byte: u8) -> u8 {
    match byte {
        b'~' => 0,
        0..=31 => byte + 1,
        b'0'..=b'9' => byte - b'0' + 33,
        b'A'..=b'Z' => byte - b'A' + 43,
        b'a'..=b'z' => byte - b'a' + 69,
        b' '..=b'/' => byte - b' ' + 95,
        b':'..=b'@' => byte - b':' + 111,
        b'['..=b'`' => byte - b'[' + 118,
        b'{'..=b'}' => byte - b'{' + 124,
        _ => byte,
    }
}
