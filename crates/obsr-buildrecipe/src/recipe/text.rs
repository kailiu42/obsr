//! Perl string idioms shared by the Debian, PKGBUILD, and APKBUILD ports.
//!
//! Static patterns are compiled with Unicode disabled so `\s`, `\d`, and `.`
//! have Perl's byte-string meaning. A Perl `$` anchor is written `\n?\z` where
//! only the match or its captures are used; the ports never use such a pattern
//! to delete text, so consuming the optional final newline is unobservable.

use bstr::ByteSlice;
use regex::bytes::{Captures, Regex, RegexBuilder};

use super::RecipeError;
use crate::perl::is_space;

/// Largest recipe accepted by the Debian, PKGBUILD, and APKBUILD parsers.
pub(super) const MAX_RECIPE_BYTES: usize = 4 << 20;
/// Total work units for shell-style expansions in one recipe.
const MAX_EXPANSION_BYTES: usize = 32 << 20;
/// Nesting limit for recursive parameter and command expansion.
const MAX_EXPANSION_DEPTH: usize = 64;
/// Long condition captures cost about 450 ns per byte versus 4 ns per work unit.
const CAPTURE_WEIGHT: usize = 128;

/// Compiles a static byte-oriented pattern.
pub(super) fn regex(pattern: &str) -> Regex {
    RegexBuilder::new(pattern)
        .unicode(false)
        .build()
        .expect("static recipe parser regex is valid")
}

/// Splits input into lines the way `<FH>` followed by `chomp` does.
pub(super) fn lines(input: &[u8]) -> Vec<&[u8]> {
    if input.is_empty() {
        return Vec::new();
    }
    let input = input.strip_suffix(b"\n").unwrap_or(input);
    input.split(|&b| b == b'\n').collect()
}

/// Reads one chomped line, charging a separator even for a final partial line.
pub(super) fn take_line<'a>(
    input: &mut &'a [u8],
    budget: &mut Budget,
) -> Result<Option<&'a [u8]>, RecipeError> {
    if input.is_empty() {
        return Ok(None);
    }
    let end = input.find_byte(b'\n').unwrap_or(input.len());
    budget.charge(end + 1)?;
    let (line, rest) = input.split_at(end);
    *input = rest.strip_prefix(b"\n").unwrap_or(rest);
    Ok(Some(line))
}

/// Perl `split(/re/, $s)` for a pattern that never matches the empty string.
///
/// A leading empty field is kept and trailing empty fields are removed.
pub(super) fn split<'a>(re: &Regex, input: &'a [u8]) -> Vec<&'a [u8]> {
    let mut fields = Vec::new();
    let mut start = 0;
    for found in re.find_iter(input) {
        fields.push(&input[start..found.start()]);
        start = found.end();
    }
    fields.push(&input[start..]);
    while fields.last().is_some_and(|field| field.is_empty()) {
        fields.pop();
    }
    fields
}

/// Strips leading and trailing Perl `\s` bytes.
pub(super) fn trim_space(input: &[u8]) -> &[u8] {
    let start = input
        .iter()
        .position(|&b| !is_space(b))
        .unwrap_or(input.len());
    let end = input
        .iter()
        .rposition(|&b| !is_space(b))
        .map_or(start, |i| i + 1);
    &input[start..end]
}

/// Removes the first occurrence of `needle`, as `s/\Qneedle\E//` does.
pub(super) fn remove_first(haystack: &mut Vec<u8>, needle: &[u8]) {
    if let Some(index) = haystack
        .windows(needle.len().max(1))
        .position(|window| window == needle)
        .filter(|_| !needle.is_empty())
    {
        haystack.drain(index..index + needle.len());
    }
}

/// Perl string truthiness: undefined, empty, and `"0"` are false.
pub(super) fn truthy(value: Option<&[u8]>) -> bool {
    !matches!(value, None | Some(b"" | b"0"))
}

/// Appends `%XX` with uppercase hex digits, as `sprintf("%%%02X", ord)` does.
pub(super) fn push_percent(out: &mut Vec<u8>, byte: u8) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    out.extend_from_slice(&[
        b'%',
        HEX[usize::from(byte >> 4)],
        HEX[usize::from(byte & 15)],
    ]);
}

/// Decodes every `%XX` escape; `skip_nul` drops `%00` instead of decoding it.
pub(super) fn percent_decode(input: &[u8], skip_nul: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut index = 0;
    while index < input.len() {
        if input[index] == b'%'
            && let Some(&[high, low]) = input.get(index + 1..index + 3)
            && let (Some(high), Some(low)) = (hex(high), hex(low))
        {
            let byte = high << 4 | low;
            if !(skip_nul && byte == 0) {
                out.push(byte);
            }
            index += 3;
        } else {
            out.push(input[index]);
            index += 1;
        }
    }
    out
}

pub(super) fn hex(byte: u8) -> Option<u8> {
    (byte as char).to_digit(16).map(|digit| digit as u8)
}

/// Escapes `%` as `%25`, the first step of upstream `unquotesplit`.
pub(super) fn escape_percent(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    for &byte in input {
        if byte == b'%' {
            out.extend_from_slice(b"%25");
        } else {
            out.push(byte);
        }
    }
    out
}

/// Work and recursion limits for one shell-style recipe evaluation.
///
/// One unit covers one byte read, scanned or produced. APKBUILD also
/// charges weighted glob operations and captures against the same allowance.
///
/// Upstream has no such limits; inputs that exceed them would exhaust memory
/// or time in Perl and are recorded in `known-differences.toml`.
#[derive(Debug)]
pub(super) struct Budget {
    pub(super) bytes: usize,
    pub(super) depth: usize,
    pub(super) max_depth: usize,
}

impl Budget {
    pub(super) fn new() -> Self {
        Self {
            bytes: MAX_EXPANSION_BYTES,
            depth: MAX_EXPANSION_DEPTH,
            max_depth: 0,
        }
    }

    pub(super) fn bytes_used(&self) -> usize {
        MAX_EXPANSION_BYTES.saturating_sub(self.bytes)
    }

    pub(super) fn max_depth(&self) -> usize {
        self.max_depth
    }

    /// Reserves work before scanning or producing text.
    pub(super) fn charge(&mut self, len: usize) -> Result<(), RecipeError> {
        self.bytes = self
            .bytes
            .checked_sub(len)
            .ok_or(RecipeError::ResourceLimit)?;
        Ok(())
    }

    pub(super) fn charge_product(&mut self, a: usize, b: usize) -> Result<(), RecipeError> {
        self.charge(a.saturating_mul(b))
    }

    /// Enters a nested expansion; pair with [`Self::leave`].
    pub(super) fn enter(&mut self) -> Result<(), RecipeError> {
        self.depth = self
            .depth
            .checked_sub(1)
            .ok_or(RecipeError::ResourceLimit)?;
        self.max_depth = self
            .max_depth
            .max(MAX_EXPANSION_DEPTH.saturating_sub(self.depth));
        Ok(())
    }

    pub(super) fn leave(&mut self) {
        self.depth += 1;
    }
}

/// Reserve work for extracting groups from a match, not for unmatched lines.
pub(super) fn captures_charged<'h>(
    re: &Regex,
    haystack: &'h [u8],
    budget: &mut Budget,
) -> Result<Option<Captures<'h>>, RecipeError> {
    let Some(span) = re.find(haystack) else {
        return Ok(None);
    };
    budget.charge_product(span.len(), CAPTURE_WEIGHT)?;
    Ok(re.captures(haystack))
}

/// Rejects recipes larger than the parsers accept.
pub(super) fn check_size(input: &[u8]) -> Result<(), RecipeError> {
    if input.len() > MAX_RECIPE_BYTES {
        return Err(RecipeError::ResourceLimit);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn captures_charge_only_the_matched_span() -> Result<(), RecipeError> {
        let re = regex(r"\Acase +(.*?) +in");
        let mut budget = Budget::new();
        budget.bytes = b"case x in".len() * CAPTURE_WEIGHT;
        assert!(captures_charged(&re, b"case x", &mut budget)?.is_none());
        let groups = captures_charged(&re, b"case x in extra", &mut budget)?.expect("case");
        assert_eq!(&groups[1], b"x");
        assert!(matches!(
            captures_charged(&re, b"case y in", &mut budget),
            Err(RecipeError::ResourceLimit)
        ));
        Ok(())
    }

    proptest! {
        #[test]
        fn escaped_percent_round_trips(
            input in prop::collection::vec(
                prop_oneof![prop::sample::select(&b"%015Aa\0"[..]), any::<u8>()],
                0..=128,
            ),
        ) {
            prop_assert_eq!(percent_decode(&escape_percent(&input), false), input);
        }

        #[test]
        fn lines_match_chomped_records(
            input in prop::collection::vec(
                prop_oneof![Just(b'\n'), any::<u8>()],
                0..=128,
            ),
        ) {
            let expected: Vec<_> = input
                .split_inclusive(|&byte| byte == b'\n')
                .map(|record| record.strip_suffix(b"\n").unwrap_or(record))
                .collect();
            prop_assert_eq!(lines(&input), expected);
        }
    }

    #[test]
    fn split_keeps_leading_and_drops_trailing_empty_fields() {
        let re = regex(r"\s*,\s*");
        assert_eq!(split(&re, b""), Vec::<&[u8]>::new());
        assert_eq!(split(&re, b",a , b,,"), [&b""[..], b"a", b"b"]);
        assert_eq!(split(&re, b"a,,b"), [&b"a"[..], b"", b"b"]);
    }

    #[test]
    fn lines_follow_chomp() {
        assert_eq!(lines(b""), Vec::<&[u8]>::new());
        assert_eq!(lines(b"\n"), [&b""[..]]);
        assert_eq!(lines(b"a\n\nb"), [&b"a"[..], b"", b"b"]);
        assert_eq!(lines(b"a\r\n"), [&b"a\r"[..]]);
    }

    #[test]
    fn percent_codec_round_trips_and_ignores_invalid_escapes() {
        let mut encoded = Vec::new();
        push_percent(&mut encoded, b' ');
        push_percent(&mut encoded, 0xab);
        assert_eq!(encoded, b"%20%AB");
        assert_eq!(percent_decode(b"%20%ab%zz%4", false), b" \xab%zz%4");
        assert_eq!(percent_decode(b"a%00b", true), b"ab");
        assert_eq!(escape_percent(b"5%"), b"5%25");
    }

    #[test]
    fn remove_first_is_literal() {
        let mut text = b"linux-any-linux-amd64".to_vec();
        remove_first(&mut text, b"linux-");
        assert_eq!(text, b"any-linux-amd64");
        remove_first(&mut text, b"");
        assert_eq!(text, b"any-linux-amd64");
    }
}
