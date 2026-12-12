//! Quoting, word splitting, and parameter expansion from upstream `Build::Apk`.
//!
//! Upstream marks quoted characters by percent-encoding them (`%20` for a
//! quoted space) and decodes the words after splitting; several expansion
//! steps decode or re-encode intermediate text. The same byte-level encoding
//! is kept here, private to this module, so results match upstream exactly.

use std::sync::LazyLock;

use bstr::{BString, ByteSlice};
use regex::bytes::{Captures, Regex};

use super::{
    Shell,
    cond::{Number, numeric},
};
use crate::{
    perl::is_space,
    recipe::{
        RecipeError,
        text::{Budget, escape_percent, percent_decode, push_percent, regex, split},
    },
};

static WORD_SEPARATOR: LazyLock<Regex> = LazyLock::new(|| regex(r"[ \t\n]+"));
static ARITHMETIC: LazyLock<Regex> = LazyLock::new(|| regex(r"\A\((.*)\)\z"));
static PRINTF_FORMAT: LazyLock<Regex> = LazyLock::new(|| regex(r"\A%([0-9]*)d(\n?)\z"));
static SUBSTRING_LENGTH: LazyLock<Regex> = LazyLock::new(|| regex(r"\A([^/#%]+):(\d+):(\d+)\n?\z"));
static SUBSTRING: LazyLock<Regex> = LazyLock::new(|| regex(r"\A([^/#%]+):(\d+)\n?\z"));
static REPLACE_ALL: LazyLock<Regex> = LazyLock::new(|| regex(r"\A([^/#%]+)//(.*)/(.*)\n?\z"));
static REPLACE_FIRST: LazyLock<Regex> = LazyLock::new(|| regex(r"\A([^/#%]+)/(.*)/(.*)\n?\z"));
static SUFFIX_LONG: LazyLock<Regex> = LazyLock::new(|| regex(r"\A([^/#%]+)%%(.*)\n?\z"));
static SUFFIX_SHORT: LazyLock<Regex> = LazyLock::new(|| regex(r"\A([^/#%]+)%(.*)\n?\z"));
static PREFIX_LONG: LazyLock<Regex> = LazyLock::new(|| regex(r"\A([^/#%]+)##(.*)\n?\z"));
static PREFIX_SHORT: LazyLock<Regex> = LazyLock::new(|| regex(r"\A([^/#%]+)#(.*)\n?\z"));
static DEFAULT: LazyLock<Regex> = LazyLock::new(|| regex(r"\A([^:]+):-(.*)\n?\z"));

/// Largest `printf` field width evaluated; Perl would allocate the padding.
const MAX_PRINTF_WIDTH: usize = 1 << 20;

fn read_var<'a>(
    budget: &mut Budget,
    value: Option<&'a BString>,
) -> Result<Option<&'a [u8]>, RecipeError> {
    if let Some(value) = value {
        budget.charge(value.len())?;
    }
    Ok(value.map(|v| v.as_slice()))
}

fn group<'h>(captures: &Captures<'h>, index: usize) -> &'h [u8] {
    captures.get(index).map_or(&b""[..], |m| m.as_bytes())
}

/// The variable form at a `$`, as matched by upstream's expansion regex.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Reference<'a> {
    /// `$name`.
    Name(&'a [u8]),
    /// `${..}`: the whole braced text and its contents.
    Braced(&'a [u8], &'a [u8]),
    /// `$(..)`: the contents.
    Command(&'a [u8]),
}

/// Finds references left to right without rescanning suffixes for missing delimiters.
pub(super) struct References<'a> {
    input: &'a [u8],
    brace: usize,
    paren: usize,
    newline: usize,
}

impl<'a> References<'a> {
    pub(super) fn new(input: &'a [u8]) -> Self {
        Self {
            input,
            brace: 0,
            paren: 0,
            newline: 0,
        }
    }

    /// Matches at a `$`, with `index` nondecreasing across calls.
    pub(super) fn at(&mut self, index: usize) -> Option<(Reference<'a>, usize)> {
        let input = self.input;
        let rest = &input[index + 1..];
        let (delimiter, cursor) = match rest.first()? {
            b'{' => (b'}', self.brace),
            b'(' => (b')', self.paren),
            _ => {
                let name = rest
                    .iter()
                    .take_while(|&&b| b.is_ascii_alphanumeric() || b == b'_')
                    .count();
                return (name > 0).then(|| (Reference::Name(&rest[..name]), 1 + name));
            }
        };
        let start = index + 2;
        self.newline = self.newline.max(start);
        while self.newline < input.len() && input[self.newline] != b'\n' {
            self.newline += 1;
        }
        // Lazy `.+?`: the shortest non-empty, newline-free body whose closing
        // delimiter is not followed by another one.
        let mut end = cursor.max(start + 1);
        while end < self.newline {
            if input[end] == delimiter && input.get(end + 1) != Some(&delimiter) {
                break;
            }
            end += 1;
        }
        if delimiter == b'}' {
            self.brace = end;
        } else {
            self.paren = end;
        }
        if end >= self.newline {
            return None;
        }
        let body = &input[start..end];
        let reference = if delimiter == b'}' {
            Reference::Braced(&input[index + 1..=end], body)
        } else {
            Reference::Command(body)
        };
        Some((reference, end + 1 - index))
    }
}

#[cfg(kani)]
impl<'a> References<'a> {
    pub(super) fn arbitrary(input: &'a [u8]) -> Self {
        Self {
            input,
            brace: kani::any(),
            paren: kani::any(),
            newline: kani::any(),
        }
    }

    /// No cursor has passed a candidate that a query at or after `index` needs.
    pub(super) fn valid_at(&self, index: usize) -> bool {
        if self.newline > self.input.len()
            || self.brace > self.input.len() + 1
            || self.paren > self.input.len() + 1
        {
            return false;
        }
        for (i, &byte) in self.input.iter().enumerate() {
            if i >= index + 2 && i < self.newline && byte == b'\n' {
                return false;
            }
            if i >= index + 3
                && ((i < self.brace && byte == b'}') || (i < self.paren && byte == b')'))
                && self.input.get(i + 1) != Some(&byte)
            {
                return false;
            }
        }
        true
    }
}

/// Matches `\$([a-zA-Z0-9_]+|\{(.+?)\}(?!\})|\((.+?)\)(?!\)))` at `input[0] == '$'`.
#[cfg(kani)]
pub(super) fn reference(input: &[u8]) -> Option<(Reference<'_>, usize)> {
    References::new(input).at(0)
}

impl Shell {
    /// Upstream `expandvars`: replaces each variable reference once, left to right.
    pub(super) fn expandvars(&mut self, input: &[u8]) -> Result<Vec<u8>, RecipeError> {
        self.budget.enter()?;
        let result = self.expandvars_inner(input);
        self.budget.leave();
        result
    }

    fn expandvars_inner(&mut self, input: &[u8]) -> Result<Vec<u8>, RecipeError> {
        self.budget.charge(input.len())?;
        let mut out = Vec::with_capacity(input.len());
        let mut references = References::new(input);
        let mut index = 0;
        while index < input.len() {
            if input[index] != b'$' {
                out.push(input[index]);
                index += 1;
                continue;
            }
            let Some((reference, len)) = references.at(index) else {
                out.push(b'$');
                index += 1;
                continue;
            };
            let value = match reference {
                Reference::Command(body) => self.expandvars_sh(body)?,
                Reference::Name(name) => self.lookup_or_complex(name)?,
                // Perl's `$2 || $1` treats a body of "0" as false.
                Reference::Braced(whole, b"0") => self.lookup_or_complex(whole)?,
                Reference::Braced(_, body) => self.lookup_or_complex(body)?,
            };
            self.budget.charge(value.len())?;
            out.extend_from_slice(&value);
            index += len;
        }
        Ok(out)
    }

    fn lookup_or_complex(&mut self, name: &[u8]) -> Result<Vec<u8>, RecipeError> {
        match read_var(&mut self.budget, self.vars.get(name))? {
            Some(value) => Ok(value.to_vec()),
            None => self.expandvars_cplx(name),
        }
    }

    /// Upstream `expandvars_cplx`: `${..}` forms with operators.
    fn expandvars_cplx(&mut self, body: &[u8]) -> Result<Vec<u8>, RecipeError> {
        let mut body = percent_decode(body, true);
        if let Some(value) = read_var(&mut self.budget, self.vars.get(body.as_slice()))? {
            return Ok(value.to_vec());
        }
        if body.contains(&b'$') {
            body = self.expandvars(&body)?;
        }
        let var =
            |budget: &mut Budget, c: &Captures<'_>| read_var(budget, self.vars.get(group(c, 1)));
        if let Some(c) = SUBSTRING_LENGTH.captures(&body) {
            let Some(value) = var(&mut self.budget, &c)? else {
                return Ok(Vec::new());
            };
            return Ok(substr(value, group(&c, 2), Some(group(&c, 3))));
        }
        if let Some(c) = SUBSTRING.captures(&body) {
            let Some(value) = var(&mut self.budget, &c)? else {
                return Ok(Vec::new());
            };
            return Ok(substr(value, group(&c, 2), None));
        }
        for (pattern, all) in [(&*REPLACE_ALL, true), (&*REPLACE_FIRST, false)] {
            if let Some(c) = pattern.captures(&body) {
                let Some(value) = var(&mut self.budget, &c)? else {
                    return Ok(Vec::new());
                };
                let replacement = group(&c, 3);
                if group(&c, 2).is_empty() {
                    // Perl reuses the last successful pattern for an empty one:
                    // here the anchored operator pattern that just matched.
                    return Ok(match pattern.find(value) {
                        Some(_) => {
                            let mut out = replacement.to_vec();
                            if value.ends_with(b"\n") {
                                out.push(b'\n');
                            }
                            out
                        }
                        None => value.to_vec(),
                    });
                }
                let re =
                    self.globs
                        .get(&mut self.budget, group(&c, 2), false, "", "", value.len())?;
                let mut out = Vec::new();
                let mut start = 0;
                for m in re.find_iter(value) {
                    self.budget.charge(m.start() - start)?;
                    self.budget.charge(replacement.len())?;
                    out.extend_from_slice(&value[start..m.start()]);
                    out.extend_from_slice(replacement);
                    start = m.end();
                    if !all {
                        break;
                    }
                }
                self.budget.charge(value.len() - start)?;
                out.extend_from_slice(&value[start..]);
                return Ok(out);
            }
        }
        if let Some(c) = SUFFIX_LONG.captures(&body) {
            let Some(value) = var(&mut self.budget, &c)? else {
                return Ok(Vec::new());
            };
            // `s/$re$//`, where `$` may also match before a final newline.
            let re = self.globs.get(
                &mut self.budget,
                group(&c, 2),
                false,
                "",
                r"(\n?)\z",
                value.len(),
            )?;
            return Ok(match re.captures(value) {
                Some(m) => {
                    let whole = m.get(0).expect("group 0 always participates");
                    let end = whole.end() - group(&m, 1).len();
                    [&value[..whole.start()], &value[end..]].concat()
                }
                None => value.to_vec(),
            });
        }
        if let Some(c) = SUFFIX_SHORT.captures(&body) {
            let Some(value) = var(&mut self.budget, &c)? else {
                return Ok(Vec::new());
            };
            // `s/(.*)$re$/$1/` with a lazy glob.
            let re = self.globs.get(
                &mut self.budget,
                group(&c, 2),
                true,
                "(.*)",
                r"(\n?)\z",
                value.len(),
            )?;
            return Ok(match re.captures(value) {
                Some(m) => {
                    let whole = m.get(0).expect("group 0 always participates");
                    let keep = m.get(1).map_or(whole.start(), |g| g.end());
                    let end = whole.end() - group(&m, 2).len();
                    [&value[..keep], &value[end..]].concat()
                }
                None => value.to_vec(),
            });
        }
        for (pattern, lazy) in [(&*PREFIX_LONG, false), (&*PREFIX_SHORT, true)] {
            if let Some(c) = pattern.captures(&body) {
                let Some(value) = var(&mut self.budget, &c)? else {
                    return Ok(Vec::new());
                };
                let re =
                    self.globs
                        .get(&mut self.budget, group(&c, 2), lazy, r"\A", "", value.len())?;
                return Ok(match re.find(value) {
                    Some(m) => value[m.end()..].to_vec(),
                    None => value.to_vec(),
                });
            }
        }
        if let Some(c) = DEFAULT.captures(&body) {
            return Ok(match var(&mut self.budget, &c)? {
                Some(value) if !value.is_empty() => value.to_vec(),
                _ => group(&c, 2).to_vec(),
            });
        }
        Ok(Vec::new())
    }

    /// Upstream `expandvars_sh`: `$((..))` arithmetic and `$(printf %Nd ..)`.
    fn expandvars_sh(&mut self, body: &[u8]) -> Result<Vec<u8>, RecipeError> {
        let body = body.replace("%25", "%");
        if let Some(c) = ARITHMETIC.captures(&body) {
            return Ok(self.arithmetic(group(&c, 1))?.to_string().into_bytes());
        }
        let words = self.unquotesplit(&body)?;
        if words.first().is_some_and(|word| word == "printf")
            && let Some(c) = words
                .get(1)
                .and_then(|format| PRINTF_FORMAT.captures(format))
        {
            let value = words
                .get(2)
                .map_or(0, |arg| numeric(arg).as_iv())
                .to_string();
            let flags = group(&c, 1);
            let width_digits = flags.trim_start_with(|c| c == '0');
            let zero = width_digits.len() != flags.len();
            let width = if width_digits.is_empty() {
                0
            } else {
                std::str::from_utf8(width_digits)
                    .ok()
                    .and_then(|w| w.parse::<usize>().ok())
                    .filter(|&w| w <= MAX_PRINTF_WIDTH)
                    .ok_or(RecipeError::ResourceLimit)?
            };
            self.budget.charge(width)?;
            // A valid shell width can exceed the formatter's argument range.
            let newline = group(&c, 2);
            let mut out = Vec::with_capacity(width.max(value.len()) + newline.len());
            let mut digits = value.as_bytes();
            if zero && digits.starts_with(b"-") {
                out.push(b'-');
                digits = &digits[1..];
            }
            out.resize(
                out.len() + width.saturating_sub(value.len()),
                if zero { b'0' } else { b' ' },
            );
            out.extend_from_slice(digits);
            out.extend_from_slice(newline);
            return Ok(out);
        }
        Ok(Vec::new())
    }

    /// Upstream `expandvars_expr`: integer `+` and `-` only.
    fn arithmetic(&mut self, body: &[u8]) -> Result<Number, RecipeError> {
        let mut rest = b"+".to_vec();
        rest.extend(self.expandvars(body)?);
        let mut rest = rest.as_slice();
        let mut result = Number::Int(0);
        let mut op = None;
        while let Some(&first) = rest.first() {
            if is_space(first) {
                rest = rest.trim_start_with(|c| c.is_ascii() && is_space(c as u8));
                continue;
            }
            let number = if first.is_ascii_digit() {
                let len = rest.iter().take_while(|b| b.is_ascii_digit()).count();
                let number = numeric(&rest[..len]);
                rest = &rest[len..];
                number
            } else if first.is_ascii_alphabetic() || first == b'_' {
                let len = rest
                    .iter()
                    .take_while(|&&b| b.is_ascii_alphabetic() || b == b'_')
                    .count();
                let number = read_var(&mut self.budget, self.vars.get(&rest[..len]))?
                    .map_or(Number::Int(0), numeric);
                rest = &rest[len..];
                number
            } else if first == b'+' || first == b'-' {
                op = Some(first);
                rest = &rest[1..];
                continue;
            } else {
                break;
            };
            result = match op.take() {
                Some(b'+') => result.add(number, false),
                Some(_) => result.add(number, true),
                None => result,
            };
        }
        Ok(result)
    }

    /// Upstream `quote`: expands unless single-quoted, then marks the text as quoted.
    fn quote(&mut self, body: &[u8], quote: u8) -> Result<Vec<u8>, RecipeError> {
        let expanded;
        let body = if quote != b'\'' && body.contains(&b'$') {
            expanded = self.expandvars(body)?;
            &expanded
        } else {
            body
        };
        if body.is_empty() {
            // Upstream emits `%00` so that the empty word survives splitting.
            return Ok(b"%00".to_vec());
        }
        let mut out = Vec::with_capacity(body.len());
        for &byte in body {
            if matches!(byte, b' ' | b'\n' | b'\t' | b'"' | b'\'' | b'$' | b'#') {
                push_percent(&mut out, byte);
            } else {
                out.push(byte);
            }
        }
        self.budget.charge(out.len())?;
        Ok(out)
    }

    /// Upstream `unquotesplit` for a balanced value.
    pub(super) fn unquotesplit(&mut self, input: &[u8]) -> Result<Vec<BString>, RecipeError> {
        Ok(self
            .unquotesplit_with(input, false)?
            .expect("balanced splitting always produces words"))
    }

    /// Upstream `unquotesplit` with `$unbalanced`: `None` asks for another line.
    pub(super) fn unquotesplit_unbalanced(
        &mut self,
        input: &[u8],
    ) -> Result<Option<Vec<BString>>, RecipeError> {
        self.unquotesplit_with(input, true)
    }

    fn unquotesplit_with(
        &mut self,
        input: &[u8],
        unbalanced: bool,
    ) -> Result<Option<Vec<BString>>, RecipeError> {
        self.budget.charge(input.len())?;
        let start = input
            .iter()
            .position(|&b| b != b' ' && b != b'\t')
            .unwrap_or(input.len());
        let mut text = escape_percent(&input[start..]);
        let mut out = Vec::new();
        let mut from = 0;
        while let Some(open) = text[from..]
            .iter()
            .position(|&b| b == b'"' || b == b'\'' || (unbalanced && b == b'#'))
            .map(|offset| from + offset)
        {
            let q = text[open];
            if q == b'#' {
                break;
            }
            let Some(close) = text[open + 1..]
                .iter()
                .position(|&b| b == q)
                .map(|offset| open + 1 + offset)
            else {
                if unbalanced {
                    return Ok(None);
                }
                break;
            };
            let quoted = self.quote(&text[open + 1..close], q)?;
            out.extend_from_slice(&text[from..open]);
            out.extend_from_slice(&quoted);
            from = close + 1;
        }
        // Keep the original buffer if no quotes were replaced.
        if from != 0 {
            out.extend_from_slice(&text[from..]);
            text = out;
        }
        if text.contains(&b'$') {
            text = self.expandvars(&text)?;
        }
        Ok(Some(
            split(&WORD_SEPARATOR, &text)
                .into_iter()
                .map(|word| percent_decode(word, true).into())
                .collect(),
        ))
    }
}

/// Perl `substr` with non-negative decimal offset and length.
pub(super) fn substr(value: &[u8], offset: &[u8], length: Option<&[u8]>) -> Vec<u8> {
    // Offsets too large for `usize` are past the end, where Perl yields undef.
    let parse = |digits: &[u8]| {
        std::str::from_utf8(digits)
            .ok()
            .and_then(|d| d.parse::<usize>().ok())
    };
    let Some(offset) = parse(offset).filter(|&offset| offset <= value.len()) else {
        return Vec::new();
    };
    let rest = &value[offset..];
    let len = length.map_or(rest.len(), |len| parse(len).unwrap_or(usize::MAX));
    rest[..len.min(rest.len())].to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn old_reference(input: &[u8]) -> Option<(Reference<'_>, usize)> {
        let rest = &input[1..];
        let name = rest
            .iter()
            .take_while(|&&b| b.is_ascii_alphanumeric() || b == b'_')
            .count();
        if name > 0 {
            return Some((Reference::Name(&rest[..name]), 1 + name));
        }
        let (open, close) = match rest.first()? {
            b'{' => (b'{', b'}'),
            b'(' => (b'(', b')'),
            _ => return None,
        };
        let mut end = 2;
        while end < rest.len() {
            if rest[end - 1] == b'\n' {
                return None;
            }
            if rest[end] == close && rest.get(end + 1) != Some(&close) {
                let body = &rest[1..end];
                let reference = if open == b'{' {
                    Reference::Braced(&rest[..=end], body)
                } else {
                    Reference::Command(body)
                };
                return Some((reference, end + 2));
            }
            end += 1;
        }
        None
    }

    fn old_unquotesplit_with(
        shell: &mut Shell,
        input: &[u8],
        unbalanced: bool,
    ) -> Result<Option<Vec<BString>>, RecipeError> {
        shell.budget.charge(input.len())?;
        let mut text = escape_percent(input);
        let start = text
            .iter()
            .position(|&b| b != b' ' && b != b'\t')
            .unwrap_or(text.len());
        text.drain(..start);
        let mut from = 0;
        while let Some(open) = text[from..]
            .iter()
            .position(|&b| b == b'"' || b == b'\'' || (unbalanced && b == b'#'))
            .map(|offset| from + offset)
        {
            let q = text[open];
            if q == b'#' {
                break;
            }
            let Some(close) = text[open + 1..]
                .iter()
                .position(|&b| b == q)
                .map(|offset| open + 1 + offset)
            else {
                if unbalanced {
                    return Ok(None);
                }
                break;
            };
            let quoted = shell.quote(&text[open + 1..close], q)?;
            from = open + quoted.len();
            text.splice(open..=close, quoted);
        }
        if text.contains(&b'$') {
            text = shell.expandvars(&text)?;
        }
        Ok(Some(
            split(&WORD_SEPARATOR, &text)
                .into_iter()
                .map(|word| percent_decode(word, true).into())
                .collect(),
        ))
    }

    proptest! {
        #[test]
        fn sequential_references_match_old_scanner(
            input in prop::collection::vec(
                prop_oneof![1 => any::<u8>(), 4 => prop::sample::select(b"$${}()\n0a_")],
                0..=128,
            ),
        ) {
            let mut references = References::new(&input);
            for (index, &byte) in input.iter().enumerate() {
                if byte == b'$' {
                    prop_assert_eq!(
                        references.at(index),
                        old_reference(&input[index..]),
                        "reference at byte {}",
                        index,
                    );
                }
            }
        }

        #[test]
        fn unquotesplit_matches_old_splicing(
            input in prop::collection::vec(
                prop_oneof![1 => any::<u8>(), 4 => prop::sample::select(b"\"'$#% \t\n{}()0a")],
                0..=128,
            ),
        ) {
            let vars = [("a", "x y'$#%"), ("0", "")];
            for unbalanced in [false, true] {
                prop_assert_eq!(
                    shell(&vars).unquotesplit_with(&input, unbalanced),
                    old_unquotesplit_with(&mut shell(&vars), &input, unbalanced),
                    "unbalanced = {}",
                    unbalanced,
                );
            }
        }
    }

    fn shell(vars: &[(&str, &str)]) -> Shell {
        let mut shell = Shell::new(None);
        for (name, value) in vars {
            shell.vars.insert((*name).into(), (*value).into());
        }
        shell
    }

    fn words(shell: &mut Shell, input: &str) -> Vec<String> {
        shell
            .unquotesplit(input.as_bytes())
            .unwrap()
            .into_iter()
            .map(|word| word.to_string())
            .collect()
    }

    #[test]
    fn parameter_operators_follow_upstream() {
        let mut sh = shell(&[
            ("pkgver", "1.2.3_rc4"),
            ("_pyname", "Foo"),
            ("p", "a-b-c"),
            ("empty", ""),
        ]);
        let cases = [
            ("${pkgver:0:3}", "1.2"),
            ("${pkgver:4}", "3_rc4"),
            ("${pkgver:99}", ""),
            ("${pkgver//./_}", "1_2_3_rc4"),
            ("${pkgver/./_}", "1_2.3_rc4"),
            ("${pkgver%%.*}", "1"),
            ("${pkgver%.*}", "1.2"),
            ("${pkgver##*.}", "3_rc4"),
            ("${pkgver#*.}", "2.3_rc4"),
            ("${pkgver%_rc*}", "1.2.3"),
            ("${empty:-fallback}", "fallback"),
            ("${missing:-$pkgver}", "1.2.3_rc4"),
            ("${p//-/}", "abc"),
            ("${missing//a/b}", ""),
            ("$((1 + 2 - 4))", "-1"),
            ("$((x + 1))", "1"),
            ("$(printf %03d 7)", "007"),
            ("$(printf %d 1e20)", "-1"),
            ("$(echo hi)", ""),
            ("${}", "${}"),
        ];
        for (input, expected) in cases {
            assert_eq!(words(&mut sh, input).concat(), expected, "{input}");
        }
    }

    #[test]
    fn printf_pads_large_widths_without_truncating_the_sign() {
        let mut sh = shell(&[]);
        for (format, first, last) in [
            ("printf %01048576d -7", b'-', b"07"),
            ("printf %1048576d -7", b' ', b"-7"),
        ] {
            let out = sh.expandvars_sh(format.as_bytes()).unwrap();
            assert_eq!(out.len(), MAX_PRINTF_WIDTH);
            assert_eq!(out[0], first);
            assert!(out.ends_with(last));
        }
        assert_eq!(
            sh.expandvars_sh(b"printf %1048577d 1"),
            Err(RecipeError::ResourceLimit)
        );
    }

    #[test]
    fn quoting_marks_and_keeps_empty_words() {
        let mut sh = shell(&[("a", "x y")]);
        assert_eq!(words(&mut sh, r#""" b"#), ["", "b"]);
        assert_eq!(words(&mut sh, r#""$a" $a '$a'"#), ["x y", "x", "y", "$a"]);
        assert_eq!(words(&mut sh, "a#b c"), ["a#b", "c"]);
        assert!(sh.unquotesplit_unbalanced(b"\"open").unwrap().is_none());
        assert_eq!(
            sh.unquotesplit_unbalanced(b"x # \"comment").unwrap(),
            Some(vec!["x".into(), "#".into(), "\"comment".into()])
        );
    }

    #[test]
    fn braces_close_at_the_last_of_a_run() {
        let mut sh = shell(&[("a}", "inner"), ("a", "outer")]);
        assert_eq!(words(&mut sh, "${a}}"), ["inner"]);
        assert_eq!(words(&mut sh, "${a} }"), ["outer", "}"]);
    }
}
