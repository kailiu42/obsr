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
static PRINTF_FORMAT: LazyLock<Regex> = LazyLock::new(|| regex(r"\A%([0-9]*)d(\n?)\z"));
static REPLACE_ALL: LazyLock<Regex> = LazyLock::new(|| regex(r"\A([^/#%]+)//(.*)/(.*)\n?\z"));
static REPLACE_FIRST: LazyLock<Regex> = LazyLock::new(|| regex(r"\A([^/#%]+)/(.*)/(.*)\n?\z"));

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

#[derive(Debug, PartialEq, Eq)]
enum ParamOp<'a> {
    SubstrLen {
        offset: &'a [u8],
        length: &'a [u8],
    },
    Substr {
        offset: &'a [u8],
    },
    Replace {
        all: bool,
        pattern: &'a [u8],
        replacement: &'a [u8],
    },
    Suffix {
        long: bool,
        pattern: &'a [u8],
    },
    Prefix {
        long: bool,
        pattern: &'a [u8],
    },
    Default {
        fallback: &'a [u8],
    },
}

impl<'a> ParamOp<'a> {
    fn parse(body: &'a [u8]) -> Option<(&'a [u8], Self)> {
        // Perl's `$` also matches before a final newline.
        let body = body.strip_suffix(b"\n").unwrap_or(body);
        let delimiter = body.find_byteset(b"/#%");
        if delimiter.is_none()
            && let Some((name, last)) = split_decimal(body)
        {
            // The greedy name leaves the last one or two decimal fields.
            return Some(if let Some((name, offset)) = split_decimal(name) {
                (
                    name,
                    Self::SubstrLen {
                        offset,
                        length: last,
                    },
                )
            } else {
                (name, Self::Substr { offset: last })
            });
        }

        if let Some(index) = delimiter.filter(|&index| index != 0) {
            let name = &body[..index];
            let marker = body[index];
            let rest = &body[index + 1..];
            // Unlike the name, captures matched by `.*` cannot contain LF.
            if rest.find_byte(b'\n').is_none() {
                if marker == b'/' {
                    if let Some(slash) = rest.rfind_byte(b'/') {
                        // `//` takes precedence only when another slash follows.
                        let all = slash > 0 && rest.starts_with(b"/");
                        return Some((
                            name,
                            Self::Replace {
                                all,
                                pattern: &rest[usize::from(all)..slash],
                                replacement: &rest[slash + 1..],
                            },
                        ));
                    }
                } else {
                    let long = rest.first() == Some(&marker);
                    let pattern = &rest[usize::from(long)..];
                    let op = if marker == b'%' {
                        Self::Suffix { long, pattern }
                    } else {
                        Self::Prefix { long, pattern }
                    };
                    return Some((name, op));
                }
            }
        }

        // The default operator alone allows `/#%` in its name and uses the
        // first colon, not the last.
        let colon = body.find_byte(b':').filter(|&colon| colon != 0)?;
        let fallback = body[colon + 1..].strip_prefix(b"-")?;
        fallback
            .find_byte(b'\n')
            .is_none()
            .then_some((&body[..colon], Self::Default { fallback }))
    }
}

fn split_decimal(input: &[u8]) -> Option<(&[u8], &[u8])> {
    let colon = input.rfind_byte(b':').filter(|&colon| colon != 0)?;
    let digits = &input[colon + 1..];
    (!digits.is_empty() && digits.iter().all(u8::is_ascii_digit))
        .then_some((&input[..colon], digits))
}

fn arithmetic_body(body: &[u8]) -> Option<&[u8]> {
    let [b'(', inner @ .., b')'] = body else {
        return None;
    };
    inner.find_byte(b'\n').is_none().then_some(inner)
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
            // The expansion already charges for its input and interpolated
            // output, covering a linear scan of the resulting body.
            body = self.expandvars(&body)?;
        } else {
            self.budget.charge(body.len())?;
        }
        let Some((name, op)) = ParamOp::parse(&body) else {
            return Ok(Vec::new());
        };
        let value = read_var(&mut self.budget, self.vars.get(name))?;
        match (op, value) {
            (ParamOp::Default { fallback }, value) => {
                Ok(value.filter(|v| !v.is_empty()).unwrap_or(fallback).to_vec())
            }
            (_, None) => Ok(Vec::new()),
            (ParamOp::SubstrLen { offset, length }, Some(value)) => {
                Ok(substr(value, offset, Some(length)))
            }
            (ParamOp::Substr { offset }, Some(value)) => Ok(substr(value, offset, None)),
            (
                ParamOp::Replace {
                    all,
                    pattern,
                    replacement,
                },
                Some(value),
            ) => {
                if pattern.is_empty() {
                    // Perl reuses the last successful pattern for an empty one:
                    // here the anchored operator pattern that just matched.
                    let operator_pattern = if all { &*REPLACE_ALL } else { &*REPLACE_FIRST };
                    if !operator_pattern.is_match(value) {
                        return Ok(value.to_vec());
                    }
                    let newline: &[u8] = if value.ends_with(b"\n") { b"\n" } else { b"" };
                    self.budget.charge(replacement.len() + newline.len())?;
                    return Ok([replacement, newline].concat());
                }
                let re = self
                    .globs
                    .get(&mut self.budget, pattern, false, "", "", value.len())?;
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
                Ok(out)
            }
            (ParamOp::Suffix { long, pattern }, Some(value)) => {
                // `s/$re$//` for long matches, `s/(.*)$re$/$1/` with a lazy
                // glob for short ones. In both cases keep any final newline.
                let prefix = if long { "" } else { "(.*)" };
                let re = self.globs.get(
                    &mut self.budget,
                    pattern,
                    !long,
                    prefix,
                    r"(\n?)\z",
                    value.len(),
                )?;
                Ok(match re.captures(value) {
                    Some(m) => {
                        let whole = m.get(0).expect("group 0 always participates");
                        let (keep, newline_group) = if long {
                            (whole.start(), 1)
                        } else {
                            (m.get(1).map_or(whole.start(), |g| g.end()), 2)
                        };
                        let end = whole.end() - group(&m, newline_group).len();
                        [&value[..keep], &value[end..]].concat()
                    }
                    None => value.to_vec(),
                })
            }
            (ParamOp::Prefix { long, pattern }, Some(value)) => {
                let re =
                    self.globs
                        .get(&mut self.budget, pattern, !long, r"\A", "", value.len())?;
                Ok(match re.find(value) {
                    Some(m) => value[m.end()..].to_vec(),
                    None => value.to_vec(),
                })
            }
        }
    }

    /// Upstream `expandvars_sh`: `$((..))` arithmetic and `$(printf %Nd ..)`.
    fn expandvars_sh(&mut self, body: &[u8]) -> Result<Vec<u8>, RecipeError> {
        let body = body.replace("%25", "%");
        if let Some(inner) = arithmetic_body(&body) {
            return Ok(self.arithmetic(inner)?.to_string().into_bytes());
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

    fn old_param_op(body: &[u8]) -> Option<(&[u8], ParamOp<'_>)> {
        static OLD_SUBSTRING_LENGTH: LazyLock<Regex> =
            LazyLock::new(|| regex(r"\A([^/#%]+):(\d+):(\d+)\n?\z"));
        static OLD_SUBSTRING: LazyLock<Regex> = LazyLock::new(|| regex(r"\A([^/#%]+):(\d+)\n?\z"));
        static OLD_SUFFIX_LONG: LazyLock<Regex> =
            LazyLock::new(|| regex(r"\A([^/#%]+)%%(.*)\n?\z"));
        static OLD_SUFFIX_SHORT: LazyLock<Regex> =
            LazyLock::new(|| regex(r"\A([^/#%]+)%(.*)\n?\z"));
        static OLD_PREFIX_LONG: LazyLock<Regex> =
            LazyLock::new(|| regex(r"\A([^/#%]+)##(.*)\n?\z"));
        static OLD_PREFIX_SHORT: LazyLock<Regex> =
            LazyLock::new(|| regex(r"\A([^/#%]+)#(.*)\n?\z"));
        static OLD_DEFAULT: LazyLock<Regex> = LazyLock::new(|| regex(r"\A([^:]+):-(.*)\n?\z"));

        if let Some(c) = OLD_SUBSTRING_LENGTH.captures(body) {
            return Some((
                group(&c, 1),
                ParamOp::SubstrLen {
                    offset: group(&c, 2),
                    length: group(&c, 3),
                },
            ));
        }
        if let Some(c) = OLD_SUBSTRING.captures(body) {
            return Some((
                group(&c, 1),
                ParamOp::Substr {
                    offset: group(&c, 2),
                },
            ));
        }
        for (re, all) in [(&*REPLACE_ALL, true), (&*REPLACE_FIRST, false)] {
            if let Some(c) = re.captures(body) {
                return Some((
                    group(&c, 1),
                    ParamOp::Replace {
                        all,
                        pattern: group(&c, 2),
                        replacement: group(&c, 3),
                    },
                ));
            }
        }
        for (re, long, suffix) in [
            (&*OLD_SUFFIX_LONG, true, true),
            (&*OLD_SUFFIX_SHORT, false, true),
            (&*OLD_PREFIX_LONG, true, false),
            (&*OLD_PREFIX_SHORT, false, false),
        ] {
            if let Some(c) = re.captures(body) {
                let pattern = group(&c, 2);
                let op = if suffix {
                    ParamOp::Suffix { long, pattern }
                } else {
                    ParamOp::Prefix { long, pattern }
                };
                return Some((group(&c, 1), op));
            }
        }
        let c = OLD_DEFAULT.captures(body)?;
        Some((
            group(&c, 1),
            ParamOp::Default {
                fallback: group(&c, 2),
            },
        ))
    }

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

    const PARAM_NAMES: &[&[u8]] = &[b"a", b"", b"a:123", b"a\nb", b"/a", b":-a"];

    proptest! {
        #[test]
        fn param_op_matches_old_regex_dispatch(
            input in prop::collection::vec(
                prop_oneof![1 => any::<u8>(), 4 => prop::sample::select(b"/#%:-\n0123456789a")],
                0..=64,
            ),
            name in prop::sample::select(PARAM_NAMES),
            trailing_newline in any::<bool>(),
        ) {
            prop_assert_eq!(
                ParamOp::parse(&input),
                old_param_op(&input),
                "body {:?}",
                input,
            );
            let ending: &[u8] = if trailing_newline { b"\n" } else { b"" };
            let arg = input.as_slice();
            let bodies: &[[&[u8]; 5]] = &[
                [name, b":1:2", b"", b"", ending],
                [name, b":2", b"", b"", ending],
                [name, b"//", arg, b"/", ending],
                [name, b"//", arg, b"", ending],
                [name, b"/", arg, b"/", ending],
                [name, b"%%", arg, b"", ending],
                [name, b"%", arg, b"", ending],
                [name, b"##", arg, b"", ending],
                [name, b"#", arg, b"", ending],
                [name, b":-", arg, b"", ending],
            ];
            for parts in bodies {
                let body = parts.concat();
                prop_assert_eq!(ParamOp::parse(&body), old_param_op(&body), "body {:?}", body);
            }
        }

        #[test]
        fn arithmetic_body_matches_old_regex(
            input in prop::collection::vec(
                prop_oneof![1 => any::<u8>(), 4 => prop::sample::select(b"()\n\r+-0123456789a")],
                0..=64,
            ),
        ) {
            static OLD_ARITHMETIC: LazyLock<Regex> = LazyLock::new(|| regex(r"\A\((.*)\)\z"));

            let inner = input.as_slice();
            let enclosed = [&b"("[..], inner, b")"].concat();
            let trailing_lf = [&b"("[..], inner, b")\n"].concat();
            for body in [inner, &enclosed, &trailing_lf] {
                let want = OLD_ARITHMETIC.captures(body).map(|c| group(&c, 1));
                prop_assert_eq!(arithmetic_body(body), want, "body {:?}", body);
            }
        }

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
    fn long_replacement_of_unset_variable_charges_linear_work() {
        let replacement = "a".repeat(100_000);
        let literal = format!("x//?/{replacement}");
        let mut sh = shell(&[]);
        assert_eq!(sh.expandvars_cplx(literal.as_bytes()), Ok(Vec::new()));
        assert_eq!(sh.budget.bytes_used(), literal.len());

        let expanded = b"x//?/$replacement";
        let mut sh = shell(&[("replacement", &replacement)]);
        assert_eq!(sh.expandvars_cplx(expanded), Ok(Vec::new()));
        // The nested expansion charges its input, the variable read, and the
        // interpolated value; dispatch needs no second charge for that output.
        assert_eq!(
            sh.budget.bytes_used(),
            expanded.len() + 2 * replacement.len()
        );
    }

    #[test]
    fn empty_pattern_charges_output_when_the_operator_pattern_matches() {
        let expected = b"replacement\n";
        for (body, value) in [
            ("var//replacement", "x//y\n"),
            ("var///replacement", "x///y\n"),
        ] {
            let mut sh = shell(&[("var", value)]);
            let total = body.len() + value.len() + expected.len();
            sh.budget.bytes = total - 1;
            assert_eq!(
                sh.expandvars_cplx(body.as_bytes()),
                Err(RecipeError::ResourceLimit),
                "{body}",
            );
            sh.budget.bytes = total;
            assert_eq!(
                sh.expandvars_cplx(body.as_bytes()),
                Ok(expected.to_vec()),
                "{body}",
            );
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
