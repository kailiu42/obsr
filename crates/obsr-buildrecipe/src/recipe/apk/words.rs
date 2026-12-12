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
        text::{escape_percent, percent_decode, push_percent, regex, split},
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

fn group<'h>(captures: &Captures<'h>, index: usize) -> &'h [u8] {
    captures.get(index).map_or(&b""[..], |m| m.as_bytes())
}

/// The variable form at a `$`, as matched by upstream's expansion regex.
pub(super) enum Reference<'a> {
    /// `$name`.
    Name(&'a [u8]),
    /// `${..}`: the whole braced text and its contents.
    Braced(&'a [u8], &'a [u8]),
    /// `$(..)`: the contents.
    Command(&'a [u8]),
}

/// Matches `\$([a-zA-Z0-9_]+|\{(.+?)\}(?!\})|\((.+?)\)(?!\)))` at `input[0] == '$'`.
pub(super) fn reference(input: &[u8]) -> Option<(Reference<'_>, usize)> {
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
    debug_assert_eq!(rest[0], open);
    // Lazy `.+?`: the shortest non-empty, newline-free body whose closing
    // delimiter is not followed by another one.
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
        let mut index = 0;
        while index < input.len() {
            if input[index] != b'$' {
                out.push(input[index]);
                index += 1;
                continue;
            }
            let Some((reference, len)) = reference(&input[index..]) else {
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
        match self.vars.get(name) {
            Some(value) => Ok(value.to_vec()),
            None => self.expandvars_cplx(name),
        }
    }

    /// Upstream `expandvars_cplx`: `${..}` forms with operators.
    fn expandvars_cplx(&mut self, body: &[u8]) -> Result<Vec<u8>, RecipeError> {
        let mut body = percent_decode(body, true);
        if let Some(value) = self.vars.get(body.as_slice()) {
            return Ok(value.to_vec());
        }
        if body.contains(&b'$') {
            body = self.expandvars(&body)?;
        }
        let var = |shell: &Self, captures: &Captures<'_>| {
            shell.vars.get(group(captures, 1)).map(|v| v.to_vec())
        };
        if let Some(c) = SUBSTRING_LENGTH.captures(&body) {
            let Some(value) = var(self, &c) else {
                return Ok(Vec::new());
            };
            return Ok(substr(&value, group(&c, 2), Some(group(&c, 3))));
        }
        if let Some(c) = SUBSTRING.captures(&body) {
            let Some(value) = var(self, &c) else {
                return Ok(Vec::new());
            };
            return Ok(substr(&value, group(&c, 2), None));
        }
        for (pattern, all) in [(&*REPLACE_ALL, true), (&*REPLACE_FIRST, false)] {
            if let Some(c) = pattern.captures(&body) {
                let Some(value) = var(self, &c) else {
                    return Ok(Vec::new());
                };
                let replacement = group(&c, 3);
                if group(&c, 2).is_empty() {
                    // Perl reuses the last successful pattern for an empty one:
                    // here the anchored operator pattern that just matched.
                    return Ok(match pattern.find(&value) {
                        Some(_) => {
                            let mut out = replacement.to_vec();
                            if value.ends_with(b"\n") {
                                out.push(b'\n');
                            }
                            out
                        }
                        None => value,
                    });
                }
                let re = self.glob(group(&c, 2), false, "", "")?;
                return Ok(if all {
                    re.replace_all(&value, regex::bytes::NoExpand(replacement))
                        .into_owned()
                } else {
                    re.replace(&value, regex::bytes::NoExpand(replacement))
                        .into_owned()
                });
            }
        }
        if let Some(c) = SUFFIX_LONG.captures(&body) {
            let Some(value) = var(self, &c) else {
                return Ok(Vec::new());
            };
            // `s/$re$//`, where `$` may also match before a final newline.
            let re = self.glob(group(&c, 2), false, "", r"(\n?)\z")?;
            return Ok(match re.captures(&value) {
                Some(m) => {
                    let whole = m.get(0).expect("group 0 always participates");
                    let end = whole.end() - group(&m, 1).len();
                    [&value[..whole.start()], &value[end..]].concat()
                }
                None => value,
            });
        }
        if let Some(c) = SUFFIX_SHORT.captures(&body) {
            let Some(value) = var(self, &c) else {
                return Ok(Vec::new());
            };
            // `s/(.*)$re$/$1/` with a lazy glob.
            let re = self.glob(group(&c, 2), true, "(.*)", r"(\n?)\z")?;
            return Ok(match re.captures(&value) {
                Some(m) => {
                    let whole = m.get(0).expect("group 0 always participates");
                    let keep = m.get(1).map_or(whole.start(), |g| g.end());
                    let end = whole.end() - group(&m, 2).len();
                    [&value[..keep], &value[end..]].concat()
                }
                None => value,
            });
        }
        for (pattern, lazy) in [(&*PREFIX_LONG, false), (&*PREFIX_SHORT, true)] {
            if let Some(c) = pattern.captures(&body) {
                let Some(value) = var(self, &c) else {
                    return Ok(Vec::new());
                };
                let re = self.glob(group(&c, 2), lazy, r"\A", "")?;
                return Ok(match re.find(&value) {
                    Some(m) => value[m.end()..].to_vec(),
                    None => value,
                });
            }
        }
        if let Some(c) = DEFAULT.captures(&body) {
            return Ok(match var(self, &c) {
                Some(value) if !value.is_empty() => value,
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
            let mut out = if zero {
                match value.strip_prefix('-') {
                    Some(digits) => format!("-{digits:0>pad$}", pad = width.saturating_sub(1)),
                    None => format!("{value:0>width$}"),
                }
            } else {
                format!("{value:>width$}")
            }
            .into_bytes();
            out.extend_from_slice(group(&c, 2));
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
                let number = self
                    .vars
                    .get(&rest[..len])
                    .map_or(Number::Int(0), |value| numeric(value));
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
            let quoted = self.quote(&text[open + 1..close], q)?;
            // Quoted text has no quote characters left, so scanning resumes after it.
            from = open + quoted.len();
            text.splice(open..=close, quoted);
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
