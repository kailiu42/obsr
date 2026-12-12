//! Shell glob patterns, translated as upstream `glob2re` does.
//!
//! Upstream quotes the glob with `\Q..\E`, unescapes `-`, `*`, and `?`, and
//! turns `\[..\]` without nested brackets back into a character class. The
//! resulting Perl regex is then interpolated into a match or substitution.
//! This module reproduces that text and compiles it with the `regex` crate,
//! whose leftmost-first semantics match Perl's for this backreference-free
//! subset. Patterns Perl rejects at compile time are reported as
//! [`RecipeError::Malformed`], where upstream dies.

use std::fmt::Write as _;

use crate::recipe::RecipeError;

/// One unit of the quoted glob text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Unit {
    /// A `\w` byte, left unquoted by `quotemeta`.
    Word(u8),
    /// Any other byte, preceded by a backslash.
    Escaped(u8),
    /// Regex text restored from a glob metacharacter.
    Raw(&'static str),
    /// Start of a restored `[..]` class.
    Open,
    /// End of a restored `[..]` class.
    Close,
}

/// Returns the Perl regex text upstream `glob2re` builds for `glob`.
fn perl_pattern(glob: &[u8], lazy: bool) -> Vec<u8> {
    let units: Vec<Unit> = glob
        .iter()
        .map(|&byte| match byte {
            b'-' => Unit::Raw("-"),
            b'*' if lazy => Unit::Raw(".*?"),
            b'*' => Unit::Raw(".*"),
            b'?' => Unit::Raw("."),
            _ if byte.is_ascii_alphanumeric() || byte == b'_' => Unit::Word(byte),
            _ => Unit::Escaped(byte),
        })
        .collect();
    // `s/\\\[([^\[\]]*?)\\\]/[$1]/g`: an escaped `[` closes at the first
    // escaped `]`, provided no other escaped `[` comes first.
    let mut restored = Vec::with_capacity(units.len());
    let mut index = 0;
    while index < units.len() {
        if units[index] == Unit::Escaped(b'[')
            && let Some(offset) = units[index + 1..]
                .iter()
                .position(|unit| matches!(unit, Unit::Escaped(b'[' | b']')))
            && units[index + 1 + offset] == Unit::Escaped(b']')
        {
            let close = index + 1 + offset;
            restored.push(Unit::Open);
            restored.extend_from_slice(&units[index + 1..close]);
            restored.push(Unit::Close);
            index = close + 1;
        } else {
            restored.push(units[index]);
            index += 1;
        }
    }
    let mut text = Vec::with_capacity(restored.len() * 2);
    for unit in restored {
        match unit {
            Unit::Word(byte) => text.push(byte),
            Unit::Escaped(byte) => text.extend_from_slice(&[b'\\', byte]),
            Unit::Raw(raw) => text.extend_from_slice(raw.as_bytes()),
            Unit::Open => text.push(b'['),
            Unit::Close => text.push(b']'),
        }
    }
    text
}

/// Translates a glob into `regex` crate syntax with Perl's meaning.
pub(super) fn translate(glob: &[u8], lazy: bool) -> Result<String, RecipeError> {
    let text = perl_pattern(glob, lazy);
    let mut out = String::with_capacity(text.len() * 4);
    let mut index = 0;
    while index < text.len() {
        match text[index] {
            b'\\' => {
                literal(&mut out, text[index + 1]);
                index += 2;
            }
            byte @ (b'.' | b'*' | b'?') => {
                out.push(byte as char);
                index += 1;
            }
            b'[' => index = class(&text, index + 1, &mut out)?,
            byte => {
                literal(&mut out, byte);
                index += 1;
            }
        }
    }
    Ok(out)
}

/// Translates a Perl bracketed class starting after `[`; returns the index after `]`.
fn class(text: &[u8], mut index: usize, out: &mut String) -> Result<usize, RecipeError> {
    const UNMATCHED: RecipeError = RecipeError::Malformed("unmatched [ in glob pattern");
    out.push('[');
    let mut first = true;
    loop {
        let &byte = text.get(index).ok_or(UNMATCHED)?;
        if byte == b']' && !first {
            out.push(']');
            return Ok(index + 1);
        }
        first = false;
        let (low, next) = class_atom(text, index)?;
        index = next;
        if text.get(index) == Some(&b'-') && text.get(index + 1).is_some_and(|&b| b != b']') {
            let (high, next) = class_atom(text, index + 1)?;
            if low > high {
                return Err(RecipeError::Malformed("invalid range in glob pattern"));
            }
            index = next;
            literal(out, low);
            out.push('-');
            literal(out, high);
        } else {
            literal(out, low);
        }
    }
}

fn class_atom(text: &[u8], index: usize) -> Result<(u8, usize), RecipeError> {
    match text[index] {
        b'\\' => Ok((text[index + 1], index + 2)),
        // Perl reserves `[.`, `[=`, and `[:` inside a class for POSIX syntax.
        b'[' if matches!(text.get(index + 1), Some(b'.' | b'=' | b':')) => {
            Err(RecipeError::Malformed("POSIX class syntax in glob pattern"))
        }
        byte => Ok((byte, index + 1)),
    }
}

fn literal(out: &mut String, byte: u8) {
    write!(out, "\\x{byte:02X}").expect("writing to a String cannot fail");
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn translation_bounds_expansion(
            glob in prop::collection::vec(prop_oneof![any::<u8>(), prop::sample::select(b"[]-?*")], 0..=64),
            lazy in any::<bool>(),
        ) {
            if let Ok(pattern) = translate(&glob, lazy) {
                // A lazy `*` inside a class becomes three hex-escaped bytes.
                prop_assert!(pattern.len() <= 12 * glob.len());
                prop_assert!(pattern.is_ascii());
            }
        }
    }

    fn perl(glob: &str, lazy: bool) -> String {
        String::from_utf8(perl_pattern(glob.as_bytes(), lazy)).unwrap()
    }

    #[test]
    fn perl_text_matches_upstream_glob2re() {
        assert_eq!(perl("a*b?", false), r"a.*b.");
        assert_eq!(perl("a*", true), r"a.*?");
        assert_eq!(perl("[a-z]x", false), r"[a-z]x");
        assert_eq!(perl("[!a]", false), r"[\!a]");
        assert_eq!(perl("[[a]", false), r"\[[a]");
        assert_eq!(perl("[][a]", false), r"[][a]");
        assert_eq!(perl("a.b", false), r"a\.b");
        assert_eq!(perl("x[", false), r"x\[");
    }

    #[test]
    fn invalid_perl_classes_are_rejected() {
        assert!(translate(b"[]", false).is_err());
        assert!(translate(b"[z-a]", false).is_err());
        assert!(translate(b"[][a]", false).is_ok());
        assert!(translate(b"[a-]", false).is_ok());
    }
}
