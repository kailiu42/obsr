use std::{borrow::Cow, sync::LazyLock};

use bstr::BString;
use regex::bytes::{Captures, Regex};

use crate::{
    deps,
    macros::MacroTable,
    perl::{is_space, split_ws},
};

use super::{macro_value, regex, trim_end, trim_start};

static BUILD: LazyLock<Regex> = LazyLock::new(|| {
    regex(concat!(
        r"(?-u)([^\x09-\x0d ,]+)([\x09-\x0d ]+[<=>]+[\x09-\x0d ]+[^\x09-\x0d ,]+)?",
        r"([\x09-\x0d ]+\[[^\]]+\])?[\x09-\x0d ,]*",
    ))
});
static PREREQ: LazyLock<Regex> = LazyLock::new(|| {
    regex(concat!(
        r"(?-u)([^\x09-\x0d \[,]+)([\x09-\x0d ]+[<=>]+[\x09-\x0d ]+[^\x09-\x0d \[,]+)?",
        r"([\x09-\x0d ]+\[[^\]]+\])?[\x09-\x0d ,]*",
    ))
});

pub(super) fn build(
    arg: &[u8],
    macros: &MacroTable,
    prefix: Option<u8>,
    output: &mut Vec<BString>,
) -> usize {
    let arch = macro_value(macros, b"_target_cpu", b"");
    let project = macro_value(macros, b"_target_project", b"");
    let mut legacy = 0;
    visit(arg, &BUILD, |dep| {
        if dep
            .qualifier
            .is_some_and(|qualifier| !keep(qualifier, arch, project))
        {
            return;
        }
        if dep.version.is_empty()
            && matches!(dep.name.as_ref(), b"glibc" | b"rpm" | b"gcc" | b"bash")
        {
            legacy += 1;
        }
        output.push(dep.render(prefix));
    });
    legacy
}

pub(super) fn prerequisites(arg: &[u8], mut output: impl FnMut(Cow<'_, [u8]>)) {
    visit(arg, &PREREQ, |dep| output(dep.name));
}

pub(super) struct Dependency<'input> {
    pub(super) name: Cow<'input, [u8]>,
    pub(super) version: &'input [u8],
    pub(super) qualifier: Option<&'input [u8]>,
}

impl<'input> Dependency<'input> {
    fn capture(captures: &Captures<'input>) -> Self {
        Self {
            name: Cow::Borrowed(
                captures
                    .get(1)
                    .expect("dependency pattern captures a name")
                    .as_bytes(),
            ),
            version: captures.get(2).map_or(b"", |matched| matched.as_bytes()),
            qualifier: captures.get(3).map(|matched| matched.as_bytes()),
        }
    }

    pub(super) fn render(self, prefix: Option<u8>) -> BString {
        if prefix.is_none() && self.version.is_empty() {
            return self.name.into_owned().into();
        }
        let mut result = Vec::with_capacity(
            self.name.len() + self.version.len() + usize::from(prefix.is_some()),
        );
        if let Some(prefix) = prefix {
            result.push(prefix);
        }
        result.extend_from_slice(&self.name);
        let start = result.len();
        result.extend_from_slice(self.version);
        if let Some(pos) = self
            .version
            .windows(2)
            .position(|pair| matches!(pair, b"=>" | b"=<"))
        {
            result.swap(start + pos, start + pos + 1);
        }
        result.into()
    }
}

fn visit(input: &[u8], simple: &Regex, mut emit: impl FnMut(Dependency<'_>)) {
    let rich = input.starts_with(b"(")
        || input
            .windows(2)
            .any(|pair| separator(pair[0]) && pair[1] == b'(');
    if !rich {
        for captures in simple.captures_iter(input) {
            emit(Dependency::capture(&captures));
        }
        return;
    }
    let tail = plain_until_rich(trim_separators(input), &mut emit);
    if tail.is_empty() {
        return;
    }
    // After the first rich dependency upstream rejoins all remaining
    // whitespace-separated tokens, including version and qualifier tokens.
    let normalized = normalize_spaces(tail);
    let mut tail = normalized.as_ref();
    while let Some(rich) = deps::shift_rich(&mut split_ws(tail)) {
        let next = trim_start(&tail[rich.len()..]);
        emit(Dependency {
            name: Cow::Owned(rich.into()),
            version: b"",
            qualifier: None,
        });
        tail = plain_until_rich(next, &mut emit);
    }
}

fn plain_until_rich<'input>(
    mut input: &'input [u8],
    emit: &mut impl FnMut(Dependency<'_>),
) -> &'input [u8] {
    while !input.starts_with(b"(") {
        let Some(captures) = BUILD.captures(input) else {
            return b"";
        };
        emit(Dependency::capture(&captures));
        input = &input[captures.get(0).expect("a capture has a full match").end()..];
    }
    input
}

/// Joins words with single spaces; the input must not begin with whitespace.
pub(super) fn normalize_spaces(bytes: &[u8]) -> Cow<'_, [u8]> {
    let bytes = trim_end(bytes);
    if !bytes.iter().any(|&b| b != b' ' && is_space(b))
        && !bytes.windows(2).any(|pair| pair == b"  ")
    {
        return Cow::Borrowed(bytes);
    }
    let mut result = Vec::with_capacity(bytes.len());
    for word in split_ws(bytes) {
        if !result.is_empty() {
            result.push(b' ');
        }
        result.extend_from_slice(word);
    }
    Cow::Owned(result)
}

fn trim_separators(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|&b| !separator(b))
        .unwrap_or(bytes.len());
    &bytes[start..]
}

fn separator(b: u8) -> bool {
    b == b',' || is_space(b)
}

pub(super) fn keep(qualifier: &[u8], arch: &[u8], project: &[u8]) -> bool {
    let qualifier = trim_start(qualifier);
    let terms = &qualifier[1..qualifier.len() - 1];
    let end = terms
        .iter()
        .rposition(|&b| !separator(b))
        .map_or(0, |i| i + 1);
    if end == 0 {
        return false;
    }
    let mut negated = false;
    let mut keep = None;
    for term in terms[..end].split(|&b| separator(b)) {
        let term = if let Some(term) = term.strip_prefix(b"!") {
            // Once negated, later terms are also negated, even without `!`.
            negated = true;
            term
        } else {
            term
        };
        if !negated {
            keep.get_or_insert(true);
        }
        if term == arch || term == project {
            if negated {
                return true;
            }
            keep = Some(false);
        }
    }
    keep.unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use proptest::{prelude::*, sample::select};

    use super::{normalize_spaces, split_ws, trim_start};

    proptest! {
        /// U3: the rich-dependency tail joins its Perl whitespace-separated words.
        #[test]
        fn normalize_spaces_joins_words(input in prop::collection::vec(
            prop_oneof![3 => any::<u8>(), 1 => select(b"\t\n\x0b\x0c\r ".as_slice())],
            0..=128,
        )) {
            let input = trim_start(&input);
            let words: Vec<_> = split_ws(input).collect();
            let expected = words.join(&b' ');
            let normalized = normalize_spaces(input);
            prop_assert_eq!(normalized.as_ref(), expected.as_slice());
        }
    }
}
