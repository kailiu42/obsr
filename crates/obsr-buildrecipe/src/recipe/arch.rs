//! Arch Linux `PKGBUILD` parsing, ported from `Build::Arch::parse`.
//!
//! Like upstream, this reads the leading run of variable assignments and simple
//! `if`/`elif`/`else`/`fi` blocks without executing any shell code.

use std::{
    collections::{BTreeSet, HashMap},
    sync::LazyLock,
};

use bstr::{BString, ByteSlice};
use regex::bytes::{Captures, Regex};

use super::{
    RecipeError, RecipeInfo, RecipeUsage, RemoteAsset,
    ifs::IfStack,
    text::{
        Budget, check_size, escape_percent, percent_decode, push_percent, regex, split, take_line,
    },
};
use crate::prjconf::{BuildConfig, get_target_arch_os};

static BLANK: LazyLock<Regex> = LazyLock::new(|| regex(r"\A\s*\z"));
static COMMENT: LazyLock<Regex> = LazyLock::new(|| regex(r"\A\s*#"));
static CONDITION: LazyLock<Regex> = LazyLock::new(|| {
    regex(r"\A(el)?if\s+(?:(?:test|\[)\s+(-n|-z)\s+)?(.*?)\s*\]?\s*;\s*then\s*\z")
});
static FI: LazyLock<Regex> = LazyLock::new(|| regex(r"\Afi\s*\z"));
static ELSE: LazyLock<Regex> = LazyLock::new(|| regex(r"\Aelse\s*\z"));
static ASSIGNMENT: LazyLock<Regex> = LazyLock::new(|| regex(r"\A([a-zA-Z0-9_]*)(\+?)=(\(?)"));
static ARRAY_END: LazyLock<Regex> = LazyLock::new(|| regex(r"(?s)\)\s*(?:#.*)?\z"));
static VARIABLE: LazyLock<Regex> = LazyLock::new(|| regex(r"\$([a-zA-Z0-9_]+|\{([^}]+)\})"));
static WORD_SEPARATOR: LazyLock<Regex> = LazyLock::new(|| regex(r"[ \t]+"));
static SIGNATURE_PAIR: LazyLock<Regex> = LazyLock::new(|| regex(r"(.*)\{,\.sig\}\n?\z"));
static REMOTE_URL: LazyLock<Regex> = LazyLock::new(|| regex(r"(?s)\Ahttps?://.*/[^./][^/]+\n?\z"));

type Vars = HashMap<BString, Vec<BString>>;

/// Parses the variables of a `PKGBUILD`.
///
/// # Errors
///
/// Returns [`RecipeError::Malformed`] where upstream dies (an `elif` without
/// `if`) and [`RecipeError::ResourceLimit`] when expansion grows too large.
pub fn parse(config: &BuildConfig, input: &[u8]) -> Result<RecipeInfo, RecipeError> {
    parse_measured(config, input).0
}

/// Parses a `PKGBUILD` and returns resource usage even if parsing fails.
pub fn parse_measured(
    config: &BuildConfig,
    input: &[u8],
) -> (Result<RecipeInfo, RecipeError>, RecipeUsage) {
    let mut budget = Budget::new();
    let result = check_size(input).and_then(|()| parse_variables(config, input, &mut budget));
    (
        result,
        RecipeUsage {
            input_bytes: input.len(),
            expansion_bytes: budget.bytes_used(),
            max_depth: budget.max_depth(),
            ..RecipeUsage::default()
        },
    )
}

fn parse_variables(
    config: &BuildConfig,
    input: &[u8],
    budget: &mut Budget,
) -> Result<RecipeInfo, RecipeError> {
    let mut vars = Vars::new();
    let mut ifs = IfStack::default();
    let mut remaining = input;
    while let Some(line) = take_line(&mut remaining, budget)? {
        if BLANK.is_match(line) || COMMENT.is_match(line) {
            continue;
        }
        let line = &line[line
            .iter()
            .position(|&b| !crate::perl::is_space(b))
            .unwrap_or(line.len())..];
        if let Some(captures) = CONDITION.captures(line) {
            if captures.get(1).is_some() && !ifs.elif()? {
                continue;
            }
            let empty_test = captures.get(2).is_some_and(|flag| flag.as_bytes() == b"-z");
            let words = unquotesplit(group(&captures, 3), &vars, budget)?;
            let empty = words.iter().all(|word| word.is_empty());
            ifs.push(empty == empty_test);
            continue;
        }
        if !ifs.is_empty() {
            if FI.is_match(line) {
                ifs.pop();
                continue;
            }
            if ELSE.is_match(line) {
                ifs.otherwise();
                continue;
            }
            if !ifs.is_active() {
                continue;
            }
        }
        let Some(captures) = ASSIGNMENT.captures(line) else {
            break;
        };
        let name = BString::from(group(&captures, 1));
        let append = !group(&captures, 2).is_empty();
        // take_line excludes LF, so the old `(.*?)\z` capture was always
        // the entire suffix. Avoid walking a multi-MiB value in captures.
        let first = &line[group(&captures, 0).len()..];
        let array;
        let value = if group(&captures, 3).is_empty() {
            first
        } else {
            array = read_array_value(first, &mut remaining, budget)?;
            &array
        };
        let words = unquotesplit(value, &vars, budget)?;
        if append {
            vars.entry(name).or_default().extend(words);
        } else {
            vars.insert(name, words);
        }
    }
    Ok(result(config, &vars))
}

fn read_array_value(
    first: &[u8],
    remaining: &mut &[u8],
    budget: &mut Budget,
) -> Result<Vec<u8>, RecipeError> {
    if let Some(end) = ARRAY_END.find(first) {
        return Ok(first[..end.start()].to_vec());
    }
    let mut value = first.to_vec();
    while let Some(line) = take_line(remaining, budget)? {
        value.push(b' ');
        // A ')' followed only by whitespace or a comment in an earlier
        // line would already have matched before we appended this line.
        if let Some(end) = ARRAY_END.find(line) {
            value.extend_from_slice(&line[..end.start()]);
            break;
        }
        value.extend_from_slice(line);
    }
    Ok(value)
}

fn group<'h>(captures: &Captures<'h>, index: usize) -> &'h [u8] {
    captures.get(index).map_or(&b""[..], |m| m.as_bytes())
}

fn result(config: &BuildConfig, vars: &Vars) -> RecipeInfo {
    let list = |name: &[u8]| vars.get(name).map_or(&[][..], Vec::as_slice);
    let mut info = RecipeInfo {
        name: vars.get(&b"pkgname"[..]).and_then(|v| v.first().cloned()),
        version: vars.get(&b"pkgver"[..]).and_then(|v| v.first().cloned()),
        ..RecipeInfo::default()
    };
    for name in ["makedepends", "checkdepends", "depends"] {
        info.deps.extend_from_slice(list(name.as_bytes()));
    }
    let (arch, _) = get_target_arch_os(config);
    let arch: &[u8] = match arch {
        Some(b"i386" | b"i486" | b"i586") => b"i686",
        Some(arch) => arch,
        None => b"",
    };
    for name in ["makedepends", "checkdepends", "depends"] {
        info.deps
            .extend_from_slice(list(&[name.as_bytes(), b"_", arch].concat()));
    }
    for suffix in ["", "_i686", "_x86_64"] {
        let name = BString::from(format!("source{suffix}"));
        if let Some(sources) = vars.get(&name) {
            info.source_lists.insert(name, sources.clone());
        }
    }
    for suffix in [&b""[..], &[b"_", arch].concat()] {
        if !list(&[b"source", suffix].concat()).is_empty() {
            info.remote_assets.extend(assets(vars, suffix));
        }
    }
    let arches: BTreeSet<&[u8]> = list(b"arch").iter().map(|arch| arch.as_slice()).collect();
    if !arches.is_empty() && !arches.contains(&b"any"[..]) {
        let mut arches = arches;
        const X86: [&[u8]; 4] = [b"i386", b"i486", b"i586", b"i686"];
        if X86.iter().any(|arch| arches.contains(arch)) {
            arches.extend(X86);
        }
        info.exclarch = Some(arches.into_iter().map(BString::from).collect());
    }
    info
}

/// Pairs sources with checksums, as upstream `get_assets` does.
fn assets(vars: &Vars, suffix: &[u8]) -> Vec<RemoteAsset> {
    let mut digests = Vec::new();
    for kind in ["sha512", "sha256", "sha1", "md5"] {
        let name = [kind.as_bytes(), b"sums", suffix].concat();
        digests = vars.get(name.as_slice()).map_or_else(Vec::new, |sums| {
            sums.iter()
                .map(|sum| {
                    if sum == "SKIP" {
                        sum.clone()
                    } else {
                        BString::from([kind.as_bytes(), b":", sum].concat())
                    }
                })
                .collect()
        });
        if !digests.is_empty() {
            break;
        }
    }
    let mut sources: Vec<BString> = Vec::new();
    for source in vars
        .get(&[b"source", suffix].concat()[..])
        .into_iter()
        .flatten()
    {
        if let Some(captures) = SIGNATURE_PAIR.captures(source) {
            let base = group(&captures, 1);
            sources.push(base.into());
            sources.push([base, b".sig"].concat().into());
        } else {
            sources.push(source.clone());
        }
    }
    let mut digests = digests.into_iter();
    let mut assets = Vec::new();
    for source in sources {
        let digest = digests.next();
        if !REMOTE_URL.is_match(&source) {
            continue;
        }
        assets.push(RemoteAsset {
            url: Some(source),
            digest: digest.filter(|digest| digest != "SKIP"),
            ..RemoteAsset::default()
        });
    }
    assets
}

/// Expands `$name` and `${name}` to the space-joined array value.
fn expandvars(input: &[u8], vars: &Vars, budget: &mut Budget) -> Result<Vec<u8>, RecipeError> {
    budget.charge(input.len())?;
    let mut out = Vec::with_capacity(input.len());
    let mut last = 0;
    for captures in VARIABLE.captures_iter(input) {
        let whole = captures.get(0).expect("group 0 always participates");
        out.extend_from_slice(&input[last..whole.start()]);
        last = whole.end();
        // Perl's `$2 || $1` treats a braced name of "0" as false.
        let name = match captures.get(2) {
            Some(inner) if inner.as_bytes() != b"0" => inner.as_bytes(),
            _ => group(&captures, 1),
        };
        if let Some(values) = vars.get(name) {
            let len =
                values.iter().map(|v| v.len()).sum::<usize>() + values.len().saturating_sub(1);
            budget.charge(len)?;
            for (i, value) in values.iter().enumerate() {
                if i != 0 {
                    out.push(b' ');
                }
                out.extend_from_slice(value);
            }
        }
    }
    out.extend_from_slice(&input[last..]);
    Ok(out)
}

fn quote(
    input: &[u8],
    quote: u8,
    vars: &Vars,
    budget: &mut Budget,
    out: &mut Vec<u8>,
) -> Result<(), RecipeError> {
    let expanded;
    let input = if quote != b'\'' && input.contains(&b'$') {
        expanded = expandvars(input, vars, budget)?;
        &expanded
    } else {
        input
    };
    let special = |byte| matches!(byte, b' ' | b'\t' | b'"' | b'\'' | b'$');
    let escapes = input.iter().filter(|&&byte| special(byte)).count();
    budget.charge(input.len() + 2 * escapes)?;
    for &byte in input {
        if special(byte) {
            push_percent(out, byte);
        } else {
            out.push(byte);
        }
    }
    Ok(())
}

/// Splits a value into words, honoring quotes and expanding variables.
fn unquotesplit(
    input: &[u8],
    vars: &Vars,
    budget: &mut Budget,
) -> Result<Vec<BString>, RecipeError> {
    budget.charge(input.len())?;
    let escaped = escape_percent(input);
    let mut rest = escaped.as_slice();
    while let [b' ' | b'\t', tail @ ..] = rest {
        rest = tail;
    }
    let mut out = Vec::new();
    let mut stuck = None;
    // Replacements contain no quotes, so the prefix never needs another scan.
    while let Some(open) = match stuck {
        Some(q) => rest.find_byte(q),
        None => rest.find_byteset(b"\"'"),
    } {
        let q = rest[open];
        let after = &rest[open + 1..];
        let Some(close) = after.find_byte(q) else {
            break;
        };
        if after[..close].contains(&b'\n') {
            // The old non-dotall regex skips this opener, but the first
            // unmatched quote still selects the regex for every later pair.
            stuck = Some(q);
            out.extend_from_slice(&rest[..=open]);
            rest = after;
            continue;
        }
        out.extend_from_slice(&rest[..open]);
        quote(&after[..close], q, vars, budget, &mut out)?;
        rest = &after[close + 1..];
    }
    let mut text = if out.is_empty() {
        rest
    } else {
        out.extend_from_slice(rest);
        &out
    };
    let expanded;
    if text.contains(&b'$') {
        expanded = expandvars(text, vars, budget)?;
        text = &expanded;
    }
    Ok(split(&WORD_SEPARATOR, text)
        .into_iter()
        .map(|word| percent_decode(word, false).into())
        .collect())
}

#[cfg(test)]
mod tests {
    use super::super::text::lines;
    use super::*;
    use proptest::prelude::*;

    static DOUBLE_QUOTED: LazyLock<Regex> = LazyLock::new(|| regex(r#""(.*?)""#));
    static SINGLE_QUOTED: LazyLock<Regex> = LazyLock::new(|| regex(r"'(.*?)'"));

    fn old_unquotesplit(
        input: &[u8],
        vars: &Vars,
        budget: &mut Budget,
    ) -> Result<Vec<BString>, RecipeError> {
        let mut text = escape_percent(input);
        let start = text
            .iter()
            .position(|&b| b != b' ' && b != b'\t')
            .unwrap_or(text.len());
        text.drain(..start);
        while let Some(&q) = text.iter().find(|&&b| b == b'"' || b == b'\'') {
            let pattern = if q == b'"' {
                &*DOUBLE_QUOTED
            } else {
                &*SINGLE_QUOTED
            };
            let Some(captures) = pattern.captures(&text) else {
                break;
            };
            let whole = captures.get(0).expect("group 0 always participates");
            let mut replacement = Vec::new();
            quote(group(&captures, 1), q, vars, budget, &mut replacement)?;
            text.splice(whole.range(), replacement);
        }
        if text.contains(&b'$') {
            text = expandvars(&text, vars, budget)?;
        }
        Ok(split(&WORD_SEPARATOR, &text)
            .into_iter()
            .map(|word| percent_decode(word, false).into())
            .collect())
    }

    fn old_array_value(first: &[u8], lines: &mut std::vec::IntoIter<&[u8]>) -> Vec<u8> {
        let mut value = first.to_vec();
        loop {
            if let Some(end) = ARRAY_END.find(&value) {
                value.truncate(end.start());
                break;
            }
            let Some(next) = lines.next() else { break };
            value.push(b' ');
            value.extend_from_slice(next);
        }
        value
    }

    fn bytes() -> impl Strategy<Value = Vec<u8>> {
        prop::collection::vec(
            prop_oneof![4 => prop::sample::select(&b"\"'${}%\\\t \na0_)#\r"[..]), 1 => any::<u8>()],
            0..=256,
        )
    }

    proptest! {
        #[test]
        fn assignment_suffix_matches_full_capture(input in bytes(), prefix in prop::sample::select(vec!["a=", "_+=(", "=(", ""])) {
            static FULL: LazyLock<Regex> = LazyLock::new(|| regex(r"\A([a-zA-Z0-9_]*)(\+?)=(\(?)(.*?)\z"));
            let input = [prefix.as_bytes(), &input].concat();
            for line in lines(&input) {
                let old = FULL.captures(line).map(|c| [group(&c, 1), group(&c, 2), group(&c, 3), group(&c, 4)]);
                let new = ASSIGNMENT.captures(line).map(|c| [group(&c, 1), group(&c, 2), group(&c, 3), &line[group(&c, 0).len()..]]);
                prop_assert_eq!(new, old);
            }
        }

        #[test]
        fn unquotesplit_matches_old_regex_loop(input in bytes()) {
            let vars = Vars::from([("a".into(), vec!["a b".into(), "\"'$%".into()])]);
            prop_assert_eq!(
                unquotesplit(&input, &vars, &mut Budget::new()),
                old_unquotesplit(&input, &vars, &mut Budget::new())
            );
        }

        #[test]
        fn array_end_scan_matches_rescan(input in bytes()) {
            let mut old = lines(&input).into_iter();
            let mut remaining = input.as_slice();
            let mut budget = Budget::new();
            let first = take_line(&mut remaining, &mut budget).unwrap().unwrap_or_default();
            let expected = old_array_value(old.next().unwrap_or_default(), &mut old);
            prop_assert_eq!(read_array_value(first, &mut remaining, &mut budget).unwrap(), expected);
            prop_assert_eq!(lines(remaining), old.as_slice());
        }

        #[test]
        fn take_line_matches_lines(input in bytes()) {
            let mut remaining = input.as_slice();
            let mut budget = Budget::new();
            for line in lines(&input) {
                prop_assert_eq!(take_line(&mut remaining, &mut budget).unwrap(), Some(line));
            }
            prop_assert_eq!(take_line(&mut remaining, &mut budget).unwrap(), None);
        }

        #[test]
        fn quote_round_trips_without_word_boundaries(
            input in prop::collection::vec(
                prop_oneof![prop::sample::select(&b" \t\"'$%\0"[..]), any::<u8>()],
                0..=128,
            ),
        ) {
            let escaped = escape_percent(&input);
            let mut encoded = Vec::new();
            quote(&escaped, b'\'', &Vars::new(), &mut Budget::new(), &mut encoded)
                .map_err(|err| TestCaseError::fail(err.to_string()))?;
            prop_assert!(encoded.iter().all(|&byte| !matches!(byte, b' ' | b'\t' | b'"' | b'\'' | b'$')));
            prop_assert_eq!(percent_decode(&encoded, false), input);
        }
    }

    fn words(input: &str, vars: &Vars) -> Vec<BString> {
        unquotesplit(input.as_bytes(), vars, &mut Budget::new()).unwrap()
    }

    #[test]
    fn quoting_and_expansion_follow_upstream() {
        let mut vars = Vars::new();
        vars.insert("a".into(), vec!["x y".into(), "z".into()]);
        vars.insert("0".into(), vec!["zero".into()]);
        assert_eq!(
            words(r#"'$a' "$a" $a"#, &vars),
            ["$a", "x y z", "x", "y", "z"]
        );
        assert_eq!(words("${0} $0 ${a}", &vars), ["", "zero", "x", "y", "z"]);
        assert_eq!(words("$missing b", &vars), ["", "b"]);
        assert_eq!(words("'unterminated", &vars), ["'unterminated"]);
        assert_eq!(words("50%20 '%41'", &vars), ["50%20", "%41"]);
    }
}
