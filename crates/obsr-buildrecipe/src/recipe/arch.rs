//! Arch Linux `PKGBUILD` parsing, ported from `Build::Arch::parse`.
//!
//! Like upstream, this reads the leading run of variable assignments and simple
//! `if`/`elif`/`else`/`fi` blocks without executing any shell code.

use std::{
    collections::{BTreeSet, HashMap},
    sync::LazyLock,
};

use bstr::BString;
use regex::bytes::{Captures, Regex};

use super::{
    RecipeError, RecipeInfo, RecipeUsage, RemoteAsset,
    ifs::IfStack,
    text::{Budget, check_size, escape_percent, lines, percent_decode, push_percent, regex, split},
};
use crate::prjconf::{BuildConfig, get_target_arch_os};

static BLANK: LazyLock<Regex> = LazyLock::new(|| regex(r"\A\s*\z"));
static COMMENT: LazyLock<Regex> = LazyLock::new(|| regex(r"\A\s*#"));
static CONDITION: LazyLock<Regex> = LazyLock::new(|| {
    regex(r"\A(el)?if\s+(?:(?:test|\[)\s+(-n|-z)\s+)?(.*?)\s*\]?\s*;\s*then\s*\z")
});
static FI: LazyLock<Regex> = LazyLock::new(|| regex(r"\Afi\s*\z"));
static ELSE: LazyLock<Regex> = LazyLock::new(|| regex(r"\Aelse\s*\z"));
static ASSIGNMENT: LazyLock<Regex> =
    LazyLock::new(|| regex(r"\A([a-zA-Z0-9_]*)(\+?)=(\(?)(.*?)\z"));
static ARRAY_END: LazyLock<Regex> = LazyLock::new(|| regex(r"(?s)\)\s*(?:#.*)?\z"));
static VARIABLE: LazyLock<Regex> = LazyLock::new(|| regex(r"\$([a-zA-Z0-9_]+|\{([^}]+)\})"));
static DOUBLE_QUOTED: LazyLock<Regex> = LazyLock::new(|| regex(r#""(.*?)""#));
static SINGLE_QUOTED: LazyLock<Regex> = LazyLock::new(|| regex(r"'(.*?)'"));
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
    let mut lines = lines(input).into_iter();
    while let Some(line) = lines.next() {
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
        let mut value = group(&captures, 4).to_vec();
        if !group(&captures, 3).is_empty() {
            loop {
                if let Some(end) = ARRAY_END.find(&value) {
                    value.truncate(end.start());
                    break;
                }
                let Some(next) = lines.next() else { break };
                value.push(b' ');
                value.extend_from_slice(next);
                budget.charge(next.len() + 1)?;
            }
        }
        let words = unquotesplit(&value, &vars, budget)?;
        if append {
            vars.entry(name).or_default().extend(words);
        } else {
            vars.insert(name, words);
        }
    }
    Ok(result(config, &vars))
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
            let joined = bstr::join(" ", values);
            budget.charge(joined.len())?;
            out.extend_from_slice(&joined);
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
) -> Result<Vec<u8>, RecipeError> {
    let expanded;
    let input = if quote != b'\'' && input.contains(&b'$') {
        expanded = expandvars(input, vars, budget)?;
        &expanded
    } else {
        input
    };
    let mut out = Vec::with_capacity(input.len());
    for &byte in input {
        if matches!(byte, b' ' | b'\t' | b'"' | b'\'' | b'$') {
            push_percent(&mut out, byte);
        } else {
            out.push(byte);
        }
    }
    budget.charge(out.len())?;
    Ok(out)
}

/// Splits a value into words, honoring quotes and expanding variables.
fn unquotesplit(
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
        let replacement = quote(group(&captures, 1), q, vars, budget)?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn quote_round_trips_without_word_boundaries(
            input in prop::collection::vec(
                prop_oneof![prop::sample::select(&b" \t\"'$%\0"[..]), any::<u8>()],
                0..=128,
            ),
        ) {
            let escaped = escape_percent(&input);
            let encoded = quote(&escaped, b'\'', &Vars::new(), &mut Budget::new())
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
