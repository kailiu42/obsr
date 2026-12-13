//! Alpine `APKBUILD` parsing, ported from `Build::Apk::parse`.
//!
//! Upstream evaluates the APKBUILD preamble with a small shell subset:
//! assignments, `if`/`elif`/`else`/`fi`, `[ .. ] && cmd`, `case`, and bounded
//! `for` and `while` loops. Nothing is executed; `$(..)` only supports
//! `printf %Nd` and `$((..))` only integer `+` and `-`.

mod cond;
mod glob;
#[cfg(kani)]
mod verification;
mod words;

use std::{
    collections::{HashMap, VecDeque},
    sync::LazyLock,
};

use bstr::BString;
use regex::bytes::{Captures, Regex, RegexBuilder};

use self::cond::do_test;
use super::{
    RecipeError, RecipeInfo, RecipeUsage, RemoteAsset,
    ifs::IfStack,
    text::{Budget, captures_charged, check_size, regex, split, truthy},
};
use crate::{
    perl::{is_space, split_ws},
    prjconf::{BuildConfig, get_target_arch_os},
};

static BLANK: LazyLock<Regex> = LazyLock::new(|| regex(r"\A\s*\z"));
static COMMENT: LazyLock<Regex> = LazyLock::new(|| regex(r"\A\s*#"));
static CONDITION: LazyLock<Regex> =
    LazyLock::new(|| regex(r"\A(el)?if\s+(?:test|\[)\s+(.*?)\s*\]?\s*;\s*then\s*\z"));
static FI: LazyLock<Regex> = LazyLock::new(|| regex(r"\Afi\s*\z"));
static ELSE: LazyLock<Regex> = LazyLock::new(|| regex(r"\Aelse\s*\z"));
static TEST_AND: LazyLock<Regex> = LazyLock::new(|| regex(r"\A\s*(?:test|\[)(.*?)\]?\s+&&\s+(.*)"));
static CASE: LazyLock<Regex> = LazyLock::new(|| regex(r"\Acase +(.*?) +in"));
static CASE_PATTERN_SEPARATOR: LazyLock<Regex> = LazyLock::new(|| regex(r"[ \t|]+"));
static CASE_END: LazyLock<Regex> = LazyLock::new(|| regex(r";;\s*\z"));
static FOR: LazyLock<Regex> =
    LazyLock::new(|| regex(r"\Afor ([a-zA-Z_][a-zA-Z0-9]*) in (.*);\s*do\s*\z"));
static WHILE: LazyLock<Regex> = LazyLock::new(|| regex(r"\Awhile\s+\[\s(.+)\s+\]\s*;\s*do\s*\z"));
static DONE: LazyLock<Regex> = LazyLock::new(|| regex(r"\A\s*done"));
static ASSIGNMENT: LazyLock<Regex> = LazyLock::new(|| regex(r#"\A([a-zA-Z0-9_]*)=(["']?)"#));
static FUNCTION: LazyLock<Regex> = LazyLock::new(|| regex(r"\A[a-z]+\(\)"));
static DIGEST: LazyLock<Regex> = LazyLock::new(|| regex(r"\A([a-fA-F0-9]{16,})"));
static RENAMED_SOURCE: LazyLock<Regex> = LazyLock::new(|| regex(r"\A([^/]+)::(.*)\z"));
static REMOTE_URL: LazyLock<Regex> = LazyLock::new(|| regex(r"(?s)\Ahttps?://.*/[^./][^/]+\n?\z"));
static FUZZY_VERSION: LazyLock<Regex> = LazyLock::new(|| regex(r"\A([a-zA-Z0-9._+-]+)~"));

/// Iterations of one `for` or `while` loop that upstream evaluates.
const MAX_LOOP_ITERATIONS: u32 = 100;
/// Compiled glob patterns kept per recipe.
const MAX_CACHED_GLOBS: usize = 256;
/// Maximum regex compilations, including recompilation after cache eviction.
const MAX_GLOB_COMPILATIONS: usize = 512;
/// Compiling a pattern byte took about 2 µs versus 4 ns per expanded byte.
const GLOB_COMPILE_WEIGHT: usize = 512;
/// Lines read or replayed during one parse, including empty and quoted lines.
const MAX_LINES: usize = 256 * 1024;
/// Compiled size limit for one glob pattern.
const MAX_GLOB_REGEX_BYTES: usize = 1 << 20;

/// Shell variables and limits for one APKBUILD evaluation.
#[derive(Debug)]
struct Shell {
    vars: HashMap<BString, BString>,
    budget: Budget,
    globs: GlobCache,
}

impl Shell {
    fn new(carch: Option<&[u8]>) -> Self {
        let mut vars = HashMap::new();
        if let Some(arch) = carch {
            vars.insert("CARCH".into(), arch.into());
        }
        Self {
            vars,
            budget: Budget::new(),
            globs: GlobCache::default(),
        }
    }

    fn set(&mut self, name: &[u8], value: Option<BString>) {
        match value {
            Some(value) => self.vars.insert(name.into(), value),
            None => self.vars.remove(name),
        };
    }
}

#[derive(Debug, Default)]
struct GlobCache {
    patterns: HashMap<String, Regex>,
    compilations: usize,
}

impl GlobCache {
    /// Reserves one search, even on cache hits, and compiles on a miss.
    fn get(
        &mut self,
        budget: &mut Budget,
        glob: &[u8],
        lazy: bool,
        prefix: &str,
        suffix: &str,
        haystack_len: usize,
    ) -> Result<Regex, RecipeError> {
        let pattern = format!("{prefix}(?:{}){suffix}", glob::translate(glob, lazy)?);
        budget.charge_product(pattern.len(), haystack_len.max(1))?;
        if let Some(re) = self.patterns.get(&pattern) {
            return Ok(re.clone());
        }
        if self.compilations >= MAX_GLOB_COMPILATIONS {
            return Err(RecipeError::ResourceLimit);
        }
        budget.charge_product(pattern.len(), GLOB_COMPILE_WEIGHT)?;
        self.compilations += 1;
        let re = RegexBuilder::new(&pattern)
            .unicode(false)
            .size_limit(MAX_GLOB_REGEX_BYTES)
            .dfa_size_limit(MAX_GLOB_REGEX_BYTES)
            .build()
            .map_err(|_| RecipeError::ResourceLimit)?;
        if self.patterns.len() >= MAX_CACHED_GLOBS {
            self.patterns.clear();
        }
        self.patterns.insert(pattern, re.clone());
        Ok(re)
    }
}

/// State of the innermost `case` statement.
#[derive(Debug)]
enum Case {
    /// Looking for the branch matching this word.
    Pending(BString),
    /// In the matching branch (`true`) or past its `;;` (`false`).
    Matched(bool),
}

#[derive(Debug)]
enum LoopKind {
    For {
        var: BString,
        values: VecDeque<BString>,
    },
    While {
        condition: Vec<u8>,
    },
}

#[derive(Debug)]
struct Loop<'input> {
    iterations: u32,
    kind: LoopKind,
    body: Vec<&'input [u8]>,
}

/// Lines from the recipe, with upstream's pushback queue for loop bodies.
struct Reader<'input> {
    file: &'input [u8],
    pushback: VecDeque<&'input [u8]>,
    lines_left: usize,
}

impl<'input> Reader<'input> {
    fn file_line(&mut self) -> Option<&'input [u8]> {
        if self.file.is_empty() {
            return None;
        }
        let end = self
            .file
            .iter()
            .position(|&b| b == b'\n')
            .unwrap_or(self.file.len());
        let line = &self.file[..end];
        self.file = self.file.get(end + 1..).unwrap_or_default();
        Some(line)
    }

    fn charge_line(&mut self, line: &[u8], budget: &mut Budget) -> Result<(), RecipeError> {
        self.lines_left = self
            .lines_left
            .checked_sub(1)
            .ok_or(RecipeError::ResourceLimit)?;
        budget.charge(line.len() + 1)
    }

    fn next_line(&mut self, budget: &mut Budget) -> Result<Option<&'input [u8]>, RecipeError> {
        let line = self.pushback.pop_front().or_else(|| self.file_line());
        if let Some(line) = line {
            self.charge_line(line, budget)?;
        }
        Ok(line)
    }

    /// Reads a loop body up to `done`, as upstream `readloopbody` does.
    fn loop_body(&mut self, budget: &mut Budget) -> Result<Option<Vec<&'input [u8]>>, RecipeError> {
        let mut body = Vec::new();
        while let Some(line) = self.file_line() {
            self.charge_line(line, budget)?;
            if DONE.is_match(line) {
                break;
            }
            let start = line
                .iter()
                .position(|&b| !is_space(b))
                .unwrap_or(line.len());
            body.push(&line[start..]);
        }
        if body.is_empty() {
            return Ok(None);
        }
        body.push(b"done");
        Ok(Some(body))
    }
}

/// Incremental form of the quote matching in upstream's unbalanced `unquotesplit`.
///
/// Quotes pair up left to right; an unquoted `#` ends the scan. Quoted text
/// is re-encoded without quote characters, so expansions cannot change this.
#[derive(Debug, Default)]
struct QuoteScan {
    position: usize,
    open: Option<u8>,
}

impl QuoteScan {
    fn balanced(&mut self, text: &[u8]) -> bool {
        while self.position < text.len() {
            let byte = text[self.position];
            self.position += 1;
            match self.open {
                Some(quote) if byte == quote => self.open = None,
                Some(_) => {}
                None if byte == b'"' || byte == b'\'' => self.open = Some(byte),
                None if byte == b'#' => {
                    self.position = text.len();
                    return true;
                }
                None => {}
            }
        }
        self.open.is_none()
    }
}

fn group<'h>(captures: &Captures<'h>, index: usize) -> &'h [u8] {
    captures.get(index).map_or(&b""[..], |m| m.as_bytes())
}

/// Match only the prefix: the reader has already removed the line ending.
fn assignment(line: &[u8]) -> Option<(&[u8], &[u8], &[u8])> {
    let captures = ASSIGNMENT.captures(line)?;
    let rest = &line[captures.get(0)?.end()..];
    Some((group(&captures, 1), group(&captures, 2), rest))
}

/// Parses the preamble variables of an `APKBUILD`.
///
/// `subpacks`, when present, starts with the main package name; it is empty
/// if the recipe sets `subpackages` but not `pkgname`.
///
/// # Errors
///
/// Returns [`RecipeError::Malformed`] where upstream dies (an `elif` without
/// `if`, or a glob Perl cannot compile) and [`RecipeError::ResourceLimit`]
/// when evaluation exceeds its budget.
pub fn parse(config: &BuildConfig, input: &[u8]) -> Result<RecipeInfo, RecipeError> {
    parse_measured(config, input).0
}

/// Parses an `APKBUILD` and returns resource usage even if parsing fails.
pub fn parse_measured(
    config: &BuildConfig,
    input: &[u8],
) -> (Result<RecipeInfo, RecipeError>, RecipeUsage) {
    let input_bytes = input.len();
    if let Err(error) = check_size(input) {
        return (
            Err(error),
            RecipeUsage {
                input_bytes,
                ..RecipeUsage::default()
            },
        );
    }
    let (arch, _) = get_target_arch_os(config);
    let carch = arch.map(|arch| match arch {
        b"i386" | b"i486" | b"i586" | b"i686" => &b"x86"[..],
        arch => arch,
    });
    let mut shell = Shell::new(carch);
    let mut reader = Reader {
        file: input,
        pushback: VecDeque::new(),
        lines_left: MAX_LINES,
    };
    let result = parse_preamble(&mut shell, &mut reader);
    (
        result,
        RecipeUsage {
            input_bytes,
            expansion_bytes: shell.budget.bytes_used(),
            max_depth: shell.budget.max_depth(),
            line_visits: MAX_LINES - reader.lines_left,
            glob_compilations: shell.globs.compilations,
        },
    )
}

fn parse_preamble(shell: &mut Shell, reader: &mut Reader<'_>) -> Result<RecipeInfo, RecipeError> {
    let mut ifs = IfStack::default();
    let mut preamble = true;
    let mut case: Option<Case> = None;
    let mut active_loop: Option<Loop<'_>> = None;

    while let Some(mut line) = reader.next_line(&mut shell.budget)? {
        if reader.pushback.is_empty()
            && let Some(lp) = &mut active_loop
        {
            lp.iterations += 1;
            if lp.iterations <= MAX_LOOP_ITERATIONS {
                let repeat = match &mut lp.kind {
                    LoopKind::For { var, values } => match values.pop_front() {
                        Some(value) => {
                            shell.vars.insert(var.clone(), value);
                            true
                        }
                        None => false,
                    },
                    LoopKind::While { condition } => do_test(shell.unquotesplit(condition)?),
                };
                if repeat {
                    if lp.body.len() > reader.lines_left {
                        return Err(RecipeError::ResourceLimit);
                    }
                    reader.pushback.extend(lp.body.iter().copied());
                    continue;
                }
            }
            active_loop = None;
            continue;
        }

        if case.is_some() {
            if line.starts_with(b"esac") {
                case = None;
                continue;
            }
            if let Some(Case::Pending(word)) = &case {
                let Some(close) = line.iter().position(|&b| b == b')') else {
                    continue;
                };
                let patterns = split(&CASE_PATTERN_SEPARATOR, &line[..close]);
                let mut matched = false;
                for pattern in patterns.into_iter().filter(|p| !p.is_empty()) {
                    // Every pattern is compiled, so an invalid one dies even after a match.
                    let re = shell.globs.get(
                        &mut shell.budget,
                        pattern,
                        false,
                        r"\A",
                        r"\n?\z",
                        word.len(),
                    )?;
                    matched |= re.is_match(word);
                }
                if !matched {
                    continue;
                }
                let rest = line[close + 1..]
                    .iter()
                    .position(|&b| !is_space(b))
                    .map_or(line.len(), |offset| close + 1 + offset);
                line = &line[rest..];
                case = Some(Case::Matched(true));
            }
            if matches!(case, Some(Case::Matched(false))) {
                continue;
            }
            if let Some(end) = CASE_END.find(line) {
                line = &line[..end.start()];
                case = Some(Case::Matched(false));
            }
        }

        if BLANK.is_match(line) || COMMENT.is_match(line) {
            continue;
        }
        let start = line
            .iter()
            .position(|&b| !is_space(b))
            .unwrap_or(line.len());
        line = &line[start..];

        if preamble && let Some(captures) = captures_charged(&CONDITION, line, &mut shell.budget)? {
            if captures.get(1).is_some() && !ifs.elif()? {
                continue;
            }
            let args = shell.unquotesplit(group(&captures, 2))?;
            ifs.push(do_test(args));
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
        if preamble && let Some(captures) = captures_charged(&TEST_AND, line, &mut shell.budget)? {
            if !do_test(shell.unquotesplit(group(&captures, 1))?) {
                continue;
            }
            line = group(&captures, 2);
        }
        if preamble && line.starts_with(b"case ") {
            if let Some(captures) = captures_charged(&CASE, line, &mut shell.budget)? {
                case = shell
                    .unquotesplit(group(&captures, 1))?
                    .into_iter()
                    .next()
                    .map(Case::Pending);
            }
            continue;
        }
        if preamble && active_loop.is_none() && reader.pushback.is_empty() {
            if let Some(captures) = FOR.captures(line) {
                let var = BString::from(group(&captures, 1));
                let values = shell.unquotesplit(group(&captures, 2))?;
                if let Some(body) = reader.loop_body(&mut shell.budget)?
                    && !values.is_empty()
                {
                    active_loop = Some(Loop {
                        iterations: 0,
                        kind: LoopKind::For {
                            var,
                            values: values.into(),
                        },
                        body,
                    });
                    reader.pushback.push_back(b"done");
                }
                continue;
            }
            if let Some(captures) = WHILE.captures(line) {
                let condition = group(&captures, 1).to_vec();
                if let Some(body) = reader.loop_body(&mut shell.budget)? {
                    active_loop = Some(Loop {
                        iterations: 0,
                        kind: LoopKind::While { condition },
                        body,
                    });
                    reader.pushback.push_back(b"done");
                }
                continue;
            }
        }

        let Some((name, quote, rest)) = assignment(line) else {
            if FUNCTION.is_match(line) {
                preamble = false;
            }
            continue;
        };
        if !preamble && name != b"sha256sums" && name != b"sha512sums" {
            continue;
        }
        if quote.is_empty() {
            let words = shell.unquotesplit(rest)?;
            shell.set(name, words.into_iter().next());
            continue;
        }
        let mut value = [quote, rest].concat();
        // Upstream rewrites this construct to something its expander supports.
        let construct = b"${_pyname%${_pyname#?}}";
        if let Some(at) = value
            .windows(construct.len())
            .position(|window| window == construct)
        {
            value.splice(at..at + construct.len(), b"${_pyname:0:1}".iter().copied());
        }
        // Upstream re-splits the whole value after each appended line. Whether
        // the quotes balance depends only on the raw text, so track that
        // incrementally and split once, keeping long values linear.
        let mut quotes = QuoteScan::default();
        loop {
            if quotes.balanced(&value) {
                let words = shell
                    .unquotesplit_unbalanced(&value)?
                    .ok_or(RecipeError::Malformed("inconsistent quote scan"))?;
                shell.set(name, words.into_iter().next());
                break;
            }
            let Some(next) = reader.next_line(&mut shell.budget)? else {
                break;
            };
            value.push(b'\n');
            value.extend_from_slice(next);
        }
    }
    Ok(result(shell))
}

fn result(shell: &Shell) -> RecipeInfo {
    let var = |name: &str| shell.vars.get(name.as_bytes());
    let mut info = RecipeInfo {
        name: var("pkgname").cloned(),
        version: var("pkgver").cloned(),
        release: var("pkgrel").map(|rel| [&b"r"[..], rel].concat().into()),
        ..RecipeInfo::default()
    };
    let mut names = vec!["depends", "makedepends"];
    if var("makedepends").is_none() {
        names.extend(["makedepends_build", "makedepends_host"]);
    }
    let options = var("options").map(|o| o.as_slice());
    if !truthy(options) || !split_ws(options.unwrap_or_default()).any(|o| o == b"!check") {
        names.push("checkdepends");
    }
    for name in names {
        if let Some(value) = var(name) {
            info.deps.extend(split_ws(value).map(BString::from));
        }
    }
    if let Some(subpackages) = var("subpackages").filter(|s| truthy(Some(s))) {
        info.subpacks.push(info.name.clone().unwrap_or_default());
        for subpackage in split_ws(subpackages) {
            let name = subpackage
                .iter()
                .position(|&b| b == b':')
                .map_or(subpackage, |colon| &subpackage[..colon]);
            info.subpacks.push(name.into());
        }
    }
    for dep in &mut info.deps {
        if let Some(captures) = FUZZY_VERSION.captures(dep) {
            let name_end = captures.get(1).map_or(0, |m| m.end());
            dep.insert(name_end, b'=');
        }
    }
    info.remote_assets = assets(shell);
    info
}

/// Pairs sources with checksums, as upstream `get_assets` does.
fn assets(shell: &Shell) -> Vec<RemoteAsset> {
    let mut digests = Vec::new();
    for kind in ["sha512", "sha256"] {
        let Some(sums) = shell
            .vars
            .get(format!("{kind}sums").as_bytes())
            .filter(|sums| truthy(Some(sums)))
        else {
            continue;
        };
        for line in sums.split(|&b| b == b'\n') {
            if let Some(captures) = DIGEST.captures(line) {
                digests.push(BString::from(
                    [kind.as_bytes(), b":", group(&captures, 1)].concat(),
                ));
            }
        }
        if !digests.is_empty() {
            break;
        }
    }
    let source = shell
        .vars
        .get(&b"source"[..])
        .filter(|s| truthy(Some(s)))
        .map_or(&b""[..], |s| s.as_slice());
    let mut digests = digests.into_iter();
    let mut assets = Vec::new();
    for source in split_ws(source) {
        let (file, url) = match RENAMED_SOURCE.captures(source) {
            Some(captures) => (Some(group(&captures, 1)), group(&captures, 2)),
            None => (None, source),
        };
        let digest = digests.next();
        if !REMOTE_URL.is_match(url) {
            continue;
        }
        assets.push(RemoteAsset {
            url: Some(url.into()),
            digest,
            file: file.map(BString::from),
            ..RemoteAsset::default()
        });
    }
    assets
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn assignment_matches_full_line_capture(
            prefix in r#"[a-zA-Z0-9_!]{0,12}=?["']?"#,
            tail in prop::collection::vec(any::<u8>(), 0..128),
        ) {
            static OLD: LazyLock<Regex> =
                LazyLock::new(|| regex(r#"\A([a-zA-Z0-9_]*)=(["']?)(.*?)\z"#));
            let mut line = prefix.into_bytes();
            line.extend(tail.into_iter().take_while(|&b| b != b'\n'));
            let expected = OLD.captures(&line).map(|c| (group(&c, 1), group(&c, 2), group(&c, 3)));
            prop_assert_eq!(assignment(&line), expected);
        }
    }
}
