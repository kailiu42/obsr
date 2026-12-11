//! Shared, in-memory preprocessing of project configs and RPM spec files.

use std::{borrow::Cow, collections::VecDeque, fmt, iter::FusedIterator, sync::Arc};

use bstr::BString;
use thiserror::Error;

use crate::{
    expr::{self, ExprError},
    macros::{ExpansionBudget, IncludeResolver, MacroError, MacroTable},
    perl::{is_space, split_ws},
};

#[cfg(kani)]
mod verification;

const MAX_INCLUDES: usize = 10;
const MAX_INCLUDED_BYTES: usize = 4 * expr::MAX_BYTES;

/// Selects the line conventions of the enclosing input format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Configs protect `Macros:` blobs and support source markers.
    Config,
    /// Specs can supply an include resolver and recipe metadata.
    Spec,
}

/// A source line and its preprocessing outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    /// Source label, when one was supplied by a line marker or include.
    pub file: Option<Arc<BString>>,
    /// One-based logical source line, as adjusted by `#!!line` markers.
    pub number: usize,
    /// Logical line bytes before expansion, excluding the final LF.
    pub raw: BString,
    /// How the line was processed.
    pub kind: LineKind,
}

/// The information a recipe or config parser receives from the preprocessor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LineKind {
    /// The expanded line, or one protected `macros:\n` blob in config mode.
    Active(BString),
    /// The line was in a disabled conditional branch.
    Skipped,
    /// A line consumed by the conditional state machine.
    Conditional,
}

/// Nonfatal preprocessing diagnostics, in input order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnostic {
    /// Source label from a line marker or include.
    pub file: Option<Arc<BString>>,
    /// One-based line number, or zero if reset by a line marker at EOF.
    pub line: usize,
    /// The reported problem.
    pub error: PreprocessError,
}

impl fmt::Display for Diagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.line == 0 {
            if let Some(file) = self.file.as_ref().filter(|file| !file.is_empty()) {
                write!(f, "{file}: ")?;
            }
        } else if let Some(file) = self.file.as_ref().filter(|file| !file.is_empty()) {
            write!(f, "line {file}:{}: ", self.line)?;
        } else {
            write!(f, "line {}: ", self.line)?;
        }
        self.error.fmt(f)
    }
}

/// An error that can be reported while preprocessing a source line.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum PreprocessError {
    /// Macro expansion produced a diagnostic.
    #[error(transparent)]
    Macro(#[from] MacroError),
    /// The conditional expression could not be fully evaluated.
    #[error(transparent)]
    Expression(#[from] ExprError),
    /// A config reached EOF with a still-inactive conditional.
    #[error("unterminated if/ifarch/ifos statement")]
    UnterminatedConditional,
    /// The source included too many nested lines.
    #[error("%include statment level too high, ignored")]
    IncludeLimit,
}

/// Expands logical lines and evaluates conditional directives without performing I/O.
pub struct Preprocessor<'input> {
    input: &'input [u8],
    macros: MacroTable,
    budget: ExpansionBudget,
    mode: Mode,
    skip: Skip,
    source: Source,
    pending: VecDeque<Pending>,
    diagnostics: Vec<Diagnostic>,
    resolver: Option<&'input dyn IncludeResolver>,
    build_flavor: &'input [u8],
    obs_package: &'input [u8],
    includes: usize,
    included_bytes: usize,
    done: bool,
}

#[derive(Debug, Clone, Default)]
struct Source {
    file: Option<Arc<BString>>,
    number: usize,
}

impl Source {
    fn diagnostic(&self, error: impl Into<PreprocessError>) -> Diagnostic {
        Diagnostic {
            file: self.file.clone(),
            line: self.number,
            error: error.into(),
        }
    }
}

struct InputLine<'a> {
    bytes: Cow<'a, [u8]>,
    source: Source,
    generated: bool,
}

struct Pending {
    bytes: BString,
    offset: usize,
    source: Source,
    generated: bool,
}

impl InputLine<'_> {
    fn finish(self, kind: LineKind) -> Line {
        Line {
            file: self.source.file,
            number: self.source.number,
            raw: self.bytes.into_owned().into(),
            kind,
        }
    }
}

impl<'input> Preprocessor<'input> {
    /// Creates a preprocessor over a byte string and its initial macro definitions.
    pub fn new(input: &'input [u8], macros: MacroTable, mode: Mode) -> Self {
        Self {
            input,
            macros,
            budget: ExpansionBudget::for_document(input.len()),
            mode,
            skip: Skip::ACTIVE,
            source: Source::default(),
            pending: VecDeque::new(),
            diagnostics: Vec::new(),
            resolver: None,
            build_flavor: b"",
            obs_package: b"@OBS_PACKAGE@",
            includes: 0,
            included_bytes: 0,
            done: false,
        }
    }

    /// Injects the content provider for spec `%include` and `%load` directives.
    ///
    /// Configs never use the resolver, even if one is provided.
    pub fn with_include_resolver(mut self, resolver: &'input dyn IncludeResolver) -> Self {
        if self.mode == Mode::Spec {
            self.resolver = Some(resolver);
        }
        self
    }

    /// Sets the values substituted for `@BUILD_FLAVOR@` and `@OBS_PACKAGE@`.
    pub fn with_recipe_metadata(
        mut self,
        build_flavor: &'input [u8],
        obs_package: &'input [u8],
    ) -> Self {
        self.build_flavor = build_flavor;
        self.obs_package = obs_package;
        self
    }

    /// Returns the diagnostics collected so far, including EOF diagnostics once drained.
    pub fn diagnostics(&self) -> &[Diagnostic] {
        &self.diagnostics
    }

    fn pull(&mut self) -> Option<InputLine<'input>> {
        while let Some(pending) = self.pending.front_mut() {
            if let Some((bytes, consumed)) = pull_line(&mut &pending.bytes[pending.offset..]) {
                let source = pending.source.clone();
                if !pending.generated {
                    pending.source.number += 1;
                }
                pending.offset += consumed;
                return Some(InputLine {
                    bytes: Cow::Owned(bytes.to_vec()),
                    source,
                    generated: pending.generated,
                });
            }
            self.pending.pop_front();
        }
        self.includes = 0;
        self.included_bytes = 0;
        let (bytes, _) = pull_line(&mut self.input)?;
        self.source.number = self.source.number.saturating_add(1);
        Some(InputLine {
            bytes: Cow::Borrowed(bytes),
            source: self.source.clone(),
            generated: false,
        })
    }

    fn macro_blob(&mut self) -> BString {
        let original = self.input;
        let mut size = 0;
        while let Some((line, consumed)) = pull_line(&mut self.input) {
            if trim(line).eq_ignore_ascii_case(b":macros") {
                break;
            }
            size += consumed;
        }
        if !self.skip.is_active() {
            return BString::default();
        }
        let mut blob = Vec::with_capacity(b"macros:\n".len() + size);
        blob.extend_from_slice(b"macros:\n");
        blob.extend_from_slice(&original[..size]);
        if !blob.ends_with(b"\n") {
            blob.push(b'\n');
        }
        blob.into()
    }

    fn multiline(&mut self, line: &mut InputLine<'input>) -> bool {
        let trimmed = trim_start(&line.bytes);
        if matches!(directive(trimmed), Some((b"define" | b"global", args)) if args.first().is_some_and(|&b| is_space(b)))
        {
            while line.bytes.ends_with(b"\\") {
                let Some(next) = self.pull() else {
                    return false;
                };
                let joined = line.bytes.to_mut();
                joined.pop();
                joined.push(b'\n');
                joined.extend_from_slice(&next.bytes);
                line.source = next.source;
            }
        }
        if multiline_conditional(trim(&line.bytes)) {
            let mut balance = Balance::default();
            balance.add(&line.bytes);
            while balance.more() {
                let Some(next) = self.pull() else {
                    return false;
                };
                balance.add(&next.bytes);
                let joined = line.bytes.to_mut();
                joined.push(b'\n');
                joined.extend_from_slice(&next.bytes);
                line.source = next.source;
            }
        }
        true
    }

    fn expand(&mut self, input: &[u8], source: &Source) -> BString {
        let (expanded, error) =
            self.macros
                .expand_recovering(input, self.resolver, &mut self.budget);
        if let Some(error) = error {
            self.diagnostics.push(source.diagnostic(error));
        }
        self.split_generated(expanded, source)
    }

    fn split_generated(&mut self, mut expanded: BString, source: &Source) -> BString {
        if let Some(end) = expanded.iter().position(|&b| b == b'\n') {
            if let Some(last) = expanded[end + 1..].iter().rposition(|&b| b != b'\n') {
                self.pending.push_front(Pending {
                    bytes: BString::from(&expanded[end + 1..=end + 1 + last]),
                    offset: 0,
                    source: source.clone(),
                    generated: true,
                });
            }
            expanded.truncate(end);
        }
        expanded
    }

    fn substitute(&mut self, mut expanded: BString, source: &Source) -> BString {
        if let Some(first) = expanded.iter().position(|&b| b == b'@') {
            // Each marker is replaced once; metadata supplied by callers is not
            // interpreted as further replacement directives.
            let mut rest = &expanded[first..];
            let mut result = None::<Vec<u8>>;
            while let Some(at) = rest.iter().position(|&b| b == b'@') {
                let replaced = if rest[at..].starts_with(b"@BUILD_FLAVOR@") {
                    (b"@BUILD_FLAVOR@".len(), self.build_flavor)
                } else if rest[at..].starts_with(b"@OBS_PACKAGE@")
                    && self.obs_package != b"@OBS_PACKAGE@"
                {
                    (b"@OBS_PACKAGE@".len(), self.obs_package)
                } else {
                    if let Some(result) = &mut result {
                        if result.len().saturating_add(at + 1) > expr::MAX_BYTES {
                            self.diagnostics
                                .push(source.diagnostic(MacroError::ResourceLimit));
                            return BString::from(b"MACRO");
                        }
                        result.extend_from_slice(&rest[..=at]);
                    }
                    rest = &rest[at + 1..];
                    continue;
                };
                let output =
                    result.get_or_insert_with(|| expanded[..expanded.len() - rest.len()].to_vec());
                if output
                    .len()
                    .saturating_add(at)
                    .saturating_add(replaced.1.len())
                    > expr::MAX_BYTES
                {
                    self.diagnostics
                        .push(source.diagnostic(MacroError::ResourceLimit));
                    return BString::from(b"MACRO");
                }
                output.extend_from_slice(&rest[..at]);
                output.extend_from_slice(replaced.1);
                rest = &rest[at + replaced.0..];
            }
            if let Some(mut output) = result {
                if output.len().saturating_add(rest.len()) > expr::MAX_BYTES {
                    self.diagnostics
                        .push(source.diagnostic(MacroError::ResourceLimit));
                    return BString::from(b"MACRO");
                }
                output.extend_from_slice(rest);
                expanded = output.into();
            }
        }
        expanded
    }

    fn open_conditional(&mut self, keyword: &[u8], arg: &[u8], source: &Source) -> bool {
        let (target, invert) = match keyword {
            b"if" | b"elif" => {
                let active = match self.budget.evaluate_condition(arg) {
                    Ok((value, complete)) => {
                        if !complete {
                            self.diagnostics.push(source.diagnostic(ExprError::Syntax));
                        }
                        value.truthy()
                    }
                    Err(error) => {
                        self.diagnostics.push(source.diagnostic(error));
                        false
                    }
                };
                self.skip = Skip::opened(active);
                return true;
            }
            b"ifarch" | b"elifarch" => (b"_target_cpu".as_slice(), false),
            b"ifnarch" => (b"_target_cpu".as_slice(), true),
            b"ifos" | b"elifos" => (b"_target_os".as_slice(), false),
            b"ifnos" => (b"_target_os".as_slice(), true),
            _ => return false,
        };
        let target = self
            .macros
            .body(target)
            .filter(|t| !matches!(*t, b"" | b"0"))
            .unwrap_or(b"unknown");
        let matches = split_ws(arg).any(|arg| arg == target);
        self.skip = Skip::opened(matches ^ invert);
        true
    }

    fn record_location(&mut self, line: &[u8]) {
        let Some(location) = line.strip_prefix(b"#!!line ").map(trim_end) else {
            return;
        };
        if location.iter().any(|&b| is_space(b)) {
            return;
        }
        let (file, number) = location
            .iter()
            .rposition(|&b| b == b':')
            .map_or((None, location), |i| {
                (Some(&location[..i]), &location[i + 1..])
            });
        if !number.is_empty()
            && number.iter().all(u8::is_ascii_digit)
            && let Ok(number) = std::str::from_utf8(number).unwrap_or_default().parse()
        {
            self.source.number = number;
            if let Some(file) = file {
                self.source.file = Some(Arc::new(BString::from(file)));
            }
        }
    }

    fn include(&mut self, name: &[u8], source: &Source) {
        let Some(resolver) = self.resolver else {
            return;
        };
        if self.includes >= MAX_INCLUDES {
            self.diagnostics
                .push(source.diagnostic(PreprocessError::IncludeLimit));
            return;
        }
        self.includes += 1;
        let Some(raw) = resolver.resolve(name) else {
            return;
        };
        self.included_bytes = self.included_bytes.saturating_add(raw.len());
        let charged = self.budget.charge_bytes(raw.len());
        if self.included_bytes > MAX_INCLUDED_BYTES || charged.is_err() {
            self.diagnostics
                .push(source.diagnostic(MacroError::ResourceLimit));
            return;
        }
        self.pending.push_front(Pending {
            bytes: raw,
            offset: 0,
            source: Source {
                file: Some(Arc::new(BString::from(name))),
                number: 1,
            },
            generated: false,
        });
    }
}

impl Iterator for Preprocessor<'_> {
    type Item = Line;

    fn next(&mut self) -> Option<Line> {
        while let Some(mut line) = self.pull() {
            if self.mode == Mode::Config
                && !line.generated
                && trim(&line.bytes).eq_ignore_ascii_case(b"macros:")
            {
                let blob = self.macro_blob();
                return Some(line.finish(if self.skip.is_active() {
                    LineKind::Active(blob)
                } else {
                    LineKind::Skipped
                }));
            }
            if !line.generated && !self.multiline(&mut line) {
                continue;
            }
            if trim_start(&line.bytes).starts_with(b"#") && !line.bytes.starts_with(b"#!") {
                if self.mode == Mode::Spec
                    && line
                        .bytes
                        .strip_prefix(b"#")
                        .is_some_and(|tail| trim_start(tail).starts_with(b"neededforbuild"))
                {
                    let expanded = BString::from(line.bytes.as_ref());
                    return Some(line.finish(LineKind::Active(expanded)));
                }
                continue;
            }
            let skipped = !self.skip.is_active();
            let mut expanded = if !skipped && !line.generated && line.bytes.contains(&b'%') {
                self.expand(&line.bytes, &line.source)
            } else {
                BString::from(line.bytes.as_ref())
            };
            if !(skipped && line.generated)
                && let Some((keyword, _)) = directive(&expanded)
            {
                match keyword {
                    b"else" => {
                        self.skip.on_else();
                        return Some(line.finish(LineKind::Conditional));
                    }
                    b"endif" => {
                        self.skip.on_endif();
                        return Some(line.finish(LineKind::Conditional));
                    }
                    b"elif" | b"elifarch" | b"elifos" => {
                        if self.skip.on_elif() {
                            // An expansion that replaces the directive with an error
                            // marker must not make the following branch active.
                            let percent = expanded.len() - trim_start(&expanded).len();
                            drop(expanded.drain(percent + 1..percent + 3));
                            expanded = self.expand(&expanded, &line.source);
                            expanded = self.substitute(expanded, &line.source);
                            if let Some((keyword, args)) = directive(&expanded) {
                                self.open_conditional(keyword, args, &line.source);
                            }
                        }
                        return Some(line.finish(LineKind::Conditional));
                    }
                    _ => {}
                }
            }
            if skipped {
                if !line.generated && trim_start(&line.bytes).starts_with(b"%if") {
                    self.skip.on_skipped_if();
                }
                return Some(line.finish(LineKind::Skipped));
            }
            let expanded = self.substitute(expanded, &line.source);
            if expanded.iter().enumerate().any(|(i, &b)| {
                b == b'%'
                    && directive(&expanded[i..]).is_some_and(|(keyword, args)| {
                        !keyword.starts_with(b"el")
                            && self.open_conditional(keyword, args, &line.source)
                    })
            }) {
                return Some(line.finish(LineKind::Conditional));
            }
            if self.mode == Mode::Config {
                self.record_location(&expanded);
                if line.generated {
                    // The upstream config reader collects only the first expansion line.
                    continue;
                }
            } else if let Some((b"include", filename)) = directive(&expanded)
                && filename.first().is_some_and(|&b| is_space(b))
            {
                self.include(trim_start(filename), &line.source);
            }
            return Some(line.finish(LineKind::Active(expanded)));
        }
        if !self.done && !self.skip.is_active() && self.mode == Mode::Config {
            self.diagnostics.push(
                self.source
                    .diagnostic(PreprocessError::UnterminatedConditional),
            );
        }
        self.done = true;
        None
    }
}

impl FusedIterator for Preprocessor<'_> {}

/// The conditional state as obs-build's skip counter encodes it.
///
/// Zero means the current line is active. Inside the innermost conditional,
/// one means a branch was already taken and two means none has been taken yet;
/// each skipped nested `%if` adds two. Like upstream, `%else` after an active
/// branch sets the counter to two, so a malformed later `%elif` is evaluated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Skip(usize);

impl Skip {
    const ACTIVE: Self = Self(0);

    /// The state after an evaluated `%if` or `%elif` condition.
    fn opened(active: bool) -> Self {
        Self(if active { 0 } else { 2 })
    }

    fn is_active(self) -> bool {
        self.0 == 0
    }

    fn on_else(&mut self) {
        if self.0 <= 2 {
            self.0 = 2 - self.0;
        }
    }

    fn on_endif(&mut self) {
        self.0 = self.0.saturating_sub(2);
    }

    /// Applies `%elif`, returning whether its condition must be evaluated.
    fn on_elif(&mut self) -> bool {
        match self.0 {
            0 => {
                self.0 = 1;
                false
            }
            2 => true,
            _ => false,
        }
    }

    /// Records a nested `%if` inside a skipped region.
    fn on_skipped_if(&mut self) {
        self.0 = self.0.saturating_add(2);
    }
}

fn pull_line<'a>(input: &mut &'a [u8]) -> Option<(&'a [u8], usize)> {
    if input.is_empty() {
        return None;
    }
    let length = input
        .iter()
        .position(|&b| b == b'\n')
        .unwrap_or(input.len());
    let consumed = length + usize::from(length < input.len());
    let line = &input[..length];
    *input = &input[consumed..];
    Some((line, consumed))
}

fn directive(line: &[u8]) -> Option<(&[u8], &[u8])> {
    let content = trim_start(line).strip_prefix(b"%")?;
    let end = content
        .iter()
        .position(|b| !b.is_ascii_alphanumeric() && *b != b'_')
        .unwrap_or(content.len());
    Some(content.split_at(end))
}

fn multiline_conditional(line: &[u8]) -> bool {
    let Some(inner) = line.strip_prefix(b"%{").and_then(|s| s.strip_suffix(b":")) else {
        return false;
    };
    let mut name = inner;
    while let Some(b'?' | b'!') = name.first() {
        name = &name[1..];
    }
    let name = name.strip_prefix(b"-").unwrap_or(name);
    !name.is_empty() && name.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

#[derive(Default)]
struct Balance {
    braces: usize,
    parens: usize,
    brackets: usize,
    continuation: bool,
    trailing_backslash: bool,
}

impl Balance {
    fn add(&mut self, mut line: &[u8]) {
        // Only the separator before this line has been seen so far.
        self.continuation = std::mem::take(&mut self.trailing_backslash);
        while let Some((&b, rest)) = line.split_first() {
            line = rest;
            match b {
                b'\\' => {
                    self.trailing_backslash = rest.is_empty();
                    line = rest.get(1..).unwrap_or_default();
                }
                b'%' => match rest {
                    [b'%', remaining @ ..] => line = remaining,
                    [b'{', remaining @ ..] => {
                        self.braces += 1;
                        line = remaining;
                    }
                    [b'(', remaining @ ..] => {
                        self.parens += 1;
                        line = remaining;
                    }
                    [b'[', remaining @ ..] => {
                        self.brackets += 1;
                        line = remaining;
                    }
                    _ => {}
                },
                b'{' if self.braces > 0 => self.braces += 1,
                b'(' if self.parens > 0 => self.parens += 1,
                b'[' if self.brackets > 0 => self.brackets += 1,
                b'}' => self.braces = self.braces.saturating_sub(1),
                b')' => self.parens = self.parens.saturating_sub(1),
                b']' => self.brackets = self.brackets.saturating_sub(1),
                _ => {}
            }
        }
    }

    fn more(&self) -> bool {
        self.continuation || self.braces != 0 || self.parens != 0 || self.brackets != 0
    }
}

fn trim_start(input: &[u8]) -> &[u8] {
    let start = input
        .iter()
        .position(|&b| !is_space(b))
        .unwrap_or(input.len());
    &input[start..]
}

fn trim_end(input: &[u8]) -> &[u8] {
    input
        .iter()
        .rposition(|&b| !is_space(b))
        .map_or(&input[..0], |end| &input[..=end])
}

fn trim(input: &[u8]) -> &[u8] {
    trim_end(trim_start(input))
}
