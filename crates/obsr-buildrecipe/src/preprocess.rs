//! Shared, in-memory preprocessing of project configs and RPM spec files.

use std::{borrow::Cow, collections::VecDeque, fmt, iter::FusedIterator, sync::Arc};

use bstr::BString;
use thiserror::Error;

use crate::{
    expr::{self, ExprError},
    macros::{
        BareArgs, ExpansionBudget, IncludeResolver, MacroError, MacroTable, first_diagnostic,
    },
    perl::{is_space, split_ws},
};

#[cfg(kani)]
mod verification;

const MAX_INCLUDES: usize = 10;
const MAX_INCLUDED_BYTES: usize = 4 * expr::MAX_BYTES;
pub(crate) const MAX_SPEC_BYTES: usize = 16 * expr::MAX_BYTES;
const MAX_SPEC_LINES: usize = 1024 * 1024;
const MAX_SPEC_TOKENS: usize = 8 * 1024 * 1024;
const MAX_SPEC_EXPANSION_BYTES: usize = 512 * expr::MAX_BYTES;
const MAX_SPEC_DIAGNOSTICS: usize = 4096;
const MAX_SPEC_DIAGNOSTIC_BYTES: usize = 1024 * 1024;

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
    /// Source label supplied by a config line marker or include.
    pub file: Option<Arc<BString>>,
    /// One-based source line, as adjusted by config `#!!line` markers.
    ///
    /// In strict spec parsing, generated and included lines inherit the current root line.
    pub number: usize,
    /// Logical line bytes before expansion, excluding the final LF.
    /// For a pending config join, this is just the current physical line.
    pub raw: BString,
    /// How the line was processed.
    pub kind: LineKind,
}

/// The information a recipe or config parser receives from the preprocessor.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum LineKind {
    /// The expanded line, or one protected `macros:\n` blob in config mode.
    Active(BString),
    /// The line was in a disabled conditional branch.
    Skipped,
    /// A conditional control with no directive text for the reader.
    Conditional,
    /// A physical config line read as a raw directive: the final line of an
    /// evaluated condition, or any line still awaiting continuation (even at EOF).
    /// `Build/Rpm.pm:844,857-875,918-945` leaves these entries unexpanded
    /// for the config reader in `Build.pm:394-406,445-552`.
    Unexpanded(BString),
    /// A spec condition whose argument was evaluated, regardless of its result.
    EvaluatedConditional,
}

/// Nonfatal preprocessing diagnostics, in input order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnostic {
    /// Source label supplied by a config line marker or include.
    pub file: Option<Arc<BString>>,
    /// One-based line number, or zero when no line is available.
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

impl Diagnostic {
    /// Formats a spec warning without decoding any byte-string payload as UTF-8.
    fn spec_bytes(&self) -> BString {
        use fmt::Write as _;

        let mut message = String::new();
        spec_warning_prefix(&mut message, self.line).expect("formatting into a String cannot fail");
        if let Some((prefix, payload)) = self.error.byte_payload() {
            message.push_str(prefix);
            let mut bytes = message.into_bytes();
            bytes.extend_from_slice(payload);
            return bytes.into();
        }
        write!(message, "{}", self.error).expect("formatting into a String cannot fail");
        message.into_bytes().into()
    }
}

fn spec_warning_prefix(out: &mut impl fmt::Write, line: usize) -> fmt::Result {
    if line == 0 {
        out.write_str("warning: spec file parser: ")
    } else {
        write!(out, "warning: spec file parser line {line}: ")
    }
}

/// The same retained prefix is budgeted across macro, preprocessing, and tag warnings.
#[derive(Default)]
pub(crate) struct SpecWarningBudget {
    retained: usize,
    bytes: usize,
    suppressed: usize,
}

impl SpecWarningBudget {
    fn reserve(&mut self, line: usize, detail_size: impl FnOnce() -> usize) -> bool {
        if self.suppressed == 0 && self.retained < MAX_SPEC_DIAGNOSTICS {
            let mut prefix = WarningSize::default();
            spec_warning_prefix(&mut prefix, line).expect("counting warning bytes cannot fail");
            let bytes = self.bytes + prefix.0 + detail_size();
            if bytes <= MAX_SPEC_DIAGNOSTIC_BYTES {
                self.bytes = bytes;
                self.retained += 1;
                return true;
            }
        }
        self.suppressed += 1;
        false
    }

    fn reserve_error(
        &mut self,
        line: usize,
        payload: Option<(&str, &[u8])>,
        display: fmt::Arguments<'_>,
    ) -> bool {
        self.reserve(line, || match payload {
            Some((prefix, bytes)) => prefix.len() + bytes.len(),
            None => {
                let mut size = WarningSize::default();
                fmt::write(&mut size, display).expect("counting warning bytes cannot fail");
                size.0
            }
        })
    }

    pub(crate) fn render_parts(&mut self, line: usize, parts: &[&[u8]]) -> Option<BString> {
        self.reserve(line, || parts.iter().map(|part| part.len()).sum())
            .then(|| {
                let mut prefix = String::new();
                spec_warning_prefix(&mut prefix, line)
                    .expect("formatting into a String cannot fail");
                let mut warning = BString::from(prefix);
                for part in parts {
                    warning.extend_from_slice(part);
                }
                warning
            })
    }
}

#[derive(Default)]
struct WarningSize(usize);

impl fmt::Write for WarningSize {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        self.0 += text.len();
        Ok(())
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
    /// Spec document processing exhausted a resource budget.
    #[error("spec preprocessing resource limit exceeded ({0})")]
    DocumentLimit(&'static str),
}

impl PreprocessError {
    pub(crate) fn byte_payload(&self) -> Option<(&'static str, &[u8])> {
        match self {
            Self::Macro(error) => macro_warning_payload(error),
            Self::Expression(error) => expr_warning_payload(error),
            _ => None,
        }
    }
}

fn macro_warning_payload(error: &MacroError) -> Option<(&'static str, &[u8])> {
    match error {
        MacroError::UnsupportedBuiltin(name) => Some(("unsupported builtin macro %", name)),
        MacroError::Expression(error) => expr_warning_payload(error),
        _ => None,
    }
}

fn expr_warning_payload(error: &ExprError) -> Option<(&'static str, &[u8])> {
    match error {
        ExprError::Ternary(input) => Some(("syntax error while parsing ternary in ", input)),
        ExprError::UnsupportedFunction(name) => Some(("unsupported expression function ", name)),
        ExprError::UnsupportedLua(name) => Some(("unsupported lua macro ", name)),
        _ => None,
    }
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
    joining: Option<Multiline<'input>>,
    diagnostics: Vec<Diagnostic>,
    spec_warnings: SpecWarningBudget,
    resolver: Option<&'input dyn IncludeResolver>,
    build_flavor: &'input [u8],
    obs_package: &'input [u8],
    spec: Option<SpecBudget>,
    includes: usize,
    included_bytes: usize,
    done: bool,
}

struct SpecBudget {
    input_len: usize,
    lines: usize,
    include_bytes: usize,
    exhausted: bool,
}

impl SpecBudget {
    fn new(input_len: usize) -> Self {
        Self {
            input_len,
            lines: MAX_SPEC_LINES,
            include_bytes: MAX_INCLUDED_BYTES,
            exhausted: false,
        }
    }
}

#[derive(Debug, Clone, Default)]
struct Source {
    file: Option<Arc<BString>>,
    number: usize,
    include_depth: usize,
}

impl Source {
    fn diagnostic(&self, error: PreprocessError) -> Diagnostic {
        Diagnostic {
            file: self.file.clone(),
            line: self.number,
            error,
        }
    }
}

#[derive(Clone)]
struct InputLine<'a> {
    bytes: Cow<'a, [u8]>,
    source: Source,
    generated: bool,
}

enum Pulled<'a> {
    Logical(InputLine<'a>),
    NeededForBuild(InputLine<'a>),
    MacroBlock(InputLine<'a>),
    Verbatim(InputLine<'a>),
}

struct Pending {
    bytes: BString,
    offset: usize,
    source: Source,
    generated: bool,
}

struct Multiline<'a> {
    line: InputLine<'a>,
    rule: JoinRule,
}

enum JoinRule {
    Definition,
    Condition(Balance),
}

impl Multiline<'_> {
    fn add(&mut self, next: InputLine<'_>) -> bool {
        let bytes = self.line.bytes.to_mut();
        if matches!(self.rule, JoinRule::Definition) {
            bytes.pop();
        }
        bytes.push(b'\n');
        bytes.extend_from_slice(&next.bytes);
        self.line.source = next.source;
        match &mut self.rule {
            JoinRule::Definition => bytes.ends_with(b"\\"),
            JoinRule::Condition(balance) => {
                balance.add(&next.bytes);
                balance.more()
            }
        }
    }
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
            joining: None,
            diagnostics: Vec::new(),
            spec_warnings: SpecWarningBudget::default(),
            resolver: None,
            build_flavor: b"",
            obs_package: b"@OBS_PACKAGE@",
            spec: None,
            includes: 0,
            included_bytes: 0,
            done: false,
        }
    }

    /// Stops spec parsing on any safety limit that would otherwise lose data.
    ///
    /// In addition to the shared expansion budget, strict parsing permits 16 MiB
    /// of input, 4 MiB from `%include`, 1,048,576 line steps (including generated
    /// lines and continuations), 8,388,608 expansion tokens, and 512 MiB of
    /// expansion bytes. Lua work is limited by the shared budget. Diagnostics
    /// retain only the first 4,096 messages or 1 MiB of warning text, whichever
    /// comes first, without stopping parsing.
    pub(crate) fn with_strict_spec_limits(mut self) -> Self {
        debug_assert_eq!(self.mode, Mode::Spec, "strict limits are for spec parsing");
        self.budget = ExpansionBudget::for_spec(self.input.len());
        self.spec = Some(SpecBudget::new(self.input.len()));
        if self.input.len() > MAX_SPEC_BYTES {
            self.warn(
                &Source::default(),
                PreprocessError::DocumentLimit("input bytes"),
            );
        }
        self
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
    /// Spec diagnostics are truncated to the retained prefix at the budget limit.
    pub fn diagnostics(&self) -> &[Diagnostic] {
        &self.diagnostics
    }

    pub(crate) fn drain_spec_diagnostics(&mut self) -> impl Iterator<Item = BString> + '_ {
        self.diagnostics
            .drain(..)
            .map(|diagnostic| diagnostic.spec_bytes())
    }

    pub(crate) fn suppressed_diagnostics(&self) -> usize {
        self.spec_warnings.suppressed
    }

    pub(crate) fn resource_limit_reached(&self) -> bool {
        self.spec.as_ref().is_some_and(|spec| spec.exhausted)
    }

    pub(crate) fn spec_usage(&self) -> (usize, usize, usize, usize, usize, usize) {
        let spec = self
            .spec
            .as_ref()
            .expect("only spec mode meters document work");
        let (tokens, bytes, lua) = self.budget.spec_usage(spec.input_len);
        (
            MAX_SPEC_LINES - spec.lines,
            MAX_INCLUDED_BYTES - spec.include_bytes,
            tokens,
            bytes,
            lua,
            self.spec_warnings.retained + self.spec_warnings.suppressed,
        )
    }

    pub(crate) fn macros(&self) -> &MacroTable {
        &self.macros
    }

    pub(crate) fn spec_context(&mut self) -> (&mut MacroTable, &mut SpecWarningBudget) {
        (&mut self.macros, &mut self.spec_warnings)
    }

    fn warn(&mut self, source: &Source, error: impl Into<PreprocessError>) {
        let error = error.into();
        if let Some(spec) = &mut self.spec {
            if spec.exhausted {
                return;
            }
            if matches!(
                error,
                PreprocessError::DocumentLimit(_)
                    | PreprocessError::Macro(MacroError::ResourceLimit)
                    | PreprocessError::Expression(ExprError::Limit)
            ) {
                spec.exhausted = true;
                self.done = true;
            }
        }
        if self.mode == Mode::Config
            || self.spec_warnings.reserve_error(
                source.number,
                error.byte_payload(),
                format_args!("{error}"),
            )
        {
            self.diagnostics.push(source.diagnostic(error));
        }
    }

    fn enforce_strict_expansion_limits(&mut self, source: &Source) {
        if let Some(spec) = &self.spec
            && !spec.exhausted
        {
            let (tokens, bytes, _) = self.budget.spec_usage(spec.input_len);
            if tokens > MAX_SPEC_TOKENS {
                self.warn(source, PreprocessError::DocumentLimit("expansion tokens"));
            } else if bytes > MAX_SPEC_EXPANSION_BYTES {
                self.warn(source, PreprocessError::DocumentLimit("expansion bytes"));
            }
        }
    }

    fn pull(&mut self) -> Option<InputLine<'input>> {
        if self.done {
            return None;
        }
        let line = self.pull_physical()?;
        if let Some(spec) = &mut self.spec {
            if spec.lines == 0 {
                self.warn(&line.source, PreprocessError::DocumentLimit("line steps"));
                return None;
            }
            spec.lines -= 1;
        }
        Some(line)
    }

    fn pull_physical(&mut self) -> Option<InputLine<'input>> {
        while let Some(pending) = self.pending.front_mut() {
            if let Some((bytes, consumed)) = pull_line(&mut &pending.bytes[pending.offset..]) {
                let source = pending.source.clone();
                if self.spec.is_none() && !pending.generated {
                    pending.source.number += 1;
                }
                pending.offset += consumed;
                let line = InputLine {
                    bytes: Cow::Owned(bytes.to_vec()),
                    source,
                    generated: pending.generated,
                };
                // Build/Rpm.pm:825-827 resets on shifting the last queued
                // line, before interpreting it, including macro output.
                if self.spec.is_some() && pending.offset == pending.bytes.len() {
                    self.pending.pop_front();
                    if self.pending.is_empty() {
                        self.includes = 0;
                    }
                }
                return Some(line);
            }
            self.pending.pop_front();
        }
        if self.spec.is_none() {
            self.includes = 0;
        }
        self.included_bytes = 0;
        let (bytes, _) = pull_line(&mut self.input)?;
        self.source.number = self.source.number.saturating_add(1);
        Some(InputLine {
            bytes: Cow::Borrowed(bytes),
            source: self.source.clone(),
            generated: false,
        })
    }

    fn pull_logical(&mut self) -> Option<Pulled<'input>> {
        while let Some(line) = self.pull() {
            if (self.spec.is_some() || self.mode == Mode::Config)
                && needed_for_build(&line.bytes).is_some()
            {
                if self.spec.is_some() {
                    return Some(Pulled::NeededForBuild(line));
                }
                continue;
            }
            let config_source = self.mode == Mode::Config && !line.generated;
            // Config blocks are separate entries even in the middle of a join.
            if config_source && trim(&line.bytes).eq_ignore_ascii_case(b"macros:") {
                return Some(Pulled::MacroBlock(line));
            }
            let verbatim = if let Some(mut joined) = self.joining.take() {
                let physical = config_source.then(|| line.clone());
                if !joined.add(line) {
                    return Some(Pulled::Logical(joined.line));
                }
                self.joining = Some(joined);
                physical
            } else if !line.generated
                && let Some(rule) = join_rule(&line.bytes)
            {
                let physical = config_source.then(|| line.clone());
                self.joining = Some(Multiline { line, rule });
                physical
            } else {
                return Some(Pulled::Logical(line));
            };
            if let Some(physical) = verbatim {
                return Some(Pulled::Verbatim(physical));
            }
        }
        None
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

    fn expand(&mut self, input: &[u8], source: &Source) -> BString {
        let warnings = &mut self.spec_warnings;
        let mode = self.mode;
        let bare_args = match mode {
            Mode::Config => BareArgs::FirstLine,
            Mode::Spec => BareArgs::Spec,
        };
        let mut retain_first = first_diagnostic();
        let expanded = self.macros.expand_recovering(
            input,
            self.resolver,
            bare_args,
            &mut self.budget,
            |error| match mode {
                Mode::Config => retain_first(error),
                Mode::Spec => warnings.reserve_error(
                    source.number,
                    macro_warning_payload(error),
                    format_args!("{error}"),
                ),
            },
        );
        self.diagnostics.extend(
            expanded
                .diagnostics
                .into_iter()
                .map(|error| source.diagnostic(error.into())),
        );
        if expanded.exhausted
            && let Some(spec) = &mut self.spec
        {
            spec.exhausted = true;
            self.done = true;
        }
        self.enforce_strict_expansion_limits(source);
        if self.done {
            return expanded.output;
        }
        self.split_generated(expanded.output, source)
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
                            self.warn(source, MacroError::ResourceLimit);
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
                    self.warn(source, MacroError::ResourceLimit);
                    return BString::from(b"MACRO");
                }
                output.extend_from_slice(&rest[..at]);
                output.extend_from_slice(replaced.1);
                rest = &rest[at + replaced.0..];
            }
            if let Some(mut output) = result {
                if output.len().saturating_add(rest.len()) > expr::MAX_BYTES {
                    self.warn(source, MacroError::ResourceLimit);
                    return BString::from(b"MACRO");
                }
                if self.spec.is_some()
                    && let Err(error) = self.budget.charge_bytes(output.len() + rest.len())
                {
                    self.warn(source, error);
                    return BString::from(b"MACRO");
                }
                self.enforce_strict_expansion_limits(source);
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
                            self.warn(source, ExprError::Syntax);
                        }
                        value.truthy()
                    }
                    Err(error) => {
                        self.warn(source, error);
                        false
                    }
                };
                self.enforce_strict_expansion_limits(source);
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
            .macros()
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
        if self.includes >= MAX_INCLUDES || source.include_depth >= MAX_INCLUDES {
            self.warn(source, PreprocessError::IncludeLimit);
            return;
        }
        // Build/Rpm.pm:977-983 counts unsuccessful attempts as well.
        self.includes += 1;
        let Some(mut raw) = resolver.resolve(name) else {
            return;
        };
        let charged = self.budget.charge_bytes(raw.len());
        if let Some(spec) = &mut self.spec {
            let Some(remaining) = spec.include_bytes.checked_sub(raw.len()) else {
                self.warn(source, PreprocessError::DocumentLimit("included bytes"));
                return;
            };
            spec.include_bytes = remaining;
        } else {
            self.included_bytes = self.included_bytes.saturating_add(raw.len());
            if self.included_bytes > MAX_INCLUDED_BYTES {
                self.warn(source, MacroError::ResourceLimit);
                return;
            }
        }
        if let Err(error) = charged {
            self.warn(source, error);
            return;
        }
        self.enforce_strict_expansion_limits(source);
        if self.done {
            return;
        }
        let source = if self.spec.is_some() {
            // Perl split("\n", $data) drops trailing empty fields.
            while raw.last() == Some(&b'\n') {
                raw.pop();
            }
            if raw.is_empty() {
                return;
            }
            Source {
                include_depth: source.include_depth + 1,
                ..source.clone()
            }
        } else {
            Source {
                file: Some(Arc::new(BString::from(name))),
                number: 1,
                ..Source::default()
            }
        };
        self.pending.push_front(Pending {
            bytes: raw,
            offset: 0,
            source,
            generated: false,
        });
    }

    fn next_line(&mut self) -> Option<Line> {
        while let Some(pulled) = self.pull_logical() {
            let line = match pulled {
                Pulled::Logical(line) => line,
                Pulled::NeededForBuild(line) => {
                    let expanded = BString::from(line.bytes.as_ref());
                    return Some(line.finish(LineKind::Active(expanded)));
                }
                Pulled::MacroBlock(line) => {
                    let blob = self.macro_blob();
                    return Some(line.finish(if self.skip.is_active() {
                        LineKind::Active(blob)
                    } else {
                        LineKind::Skipped
                    }));
                }
                Pulled::Verbatim(line) => {
                    let raw = BString::from(line.bytes.as_ref());
                    return Some(line.finish(LineKind::Unexpanded(raw)));
                }
            };
            if trim_start(&line.bytes).starts_with(b"#") && !line.bytes.starts_with(b"#!") {
                if self.mode == Mode::Spec
                    && self.spec.is_none()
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
            if self.done {
                return None;
            }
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
                            if self.done {
                                return None;
                            }
                            expanded = self.substitute(expanded, &line.source);
                            if self.done {
                                return None;
                            }
                            if let Some((keyword, args)) = directive(&expanded)
                                && self.open_conditional(keyword, args, &line.source)
                            {
                                return Some(line.finish(self.evaluated_conditional()));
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
            if self.done {
                return None;
            }
            if expanded.iter().enumerate().any(|(i, &b)| {
                b == b'%'
                    && directive(&expanded[i..]).is_some_and(|(keyword, args)| {
                        !keyword.starts_with(b"el")
                            && self.open_conditional(keyword, args, &line.source)
                    })
            }) {
                let kind = if self.mode == Mode::Config && !line.generated {
                    let raw = line
                        .bytes
                        .rsplit(|&b| b == b'\n')
                        .next()
                        .unwrap_or_default();
                    LineKind::Unexpanded(BString::from(raw))
                } else {
                    self.evaluated_conditional()
                };
                return Some(line.finish(kind));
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
        self.joining = None;
        self.done = true;
        None
    }

    fn evaluated_conditional(&self) -> LineKind {
        if self.spec.is_some() {
            LineKind::EvaluatedConditional
        } else {
            LineKind::Conditional
        }
    }
}

impl Iterator for Preprocessor<'_> {
    type Item = Line;

    fn next(&mut self) -> Option<Line> {
        let line = self.next_line();
        if self.resource_limit_reached() {
            None
        } else {
            line
        }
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

/// Matches `neededforbuild` against an unjoined line, before any macro expansion.
pub(crate) fn needed_for_build(line: &[u8]) -> Option<&[u8]> {
    let rest = trim_start(line.strip_prefix(b"#")?).strip_prefix(b"neededforbuild")?;
    let rest = trim_start(rest);
    (!rest.is_empty()).then_some(rest)
}

fn join_rule(line: &[u8]) -> Option<JoinRule> {
    if line.ends_with(b"\\")
        && matches!(directive(line), Some((b"define" | b"global", args)) if args.first().is_some_and(|&b| is_space(b)))
    {
        return Some(JoinRule::Definition);
    }
    if multiline_conditional(trim(line)) {
        let mut balance = Balance::default();
        balance.add(line);
        return balance.more().then_some(JoinRule::Condition(balance));
    }
    None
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_config_emits_physical_lines_awaiting_continuation() {
        let input = b"%define foo a \\\nPrefer: b \\\nc\n%{?x:\nPrefer: m\n";
        let lines = |mode| {
            Preprocessor::new(input, MacroTable::new(), mode)
                .map(|line| (line.number, line.kind))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            lines(Mode::Config),
            [
                (1, LineKind::Unexpanded("%define foo a \\".into())),
                (2, LineKind::Unexpanded("Prefer: b \\".into())),
                (3, LineKind::Active("".into())),
                (4, LineKind::Unexpanded("%{?x:".into())),
                (5, LineKind::Unexpanded("Prefer: m".into())),
            ]
        );
        assert_eq!(lines(Mode::Spec), [(3, LineKind::Active("".into()))]);
    }

    #[test]
    fn config_macro_block_is_one_entry_outside_the_join() {
        let input = b"%define foo a \\\nmacros:\nX\n:macros\nb\n";
        let mut pp = Preprocessor::new(input, MacroTable::new(), Mode::Config);
        let lines: Vec<_> = pp.by_ref().map(|line| (line.number, line.kind)).collect();
        assert_eq!(
            lines,
            [
                (1, LineKind::Unexpanded("%define foo a \\".into())),
                (2, LineKind::Active("macros:\nX\n".into())),
                (3, LineKind::Active("".into())),
            ]
        );
        assert_eq!(pp.macros().body(b"foo"), Some(b"a \nb".as_slice()));
    }

    #[test]
    fn config_needed_for_build_does_not_end_the_join() {
        let input = b"%define foo a \\\n#neededforbuild x\nb\n";
        let mut pp = Preprocessor::new(input, MacroTable::new(), Mode::Config);
        let lines: Vec<_> = pp.by_ref().map(|line| (line.number, line.kind)).collect();
        assert_eq!(
            lines,
            [
                (1, LineKind::Unexpanded("%define foo a \\".into())),
                (3, LineKind::Active("".into())),
            ]
        );
        assert_eq!(pp.macros().body(b"foo"), Some(b"a \nb".as_slice()));
    }

    #[test]
    fn config_keeps_source_conditions_but_not_generated_ones() {
        let input = b"  Prefer: a %if 1\n%if 0\nx\n%endif\n";
        let kinds: Vec<_> = Preprocessor::new(input, MacroTable::new(), Mode::Config)
            .map(|line| line.kind)
            .collect();
        assert_eq!(
            kinds,
            [
                LineKind::Unexpanded("  Prefer: a %if 1".into()),
                LineKind::Unexpanded("%if 0".into()),
                LineKind::Skipped,
                LineKind::Conditional,
            ]
        );

        let input = b"%define two Prefer: one\\\nPrefer: two %if 0\n%two\nPrefer: three\n";
        let mut lines = Preprocessor::new(input, MacroTable::new(), Mode::Config);
        let generated = lines.find(|line| line.raw == b"Prefer: two %if 0");
        assert_eq!(generated.map(|line| line.kind), Some(LineKind::Conditional));
        assert_eq!(lines.next().map(|line| line.kind), Some(LineKind::Skipped));
    }

    #[test]
    fn spec_reports_only_conditions_that_were_evaluated() {
        let input = b"%if 0\n%if 1\n%elif 1\n%endif\n%elif 1\n\
                      Name: yes\n%elif 1\n%else\nName: no\n%endif\n";
        let kinds: Vec<_> = Preprocessor::new(input, MacroTable::new(), Mode::Spec)
            .with_strict_spec_limits()
            .map(|line| line.kind)
            .collect();
        assert_eq!(
            kinds,
            [
                LineKind::EvaluatedConditional,
                LineKind::Skipped,
                LineKind::Conditional,
                LineKind::Conditional,
                LineKind::EvaluatedConditional,
                LineKind::Active(BString::from(b"Name: yes")),
                LineKind::Conditional,
                LineKind::Conditional,
                LineKind::Skipped,
                LineKind::Conditional,
            ]
        );
    }

    #[test]
    fn needed_for_build_is_taken_out_of_a_join_without_discarding_the_continuation() {
        let input = b"%define title first\\\n\
                      #neededforbuildfallback\n\
                      second\n\
                      #neededforbuild \t\n\
                      \x20#neededforbuild ignored\n\
                      %title\n";
        let mut pp =
            Preprocessor::new(input, MacroTable::new(), Mode::Spec).with_strict_spec_limits();
        let needed = pp.next().expect("neededforbuild inside a continuation");
        assert_eq!(needed.number, 2);
        assert_eq!(needed_for_build(&needed.raw), Some(b"fallback".as_slice()));
        let definition = pp.next().expect("definition completed");
        assert_eq!(definition.number, 3);
        let expanded: Vec<_> = pp.map(|line| (line.number, line.kind)).collect();
        assert_eq!(
            expanded,
            [
                (6, LineKind::Active(BString::from(b"first"))),
                (6, LineKind::Active(BString::from(b"second"))),
            ]
        );
    }

    #[test]
    fn spec_warnings_use_physical_root_locations_and_include_depth_is_recoverable() {
        struct Includes;
        impl IncludeResolver for Includes {
            fn resolve(&self, name: &[u8]) -> Option<BString> {
                match name {
                    b"warn" => Some(BString::from(b"# comment\n#!test %(ignored)\n")),
                    b"recurse" => Some(BString::from(b"%include recurse\n")),
                    _ => None,
                }
            }
        }
        let input =
            b"# comment\n#!test %(ignored)\n%include warn\n%include recurse\nName: recovered\n";
        let mut pp = Preprocessor::new(input, MacroTable::new(), Mode::Spec)
            .with_strict_spec_limits()
            .with_include_resolver(&Includes);
        let name = pp.by_ref().last().expect("root line after nested includes");
        assert_eq!(name.number, 5);
        assert_eq!(
            name.kind,
            LineKind::Active(BString::from(b"Name: recovered"))
        );
        assert!(!pp.resource_limit_reached());
        assert_eq!(
            pp.diagnostics()
                .iter()
                .map(Diagnostic::spec_bytes)
                .collect::<Vec<_>>(),
            [
                "warning: spec file parser line 2: cannot expand %(...)",
                "warning: spec file parser line 3: cannot expand %(...)",
                "warning: spec file parser line 4: %include statment level too high, ignored",
            ]
            .map(BString::from)
        );
    }

    #[test]
    fn spec_line_budget_counts_continuations_and_discards_an_incomplete_line() {
        let mut pp = Preprocessor::new(
            b"%define title first\\\nsecond\\\nthird\n",
            MacroTable::new(),
            Mode::Spec,
        )
        .with_strict_spec_limits();
        pp.spec.as_mut().expect("spec budget").lines = 2;
        assert_eq!(pp.next(), None);
        assert!(pp.resource_limit_reached());
        assert_eq!(
            pp.diagnostics().last().map(|diagnostic| &diagnostic.error),
            Some(&PreprocessError::DocumentLimit("line steps"))
        );
        assert_eq!(pp.macros().body(b"title"), None);
    }

    #[test]
    fn setting_a_macro_body_keeps_parameter_options() {
        let mut pp = Preprocessor::new(
            b"Release: %release -x selected\n",
            MacroTable::from_definitions(&[BString::from(b"%define release(x:) old")]),
            Mode::Spec,
        )
        .with_strict_spec_limits();
        pp.spec_context()
            .0
            .set_body(b"release", BString::from(b"%{-x*}"));
        assert_eq!(
            pp.next().expect("release line").kind,
            LineKind::Active(BString::from(b"Release: selected"))
        );
    }
}
