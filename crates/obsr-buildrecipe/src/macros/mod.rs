//! Isolated RPM macro tables and budgeted byte-string expansion.

mod budget;
mod builtin;
pub(crate) mod lua;
mod table;
#[cfg(kani)]
mod verification;

use std::{collections::HashMap, sync::Arc};

use bstr::BString;
use thiserror::Error;

use crate::{
    expr::{self, ExprError, Value, macro_token_len},
    perl::{is_space, split_ws},
};

pub use budget::ExpansionBudget;
pub use table::MacroTable;
pub(crate) use table::add_raw_macros;

use table::{Definition, name_byte, read_definition, trim_start};

const LOCAL_STEPS: usize = 1001; // Upstream checks `tries++ > 1000`.
const MAX_DEPTH: usize = 48;
const MAX_BYTES: usize = expr::MAX_BYTES;
const MAX_ARGUMENTS: usize = 4096;

pub(crate) struct ExpansionResult {
    pub(crate) output: BString,
    pub(crate) diagnostics: Vec<MacroError>,
    pub(crate) exhausted: bool,
}

pub(crate) fn first_diagnostic() -> impl FnMut(&MacroError) -> bool {
    let mut first = true;
    move |_: &MacroError| std::mem::take(&mut first)
}

/// A caller-supplied source of spec includes and raw RPM macro files.
///
/// No filesystem access is performed by this crate.
pub trait IncludeResolver {
    /// Returns the content for a directive argument, or `None` if not available.
    fn resolve(&self, name: &[u8]) -> Option<BString>;
}

/// A diagnostic reported during RPM macro expansion.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum MacroError {
    /// The upstream per-expansion step counter ran out.
    #[error("macro too deeply nested")]
    StepLimit,
    /// A global byte, step, or nesting budget ran out.
    #[error("macro expansion resource limit exceeded")]
    ResourceLimit,
    /// Shell expansion is prohibited in both config and spec mode.
    #[error("cannot expand %(...)")]
    ShellExpansion,
    /// A built-in is unavailable, such as `%load` without a resolver.
    #[error("unsupported builtin macro %{0}")]
    UnsupportedBuiltin(BString),
    /// An embedded expression or string function failed.
    #[error(transparent)]
    Expression(#[from] ExprError),
}

impl MacroTable {
    /// Expands one logical line and applies any macro definitions in it.
    ///
    /// # Errors
    /// Returns the first diagnostic if an expression fails, shell expansion is attempted,
    /// or expansion runs out of budget. Unknown ordinary macros stay literal.
    pub fn expand_line(&mut self, input: &[u8]) -> Result<BString, MacroError> {
        self.expand_line_with_budget(input, &mut ExpansionBudget::for_line())
    }

    /// Expands one logical line using both the line and shared document limits.
    ///
    /// The budget is charged for work already performed even if expansion fails.
    ///
    /// # Errors
    /// Returns the first diagnostic under the same rules as [`Self::expand_line`].
    pub fn expand_line_with_budget(
        &mut self,
        input: &[u8],
        budget: &mut ExpansionBudget,
    ) -> Result<BString, MacroError> {
        let result =
            self.expand_recovering(input, None, BareArgs::FirstLine, budget, first_diagnostic());
        result
            .diagnostics
            .into_iter()
            .next()
            .map_or(Ok(result.output), Err)
    }

    // Apply the caller's retention policy before accumulating errors in nested
    // expansions; a single logical line can produce many large diagnostics.
    pub(crate) fn expand_recovering(
        &mut self,
        input: &[u8],
        resolver: Option<&dyn IncludeResolver>,
        bare_args: BareArgs,
        budget: &mut ExpansionBudget,
        mut retain_diagnostic: impl FnMut(&MacroError) -> bool,
    ) -> ExpansionResult {
        let limits = budget.line_limits();
        let mut work = ExpansionBudget { ..limits };
        let mut expander = Expansion {
            table: self,
            resolver,
            bare_args,
            scopes: Vec::new(),
            diagnostics: Vec::new(),
            retain_diagnostic: &mut retain_diagnostic,
            work: &mut work,
        };
        let (output, exhausted) = match expander.fragment(input, Settings::default()) {
            Ok(output) => (output, false),
            Err(error) => {
                let exhausted = error == MacroError::ResourceLimit;
                expander.warn(error);
                (BString::from(b"MACRO"), exhausted)
            }
        };
        let diagnostics = expander.diagnostics;
        budget.settle(&limits, &work);
        ExpansionResult {
            output,
            diagnostics,
            exhausted,
        }
    }
}

#[derive(Clone, Copy, Default)]
struct Settings {
    local_steps: usize,
    depth: usize,
    quote: bool,
}

struct Expansion<'a, 'work> {
    table: &'a mut MacroTable,
    resolver: Option<&'a dyn IncludeResolver>,
    bare_args: BareArgs,
    scopes: Vec<Scope>,
    diagnostics: Vec<MacroError>,
    retain_diagnostic: &'work mut dyn FnMut(&MacroError) -> bool,
    work: &'work mut ExpansionBudget,
}

enum Input<'a> {
    Borrowed(&'a [u8]),
    Owned(Arc<BString>),
}

impl Input<'_> {
    fn bytes(&self) -> &[u8] {
        match self {
            Self::Borrowed(bytes) => bytes,
            Self::Owned(bytes) => bytes.as_slice(),
        }
    }
}

struct Frame<'a> {
    input: Input<'a>,
    offset: usize,
    last_brace: Option<usize>,
    scoped: bool,
}

impl<'a> Frame<'a> {
    fn new(input: Input<'a>, scoped: bool) -> Self {
        let last_brace = input.bytes().iter().rposition(|&b| b == b'}');
        Self {
            input,
            offset: 0,
            last_brace,
            scoped,
        }
    }
}

enum Arguments<'a> {
    Rest,
    Words(&'a [u8]),
    Alternate(&'a [u8]),
}

#[derive(Clone, Copy)]
pub(crate) enum BareArgs {
    FirstLine,
    Spec,
}

impl BareArgs {
    fn extract<'a>(self, rest: &'a [u8], prefix: &'a [u8]) -> &'a [u8] {
        let rest = trim_start(rest);
        match rest.iter().position(|&b| b == b'\n') {
            // Build/Rpm.pm's anchored match does not span an interior newline.
            // On failure, Perl's $1 still holds the text before the macro.
            Some(end) if matches!(self, Self::Spec) && end + 1 < rest.len() => prefix,
            Some(end) => &rest[..end],
            None => rest,
        }
    }
}

impl Arguments<'_> {
    fn alternate(&self) -> Option<&[u8]> {
        match self {
            Self::Alternate(bytes) => Some(bytes),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Test {
    Normal,
    Present,
    Absent,
}

impl Expansion<'_, '_> {
    fn fragment(&mut self, input: &[u8], settings: Settings) -> Result<BString, MacroError> {
        let depth = self.scopes.len();
        let result = self.fragment_inner(input, settings);
        self.scopes.truncate(depth);
        result
    }

    fn fragment_inner(
        &mut self,
        input: &[u8],
        mut settings: Settings,
    ) -> Result<BString, MacroError> {
        if settings.depth >= MAX_DEPTH || input.len() > MAX_BYTES {
            return Err(MacroError::ResourceLimit);
        }
        self.charge(input.len())?;
        if !input.contains(&b'%') {
            return Ok(BString::from(input));
        }

        let mut frames = vec![Frame::new(Input::Borrowed(input), false)];
        let mut out = Vec::new();
        while let Some(frame) = frames.last_mut() {
            let input = frame.input.bytes();
            let mut scan = frame.offset;
            let next = loop {
                let Some(percent) = input[scan..].iter().position(|&b| b == b'%') else {
                    break None;
                };
                let start = scan + percent;
                let token = &input[start..];
                if let Some(parts) =
                    token_parts(token, frame.last_brace.is_some_and(|end| end > start))
                {
                    break Some((start, token, parts));
                }
                scan = start + 1;
            };
            let Some((start, token, (length, spelling, args))) = next else {
                self.append(&mut out, &input[frame.offset..])?;
                if frame.scoped {
                    self.scopes.pop();
                }
                frames.pop();
                continue;
            };
            let prefix = &input[frame.offset..start];

            self.work.steps = self
                .work
                .steps
                .checked_sub(1)
                .ok_or(MacroError::ResourceLimit)?;
            self.charge(length)?;
            // Build/Rpm.pm checks tries before emitting the matched prefix.
            // A rejected prefix can itself contain part of a new macro.
            if settings.local_steps >= LOCAL_STEPS {
                self.warn(MacroError::StepLimit);
                self.append(&mut out, b"MACRO")?;
                frame.offset = input.len();
                continue;
            }
            self.append(&mut out, prefix)?;
            settings.local_steps += 1;
            let inner = Settings {
                depth: settings.depth + 1,
                ..settings
            };
            frame.offset = start + length;
            let rest = &input[frame.offset..];

            let (name, test) = test_prefix(spelling);
            let mut replacement = None;
            let mut scope = None;
            match name {
                b"%" if token.starts_with(b"%%") => self.append(&mut out, b"%")?,
                b"(" => {
                    self.warn(MacroError::ShellExpansion);
                    self.append(&mut out, b"MACRO")?;
                    frame.offset = input.len();
                }
                b"[" => {
                    frame.offset = input.len();
                    let expression = rest.strip_suffix(b"]").unwrap_or(rest);
                    let value = self.eval(expression, Some(inner))?;
                    self.append(&mut out, value.into_bytes().as_slice())?;
                }
                b"define" | b"global" => {
                    let body = match args {
                        Arguments::Rest => {
                            frame.offset = input.len();
                            rest
                        }
                        Arguments::Words(body) => body,
                        Arguments::Alternate(_) => b"",
                    };
                    if let Some((key, options, body)) = read_definition(body) {
                        let body = if name == b"global" {
                            self.fragment(body, inner)?
                        } else {
                            BString::from(body)
                        };
                        self.table.insert(key, options, body);
                    }
                }
                b"dnl" => {
                    frame.offset = rest
                        .iter()
                        .position(|&b| b == b'\n')
                        .map_or(input.len(), |p| frame.offset + p + 1);
                }
                _ => {
                    let builtin = builtin::is_builtin(name);
                    let entry = if builtin { None } else { self.lookup(name) };
                    if !builtin && entry.is_none() {
                        if test == Test::Normal {
                            self.append(&mut out, &token[..length])?;
                        } else if test == Test::Absent
                            && let Some(alt) = args.alternate()
                        {
                            replacement = Some(Arc::new(BString::from(alt)));
                        }
                    } else if test != Test::Absent {
                        if let Some(entry) = entry.as_ref().filter(|def| def.options.is_none()) {
                            replacement =
                                Some(match args.alternate().filter(|_| test == Test::Present) {
                                    Some(alt) => Arc::new(BString::from(alt)),
                                    None => Arc::clone(&entry.body),
                                });
                        } else {
                            let args = match args {
                                Arguments::Rest => {
                                    frame.offset = input.len();
                                    // Removing test modifiers clears the prior capture.
                                    let prefix = if name.len() == spelling.len() {
                                        prefix
                                    } else {
                                        b""
                                    };
                                    self.words(self.bare_args.extract(rest, prefix), inner)?
                                }
                                Arguments::Words(words) => self.words(words, inner)?,
                                Arguments::Alternate(alt) => vec![self.fragment(alt, inner)?],
                            };
                            if name == b"expand" {
                                if let Some(first) = args.into_iter().next() {
                                    replacement = Some(Arc::new(first));
                                }
                            } else if let Some(entry) = entry {
                                let options = entry
                                    .options
                                    .as_deref()
                                    .map_or(b"".as_slice(), |s| s.as_slice());
                                self.charge(options.len())?;
                                scope = Some(Scope::new(name, options, &args));
                                replacement = Some(entry.body);
                            } else {
                                let value = self.builtin(name, args, inner)?;
                                self.append(&mut out, value.as_slice())?;
                            }
                        }
                    }
                }
            }
            if let Some(body) = replacement {
                if body.len() > MAX_BYTES {
                    return Err(MacroError::ResourceLimit);
                }
                self.charge(body.len())?;
                if body.contains(&b'%') {
                    let scoped = scope.is_some();
                    if let Some(scope) = scope {
                        self.scopes.push(scope);
                    }
                    frames.push(Frame::new(Input::Owned(body), scoped));
                } else {
                    self.append(&mut out, body.as_slice())?;
                }
            }
        }
        Ok(out.into())
    }

    fn eval(&mut self, input: &[u8], settings: Option<Settings>) -> Result<Value, MacroError> {
        let mut context = ExpressionContext {
            expansion: self,
            settings,
        };
        Ok(match expr::parse_prefix(input, Some(&mut context)) {
            Ok((value, complete)) => {
                if !complete {
                    self.warn(MacroError::Expression(ExprError::Syntax));
                }
                value
            }
            Err(ExprError::Limit) => return Err(MacroError::ResourceLimit),
            Err(error) => {
                self.warn(error.into());
                Value::Str(BString::default())
            }
        })
    }

    fn words(&mut self, bytes: &[u8], mut settings: Settings) -> Result<Vec<BString>, MacroError> {
        settings.quote = true;
        let expanded = self.fragment(bytes, settings)?;
        let words: Vec<_> = split_ws(expanded.as_slice())
            .take(MAX_ARGUMENTS + 1)
            .map(unquote)
            .collect();
        if words.len() > MAX_ARGUMENTS {
            return Err(MacroError::ResourceLimit);
        }
        self.charge(words.len() * std::mem::size_of::<BString>())?;
        Ok(words)
    }

    fn lookup(&self, name: &[u8]) -> Option<Definition> {
        if let Some(body) = self.scopes.last().and_then(|scope| scope.0.get(name)) {
            return Some(Definition {
                body: Arc::clone(body),
                options: None,
            });
        }
        self.table.definitions.get(name).cloned()
    }

    fn defined(&self, name: &[u8]) -> bool {
        self.scopes
            .last()
            .is_some_and(|scope| scope.0.contains_key(name))
            || self.table.definitions.contains_key(name)
    }

    fn warn(&mut self, error: MacroError) {
        if (self.retain_diagnostic)(&error) {
            self.diagnostics.push(error);
        }
    }

    fn charge(&mut self, bytes: usize) -> Result<(), MacroError> {
        self.work.bytes = self
            .work
            .bytes
            .checked_sub(bytes)
            .ok_or(MacroError::ResourceLimit)?;
        Ok(())
    }

    fn charge_materialized_bytes(&mut self, bytes: usize) -> Result<(), MacroError> {
        self.work.charge_bytes(bytes)
    }

    fn append(&mut self, output: &mut Vec<u8>, bytes: &[u8]) -> Result<(), MacroError> {
        if output.len().saturating_add(bytes.len()) > MAX_BYTES {
            return Err(MacroError::ResourceLimit);
        }
        self.charge(bytes.len())?;
        output.extend_from_slice(bytes);
        Ok(())
    }
}

struct ExpressionContext<'expansion, 'table, 'work> {
    expansion: &'expansion mut Expansion<'table, 'work>,
    settings: Option<Settings>,
}

impl expr::Context for ExpressionContext<'_, '_, '_> {
    fn interpolate(&mut self, bytes: &[u8], expression_depth: usize) -> Result<BString, ExprError> {
        // A single depth limit covers alternating expression and macro recursion.
        let mut settings = self.settings.unwrap_or_default();
        settings.depth += expression_depth;
        self.expansion
            .fragment(bytes, settings)
            .map_err(|_| ExprError::Limit)
    }

    fn interpolation_enabled(&self) -> bool {
        self.settings.is_some()
    }

    fn lua(&mut self, name: &[u8], args: &[BString]) -> Result<BString, ExprError> {
        let result = lua::call(name, args, &mut self.expansion.work.lua_work)?;
        // Charge intermediate values even when only a small final value is emitted.
        self.expansion
            .charge_materialized_bytes(result.len())
            .map_err(|_| ExprError::Limit)?;
        Ok(result)
    }
}

fn test_prefix(name: &[u8]) -> (&[u8], Test) {
    let mut test = if matches!(name.first(), Some(b'?' | b'-')) {
        Test::Present
    } else {
        Test::Normal
    };
    if name.starts_with(b"!?") || name.starts_with(b"?!") {
        test = Test::Absent;
    }
    let offset = name
        .iter()
        .position(|b| !matches!(b, b'?' | b'!'))
        .unwrap_or(name.len());
    (&name[offset..], test)
}

fn token_parts(input: &[u8], has_brace: bool) -> Option<(usize, &[u8], Arguments<'_>)> {
    let first = *input.get(1)?;
    match first {
        b'%' | b'(' | b'[' => Some((2, &input[1..2], Arguments::Rest)),
        b'{' if has_brace && input.get(2) != Some(&b'}') => {
            let length = macro_token_len(input);
            let inner = &input[2..length];
            let inner = inner.strip_suffix(b"}").unwrap_or(inner);
            let delimiter = inner.iter().position(|&b| b == b':' || is_space(b));
            match delimiter {
                Some(at) if at > 0 => {
                    let arg = &inner[at + 1..];
                    let args = if inner[at] == b':' {
                        Arguments::Alternate(arg)
                    } else {
                        Arguments::Words(arg)
                    };
                    Some((length, &inner[..at], args))
                }
                _ => Some((length, inner, Arguments::Words(b""))),
            }
        }
        b'*' | b'#' => {
            let len = if input.starts_with(b"%**") { 3 } else { 2 };
            Some((len, &input[1..len], Arguments::Rest))
        }
        _ => {
            let mut begin = 1;
            while matches!(input.get(begin), Some(b'!' | b'?')) {
                begin += 1;
            }
            let end = begin + input[begin..].iter().take_while(|&&b| name_byte(b)).count();
            if begin == end {
                return None;
            }
            Some((end, &input[1..end], Arguments::Rest))
        }
    }
}

struct Scope(HashMap<BString, Arc<BString>>);

impl Scope {
    fn new(name: &[u8], options: &[u8], args: &[BString]) -> Self {
        let mut scope = Self(HashMap::new());
        scope.insert(b"0", name);
        scope.insert(b"**", &join_spaces(args));
        let mut takes_argument = [false; 256];
        for option in options.windows(2).filter(|pair| pair[1] == b':') {
            takes_argument[usize::from(option[0])] = true;
        }
        let mut i = 0;
        while let Some(option) = args.get(i).and_then(|word| word.strip_prefix(b"-")) {
            i += 1;
            if option == b"-" {
                break;
            }
            for (at, &flag) in option.iter().enumerate() {
                let key = [b'-', flag, b'*'];
                if takes_argument[usize::from(flag)] {
                    let mut value = &option[at + 1..];
                    if value.is_empty()
                        && let Some(next) = args.get(i)
                    {
                        value = next;
                        i += 1;
                    }
                    let mut spelling = key[..2].to_vec();
                    spelling.push(b' ');
                    spelling.extend_from_slice(value);
                    scope.insert(&key[..2], &spelling);
                    scope.insert(&key, value);
                    break;
                }
                scope.insert(&key[..2], &key[..2]);
            }
        }
        let rest = &args[i..];
        scope.insert(b"#", rest.len().to_string().as_bytes());
        for (i, word) in rest.iter().enumerate() {
            scope.insert((i + 1).to_string().as_bytes(), word);
        }
        scope.insert(b"*", &join_spaces(rest));
        scope
    }

    fn insert(&mut self, key: &[u8], value: &[u8]) {
        let mut literal = Vec::with_capacity(value.len());
        for &b in value {
            literal.push(b);
            if b == b'%' {
                literal.push(b);
            }
        }
        self.0.insert(BString::from(key), Arc::new(literal.into()));
    }
}

fn join_spaces(args: &[BString]) -> Vec<u8> {
    let mut joined = Vec::new();
    for (i, arg) in args.iter().enumerate() {
        if i > 0 {
            joined.push(b' ');
        }
        joined.extend_from_slice(arg);
    }
    joined
}

fn unquote(word: &[u8]) -> BString {
    if !word.contains(&0x1f) {
        return BString::from(word);
    }
    let mut arg = Vec::with_capacity(word.len());
    let mut bytes = word;
    let hex = |b| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    };
    while let Some((&b, rest)) = bytes.split_first() {
        bytes = rest;
        if b == 0x1f
            && let [hi, lo, tail @ ..] = rest
            && let (Some(hi), Some(lo)) = (hex(*hi), hex(*lo))
        {
            let decoded = hi * 16 + lo;
            if decoded != 0 {
                arg.push(decoded);
            }
            bytes = tail;
        } else {
            arg.push(b);
        }
    }
    arg.into()
}
