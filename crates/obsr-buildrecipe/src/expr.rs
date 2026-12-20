//! Evaluation of the expression language used in obs-build `%if` and `%[...]`.

use std::cmp::Ordering;

use bstr::BString;
use thiserror::Error;

pub use crate::perl::PerlNum;

use crate::{
    macros::lua,
    perl::is_space,
    version::{self, VersionMode},
};

#[cfg(kani)]
mod verification;

pub(crate) const MAX_BYTES: usize = 1024 * 1024;
const MAX_DEPTH: usize = 64;

/// An expression result, preserving its upstream comparison and truthiness category.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    /// A number.
    Num(PerlNum),
    /// A byte string.
    Str(BString),
    /// A version compared using RPM's sorting rules.
    Ver(BString),
}

impl Value {
    /// Tests an operand as obs-build does. Versions are false in boolean contexts.
    pub fn truthy(&self) -> bool {
        match self {
            Self::Num(n) => n.as_float() != 0.0,
            Self::Str(s) => !s.is_empty(),
            Self::Ver(_) => false,
        }
    }

    /// Converts a result to the bytes produced by `%[...]`.
    pub fn into_bytes(self) -> BString {
        match self {
            Self::Num(n) => BString::from(n.to_string()),
            Self::Str(s) | Self::Ver(s) => s,
        }
    }

    fn number(&self, operator: &'static str) -> Result<PerlNum, ExprError> {
        match *self {
            Self::Num(n) => Ok(n),
            _ => Err(ExprError::NotNumber(operator)),
        }
    }
}

/// A syntax, evaluation, or resource error in an RPM expression.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum ExprError {
    /// The input is not a full expression.
    #[error("syntax error in expression")]
    Syntax,
    /// A parenthesized expression was not terminated.
    #[error("unmatched (")]
    Parenthesis,
    /// A function argument list was not terminated.
    #[error("unmatched function (")]
    FunctionParenthesis,
    /// A ternary expression is missing its alternate.
    #[error("syntax error while parsing ternary in {0}")]
    Ternary(BString),
    /// An operator that requires two identical characters was only half present.
    #[error("syntax error while parsing {0}{0}")]
    IncompleteOperator(char),
    /// An arithmetic operator was applied to a string or version.
    #[error("argument of {0} is not a number")]
    NotNumber(&'static str),
    /// A slash operator's denominator was zero.
    #[error("division by zero")]
    DivideByZero,
    /// The requested function is outside the supported syntax.
    #[error("unsupported expression function {0}")]
    UnsupportedFunction(BString),
    /// An unimplemented Lua string operation was requested.
    #[error("unsupported lua macro {0}")]
    UnsupportedLua(BString),
    /// A Lua substitution uses an invalid pattern.
    #[error("gsub macro: invalid pattern")]
    Pattern,
    /// The expression was too deeply nested or produced too many bytes.
    #[error("expression resource limit exceeded")]
    Limit,
}

/// Evaluates an expression without macro expansion.
///
/// # Errors
/// Returns an error for invalid syntax, invalid operations, or resource exhaustion.
pub fn evaluate(input: &[u8]) -> Result<Value, ExprError> {
    let (value, complete) = parse_prefix(input, None)?;
    if complete {
        Ok(value)
    } else {
        Err(ExprError::Syntax)
    }
}

pub(crate) trait Context {
    fn interpolate(&mut self, bytes: &[u8], depth: usize) -> Result<BString, ExprError>;
    fn interpolation_enabled(&self) -> bool;
    fn lua(&mut self, name: &[u8], args: &[BString]) -> Result<BString, ExprError>;
}

pub(crate) fn parse_prefix(
    input: &[u8],
    context: Option<&mut dyn Context>,
) -> Result<(Value, bool), ExprError> {
    if input.len() > MAX_BYTES {
        return Err(ExprError::Limit);
    }
    let mut parser = Parser {
        rest: input,
        context,
        work: lua::WORK_BUDGET,
    };
    let value = parser.expression(0, 0, true)?;
    parser.whitespace();
    Ok((value, parser.rest.is_empty()))
}

struct Parser<'input, 'context> {
    rest: &'input [u8],
    context: Option<&'context mut dyn Context>,
    work: usize,
}

impl Parser<'_, '_> {
    fn interpolation_enabled(&self) -> bool {
        self.context
            .as_deref()
            .is_some_and(Context::interpolation_enabled)
    }

    fn whitespace(&mut self) {
        self.take_while(is_space);
    }

    fn take_while(&mut self, predicate: impl Fn(u8) -> bool) -> &[u8] {
        let end = self
            .rest
            .iter()
            .position(|&b| !predicate(b))
            .unwrap_or(self.rest.len());
        let (taken, rest) = self.rest.split_at(end);
        self.rest = rest;
        taken
    }

    fn consume(&mut self, prefix: &[u8]) -> bool {
        if let Some(rest) = self.rest.strip_prefix(prefix) {
            self.rest = rest;
            true
        } else {
            false
        }
    }

    fn expression(&mut self, precedence: u8, depth: usize, live: bool) -> Result<Value, ExprError> {
        if depth >= MAX_DEPTH {
            return Err(ExprError::Limit);
        }
        self.whitespace();
        let original = self.rest;
        let mut left = self.operand(depth, live)?;
        if precedence >= 6 {
            return Ok(left);
        }
        loop {
            self.whitespace();
            if self.rest.starts_with(b"?") && precedence <= 1 {
                self.rest = &self.rest[1..];
                let test = left.truthy();
                let yes = self.expression(1, depth + 1, live && test)?;
                if !self.consume(b":") {
                    return Err(ExprError::Ternary(BString::from(original)));
                }
                let no = self.expression(1, depth + 1, live && !test)?;
                left = if test { yes } else { no };
                continue;
            }
            let Some((op, n, width)) = Operator::read(self.rest) else {
                if let Some(b @ (b'=' | b'&' | b'|')) = self.rest.first() {
                    return Err(ExprError::IncompleteOperator(char::from(*b)));
                }
                break;
            };
            // Build::Rpm lets multiplication/division through at their own precedence.
            // Thus `8 / 4 / 2` is `8 / (4 / 2)`, unlike subtraction.
            if precedence >= n && n != 5 {
                break;
            }
            self.rest = &self.rest[width..];
            let selected = match op {
                Operator::And => left.truthy(),
                Operator::Or => !left.truthy(),
                _ => true,
            };
            let right = self.expression(n, depth + 1, live && selected)?;
            if selected {
                left = op.apply(left, right)?;
            }
        }
        Ok(left)
    }

    fn operand(&mut self, depth: usize, live: bool) -> Result<Value, ExprError> {
        if self.consume(b"(") {
            let value = self.expression(0, depth + 1, live)?;
            return if self.consume(b")") {
                Ok(value)
            } else {
                Err(ExprError::Parenthesis)
            };
        }
        if self.consume(b"!") {
            let value = self.expression(6, depth + 1, live)?;
            return Ok(boolean(!value.truthy()));
        }
        if self.consume(b"-") {
            let n = self.expression(6, depth + 1, live)?.number("-")?;
            return Ok(Value::Num(match n {
                PerlNum::Int(i) => i
                    .checked_neg()
                    .map_or_else(|| PerlNum::Float(-(i as f64)), PerlNum::Int),
                PerlNum::Float(f) => PerlNum::Float(-f),
            }));
        }
        // Build/Rpm.pm:117 falls through to a bareword without a closing quote.
        if self.rest.starts_with(b"v\"") && self.rest[2..].contains(&b'"') {
            self.rest = &self.rest[2..];
            return self.quoted(b'v', live, depth).map(Value::Ver);
        }
        if self.consume(b"\"") {
            return self.quoted(b'"', live, depth).map(Value::Str);
        }
        if self.rest.first().is_some_and(u8::is_ascii_digit)
            || (self.interpolation_enabled() && self.rest.starts_with(b"%"))
        {
            let end = self
                .rest
                .iter()
                .position(|b| !b.is_ascii_digit())
                .unwrap_or(self.rest.len());
            return if self.interpolation_enabled() && (!live || self.rest.get(end) == Some(&b'%')) {
                let token = self.interpolated(b'0', u8::is_ascii_digit, live, depth)?;
                Ok(Value::Num(PerlNum::from_prefix(token.as_slice())))
            } else {
                let (digits, rest) = self.rest.split_at(end);
                self.rest = rest;
                Ok(Value::Num(PerlNum::from_prefix(digits)))
            };
        }
        if !self
            .rest
            .first()
            .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
        {
            return Err(ExprError::Syntax);
        }
        let input = self.rest;
        let name =
            self.take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':'));
        let name = &input[..name.len()];
        if self.consume(b"(") {
            let mut args = Vec::new();
            loop {
                self.whitespace();
                if self.consume(b")") {
                    break;
                }
                args.push(self.expression(0, depth + 1, live)?.into_bytes());
                if !self.consume(b",") && !self.rest.starts_with(b")") {
                    return Err(ExprError::FunctionParenthesis);
                }
            }
            let Some(function) = name.strip_prefix(b"lua:string.").filter(|s| !s.is_empty()) else {
                return Err(ExprError::UnsupportedFunction(BString::from(name)));
            };
            return match &mut self.context {
                Some(context) => context.lua(function, &args),
                None => lua::call(function, &args, &mut self.work),
            }
            .map(Value::Str);
        }
        if input[0] == b'_' {
            return Err(ExprError::Syntax);
        }
        self.rest = input;
        Ok(Value::Str(BString::from(
            self.take_while(|b| b.is_ascii_alphanumeric() || b == b'_'),
        )))
    }

    fn quoted(&mut self, marker: u8, live: bool, depth: usize) -> Result<BString, ExprError> {
        let mut end = self
            .rest
            .iter()
            .position(|&b| b == b'"')
            .ok_or(ExprError::Syntax)?;
        if self.interpolation_enabled() {
            // Build/Rpm.pm:117–121 calls substr("$1$2", 2) after matching v",
            // so expansion skips two bytes, even if that consumes the closing quote.
            let skip = if marker == b'v' { 2 } else { 0 };
            self.rest = self.rest.get(skip..).unwrap_or_default();
            if end < skip || !live || self.rest[..end - skip].contains(&b'%') {
                let mut expanded = self.interpolated(marker, |b| *b != b'"', live, depth)?;
                self.consume(b"\"");
                if !expanded.is_empty() {
                    expanded.remove(0);
                }
                return Ok(expanded);
            }
            end -= skip;
        }
        let (value, rest) = self.rest.split_at(end);
        self.rest = &rest[1..];
        Ok(BString::from(value))
    }

    fn interpolated(
        &mut self,
        marker: u8,
        literal: impl Fn(&u8) -> bool,
        live: bool,
        depth: usize,
    ) -> Result<BString, ExprError> {
        let start = self.rest;
        let mut end = 0;
        while let Some(byte) = start.get(end) {
            if *byte == b'%' {
                end += macro_token_len(&start[end..]);
            } else if literal(byte) {
                end += 1;
            } else {
                break;
            }
        }
        self.rest = &start[end..];
        let mut text = Vec::with_capacity(if live { end + 1 } else { 1 });
        text.push(marker);
        if let Some(context) = &mut self.context
            && live
        {
            text.extend_from_slice(&start[..end]);
            context.interpolate(&text, depth)
        } else {
            Ok(BString::from(text))
        }
    }
}

fn boolean(value: bool) -> Value {
    Value::Num(PerlNum::Int(i64::from(value)))
}

#[derive(Clone, Copy)]
enum Operator {
    And,
    Or,
    Equals,
    NotEquals,
    Greater,
    GreaterEqual,
    Less,
    LessEqual,
    Add,
    Subtract,
    Multiply,
    Divide,
}

impl Operator {
    fn read(input: &[u8]) -> Option<(Self, u8, usize)> {
        Some(match input {
            [b'&', b'&', ..] => (Self::And, 2, 2),
            [b'|', b'|', ..] => (Self::Or, 2, 2),
            [b'=', b'=', ..] => (Self::Equals, 3, 2),
            [b'!', b'=', ..] => (Self::NotEquals, 3, 2),
            [b'>', b'=', ..] => (Self::GreaterEqual, 3, 2),
            [b'<', b'=', ..] => (Self::LessEqual, 3, 2),
            [b'>', ..] => (Self::Greater, 3, 1),
            [b'<', ..] => (Self::Less, 3, 1),
            [b'+', ..] => (Self::Add, 4, 1),
            [b'-', ..] => (Self::Subtract, 4, 1),
            [b'*', ..] => (Self::Multiply, 5, 1),
            [b'/', ..] => (Self::Divide, 5, 1),
            _ => return None,
        })
    }

    fn apply(self, left: Value, right: Value) -> Result<Value, ExprError> {
        type IntOp = fn(i64, i64) -> Option<i64>;
        let arithmetic =
            |left: Value, right: Value, name, int: IntOp, float: fn(f64, f64) -> f64| {
                let l = left.number(name)?;
                let r = right.number(name)?;
                Ok(Value::Num(l.arithmetic(r, int, float)))
            };
        match self {
            Self::And | Self::Or => Ok(right),
            Self::Add => match (left, right) {
                (Value::Str(mut left), Value::Str(right)) => {
                    if left.len().saturating_add(right.len()) > MAX_BYTES {
                        return Err(ExprError::Limit);
                    }
                    left.extend_from_slice(&right);
                    Ok(Value::Str(left))
                }
                (left, right) => arithmetic(left, right, "+", i64::checked_add, |a, b| a + b),
            },
            Self::Subtract => arithmetic(left, right, "-", i64::checked_sub, |a, b| a - b),
            Self::Multiply => arithmetic(left, right, "*", i64::checked_mul, |a, b| a * b),
            Self::Divide => {
                let lhs = left.number("/")?.as_float();
                let rhs = right.number("/")?.as_float();
                if rhs == 0.0 {
                    Err(ExprError::DivideByZero)
                } else {
                    Ok(Value::Num(PerlNum::Float(lhs / rhs)))
                }
            }
            _ => {
                let ordered = compare(&left, &right);
                let yes = match self {
                    Self::Equals => ordered == Some(Ordering::Equal),
                    Self::NotEquals => ordered != Some(Ordering::Equal),
                    Self::Greater => ordered == Some(Ordering::Greater),
                    Self::GreaterEqual => {
                        matches!(ordered, Some(Ordering::Equal | Ordering::Greater))
                    }
                    Self::Less => ordered == Some(Ordering::Less),
                    Self::LessEqual => matches!(ordered, Some(Ordering::Equal | Ordering::Less)),
                    _ => unreachable!("only comparison operators reach ordering"),
                };
                Ok(boolean(yes))
            }
        }
    }
}

fn compare(left: &Value, right: &Value) -> Option<Ordering> {
    match left {
        Value::Ver(left) => {
            let encoded;
            let right = match right {
                Value::Ver(s) | Value::Str(s) => s.as_slice(),
                Value::Num(n) => {
                    encoded = n.to_string();
                    &encoded.as_bytes()[1..]
                }
            };
            Some(version::rpm(left, right, VersionMode::Full))
        }
        Value::Str(left) => Some(match right {
            Value::Str(right) => left.cmp(right),
            _ => Ordering::Less,
        }),
        Value::Num(left) => match (*left, right) {
            (PerlNum::Int(left), Value::Num(PerlNum::Int(right))) => Some(left.cmp(right)),
            (left, Value::Num(right)) => left.as_float().partial_cmp(&right.as_float()),
            (left, _) => left.as_float().partial_cmp(&0.0),
        },
    }
}

/// Byte length of an interpolation token at a percent sign, including "%%".
pub(crate) fn macro_token_len(input: &[u8]) -> usize {
    let (open, close) = match input.get(1) {
        Some(b'{') => (b'{', b'}'),
        Some(b'(') => (b'(', b')'),
        // Build::Rpm::macroend's interpolated bracket character class does
        // not match a closing `]`, so an expression takes the remaining text.
        Some(b'[') => return input.len(),
        Some(b'%') => return 2,
        _ => {
            let mut end = 1;
            while matches!(input.get(end), Some(b'?' | b'!')) {
                end += 1;
            }
            end += usize::from(input.get(end) == Some(&b'-'));
            while input
                .get(end)
                .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
            {
                end += 1;
            }
            if matches!(input.get(end), Some(b'*' | b'#')) {
                end += 1;
                end += usize::from(input.get(end - 1..end + 1) == Some(b"**"));
            }
            return end;
        }
    };
    let mut depth = 1;
    let mut i = 2;
    while let Some(&b) = input.get(i) {
        if b == b'\\' {
            i += usize::from(i + 1 < input.len());
        } else if b == open {
            depth += 1;
        } else if b == close {
            depth -= 1;
            if depth == 0 {
                return i + 1;
            }
        }
        i += 1;
    }
    i
}

#[cfg(test)]
mod tests {
    use bstr::BString;

    use super::{ExprError, evaluate};
    use crate::macros::{MacroError, MacroTable};

    #[test]
    fn version_literals_skip_two_bytes_before_macro_expansion() {
        let mut macros = MacroTable::new();
        macros.set_body(b"version", BString::from("263~rc3"));
        for (input, expected) in [
            (br#"%[v"ab" == v"cd"]"#.as_slice(), b"1".as_slice()),
            (br#"%[v"~a" < v"-"]"#, b"0"),
            (br#"%[v"%{version}" >= v"261.999"]"#, b"0"),
            (b"%[v\"\xe2\x82\xac\"]", b"\xac"),
        ] {
            assert_eq!(
                macros.expand_line(input),
                Ok(BString::from(expected)),
                "input: {input:?}"
            );
        }
        assert_eq!(
            macros.expand_line(br#"%[v"" < v"1"]"#),
            Err(MacroError::Expression(ExprError::Syntax))
        );
    }

    #[test]
    fn version_literals_keep_their_prefix_without_an_expander() {
        let mut macros = MacroTable::new();
        assert_eq!(
            macros.expand_line(br#"%{expr:v"ab" == v"cd"}"#),
            Ok(BString::from("0"))
        );
    }

    #[test]
    fn unterminated_version_literal_is_a_bareword() {
        let mut macros = MacroTable::new();
        assert_eq!(
            macros.expand_line(br#"%[v"" < v"+v"]"#),
            Err(MacroError::Expression(ExprError::NotNumber("+")))
        );
        assert_eq!(evaluate(br#"1 + v""#), Err(ExprError::NotNumber("+")));
        assert_eq!(evaluate(br#""x"#), Err(ExprError::Syntax));
    }
}
