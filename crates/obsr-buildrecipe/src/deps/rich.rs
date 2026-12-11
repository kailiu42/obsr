use bstr::BString;

use super::{is_relation, trim_start, whitespace};

/// An RPM rich dependency. Conditional branches preserve upstream operand order.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RichDep {
    /// A bare name or a versioned capability.
    Atom(BString),
    /// Both operands must be satisfied.
    And(Box<Self>, Box<Self>),
    /// At least one operand must be satisfied.
    Or(Box<Self>, Box<Self>),
    /// Both operands must come from the same package.
    With(Box<Self>, Box<Self>),
    /// A package satisfies the first operand but not the second.
    Without(Box<Self>, Box<Self>),
    /// Require a dependency when the condition is present.
    If {
        /// Dependency when the condition is satisfied.
        then: Box<Self>,
        /// Controlling dependency.
        condition: Box<Self>,
        /// Dependency otherwise.
        otherwise: Option<Box<Self>>,
    },
    /// Require a dependency when the condition is absent.
    Unless {
        /// Dependency when the condition is absent.
        then: Box<Self>,
        /// Controlling dependency.
        condition: Box<Self>,
        /// Dependency otherwise.
        otherwise: Option<Box<Self>>,
    },
}

/// Parses one parenthesized rich dependency, rejecting invalid or over-deep inputs.
#[must_use]
pub fn parse_rich_dep(input: &[u8]) -> Option<RichDep> {
    let mut parser = Parser {
        rest: trim_start(input.strip_prefix(b"(")?),
    };
    let Part::Dep(dependency) = parser.group(None, 0)? else {
        return None;
    };
    parser.rest.is_empty().then_some(dependency)
}

/// Consumes one dependency from whitespace-delimited tokens, joining parentheses.
pub fn shift_rich<'input>(words: &mut impl Iterator<Item = &'input [u8]>) -> Option<BString> {
    let first = words.next()?;
    let mut balance = parens(first);
    let mut result = BString::from(first);
    while balance > 0 {
        let Some(word) = words.next() else { break };
        result.push(b' ');
        result.extend_from_slice(word);
        balance += parens(word);
    }
    Some(result)
}

fn parens(word: &[u8]) -> i64 {
    word.iter().fold(0, |balance, b| {
        balance
            + match b {
                b'(' => 1,
                b')' => -1,
                _ => 0,
            }
    })
}

/// Normalizes a dependency to obs-build's libsolv testcase notation.
#[must_use]
pub fn testcase_format(dependency: &[u8]) -> BString {
    if let Some(rest) = dependency.strip_prefix(b"otherproviders(") {
        return if rest.ends_with(b")") {
            let mut out = BString::from("namespace:");
            out.extend_from_slice(dependency);
            out
        } else {
            BString::from(dependency)
        };
    }
    if let Some(inner) = dependency
        .strip_prefix(b"packageand(")
        .and_then(|rest| rest.strip_suffix(b")"))
        .filter(|s| !s.is_empty())
    {
        let mut out = BString::default();
        let inner = trim_end_colons(inner);
        if !inner.is_empty() {
            let mut parts = inner.split(|&b| b == b':').peekable();
            while let Some(part) = parts.next() {
                out.extend_from_slice(part);
                if part == b"pattern"
                    && let Some(suffix) = parts.next()
                {
                    out.push(b':');
                    out.extend_from_slice(suffix);
                }
                if parts.peek().is_some() {
                    out.extend_from_slice(b" & ");
                }
            }
            return out;
        }
    }
    if let Some(dependency) = parse_rich_dep(dependency) {
        let mut out = BString::default();
        format_rich(&dependency, false, &mut out);
        out
    } else {
        BString::from(dependency)
    }
}

fn trim_end_colons(text: &[u8]) -> &[u8] {
    text.iter()
        .rposition(|&b| b != b':')
        .map_or(b"", |end| &text[..=end])
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Operator {
    And,
    Or,
    If,
    Unless,
    Else,
    With,
    Without,
}

impl Operator {
    pub(super) fn parse(token: &[u8]) -> Option<Self> {
        match token {
            b"and" => Some(Self::And),
            b"or" => Some(Self::Or),
            b"if" => Some(Self::If),
            b"unless" => Some(Self::Unless),
            b"else" => Some(Self::Else),
            b"with" => Some(Self::With),
            b"without" => Some(Self::Without),
            _ => None,
        }
    }

    fn repeatable(self) -> bool {
        matches!(self, Self::And | Self::Or | Self::With)
    }

    fn token(self) -> &'static [u8] {
        match self {
            Self::And => b" & ",
            Self::Or => b" | ",
            Self::If => b" <IF> ",
            Self::Unless => b" <UNLESS> ",
            Self::Else => b" <ELSE> ",
            Self::With => b" + ",
            Self::Without => b" - ",
        }
    }
}

enum Part {
    Dep(RichDep),
    Else(Box<RichDep>, Box<RichDep>),
}

struct Parser<'input> {
    rest: &'input [u8],
}

impl Parser<'_> {
    fn group(&mut self, previous: Option<Operator>, depth: usize) -> Option<Part> {
        const MAX_DEPTH: usize = 128;
        if depth >= MAX_DEPTH {
            return None;
        }
        let left = if let Some(rest) = self.rest.strip_prefix(b"(") {
            self.rest = trim_start(rest);
            let Part::Dep(nested) = self.group(None, depth + 1)? else {
                return None;
            };
            nested
        } else {
            self.atom()?
        };
        self.rest = trim_start(self.rest);
        if let Some(rest) = self.rest.strip_prefix(b")") {
            self.rest = rest;
            return Some(Part::Dep(left));
        }
        let (op, rest) = self.rest.split_at(self.rest.iter().position(whitespace)?);
        let op = Operator::parse(op)?;
        self.rest = trim_start(rest);
        if op == Operator::Else {
            if !matches!(previous, Some(Operator::If | Operator::Unless)) {
                return None;
            }
            let Part::Dep(right) = self.group(Some(op), depth + 1)? else {
                return None;
            };
            return Some(Part::Else(Box::new(left), Box::new(right)));
        }
        if previous.is_some_and(|prev| prev != op || !op.repeatable()) {
            return None;
        }
        let right = self.group(Some(op), depth + 1)?;
        let left = Box::new(left);
        let (right, otherwise) = match right {
            Part::Dep(right) => (Box::new(right), None),
            Part::Else(condition, otherwise) => (condition, Some(otherwise)),
        };
        Some(Part::Dep(match op {
            Operator::And => RichDep::And(left, right),
            Operator::Or => RichDep::Or(left, right),
            Operator::If => RichDep::If {
                then: left,
                condition: right,
                otherwise,
            },
            Operator::Unless => RichDep::Unless {
                then: left,
                condition: right,
                otherwise,
            },
            Operator::With => RichDep::With(left, right),
            Operator::Without => RichDep::Without(left, right),
            Operator::Else => return None,
        }))
    }

    fn atom(&mut self) -> Option<RichDep> {
        let name = take_nevr(self.rest);
        if name.is_empty() {
            return None;
        }
        self.rest = trim_start(&self.rest[name.len()..]);
        let mut atom = BString::from(name);
        let op_len = self.rest.iter().take_while(|b| is_relation(b)).count();
        if op_len > 0 {
            let (op, tail) = self.rest.split_at(op_len);
            let tail = trim_start(tail);
            let version = take_nevr(tail);
            if version.is_empty() {
                return None;
            }
            self.rest = &tail[version.len()..];
            atom.push(b' ');
            atom.extend_from_slice(op);
            atom.push(b' ');
            atom.extend_from_slice(version);
        }
        Some(RichDep::Atom(atom))
    }
}

pub(super) fn take_nevr(input: &[u8]) -> &[u8] {
    let mut level = 0;
    let end = input.iter().position(|b| match b {
        b'(' => {
            level += 1;
            false
        }
        b')' if level > 0 => {
            level -= 1;
            false
        }
        b')' | b',' => true,
        b => whitespace(b),
    });
    &input[..end.unwrap_or(input.len())]
}

fn format_rich(dep: &RichDep, parens: bool, out: &mut BString) {
    let (op, left, right, alternative) = match dep {
        RichDep::Atom(atom) => {
            out.extend_from_slice(atom);
            return;
        }
        RichDep::And(a, b) => (Operator::And, a, b, None),
        RichDep::Or(a, b) => (Operator::Or, a, b, None),
        RichDep::With(a, b) => (Operator::With, a, b, None),
        RichDep::Without(a, b) => (Operator::Without, a, b, None),
        RichDep::If {
            then,
            condition,
            otherwise,
        } => (Operator::If, then, condition, otherwise.as_deref()),
        RichDep::Unless {
            then,
            condition,
            otherwise,
        } => (Operator::Unless, then, condition, otherwise.as_deref()),
    };
    if parens {
        out.push(b'(');
    }
    format_rich(left, true, out);
    out.extend_from_slice(op.token());
    let chained = matches!(
        (op, right.as_ref()),
        (Operator::And, RichDep::And(..))
            | (Operator::Or, RichDep::Or(..))
            | (Operator::With, RichDep::With(..))
    );
    format_rich(right, !chained, out);
    if let Some(alternative) = alternative {
        out.extend_from_slice(Operator::Else.token());
        format_rich(alternative, true, out);
    }
    if parens {
        out.push(b')');
    }
}
