use std::collections::BTreeSet;

use bstr::BString;

use crate::{deps, prjconf::BuildConfig};

use super::{
    repo::{RepoQuery, capability_name},
    request::concat,
};

pub(super) type Name<'a> = &'a [u8];

pub(super) fn is_rich(dependency: &[u8]) -> bool {
    dependency.starts_with(b"(") && dependency.ends_with(b")") && !dependency.contains(&b'\n')
}

pub(super) fn other_providers(dependency: &[u8]) -> &[u8] {
    dependency
        .strip_prefix(b"otherproviders(")
        .and_then(|rest| rest.strip_suffix(b")"))
        .unwrap_or(dependency)
}

pub(super) struct Ignores<'a> {
    pub config: Option<&'a BuildConfig>,
    pub request: BTreeSet<&'a [u8]>,
}

impl Ignores<'_> {
    pub fn contains(&self, owner: Option<&[u8]>, name: &[u8]) -> bool {
        if self.request.is_empty() && self.config.is_none_or(|config| config.ignoreh.is_empty()) {
            return false;
        }
        let contains = |key: &[u8]| {
            self.request.contains(key)
                || self
                    .config
                    .is_some_and(|config| config.ignoreh.contains(key))
        };
        contains(name) || owner.is_some_and(|package| contains(&concat(&[package, b":", name])))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    Requires,
    Conflicts,
    Recommends,
}

pub(super) struct Clause<'a> {
    pub positives: Vec<Name<'a>>,
    pub conditions: Vec<Name<'a>>,
}

pub(super) enum RichError {
    Parse,
    Missing,
    AlwaysTrue,
    Limit,
}

impl RichError {
    pub fn diagnostic(self, dependency: &[u8], owner: Option<&[u8]>) -> BString {
        match (self, owner) {
            (Self::Parse, Some(p)) => {
                concat(&[b"cannot parse dependency ", dependency, b" from ", p])
            }
            (Self::Parse, None) => concat(&[b"cannot parse dependency ", dependency]),
            (Self::Missing, Some(p)) => {
                concat(&[b"nothing provides ", dependency, b" needed by ", p])
            }
            (Self::Missing, None) => concat(&[b"nothing provides ", dependency]),
            (Self::AlwaysTrue, Some(p)) => {
                concat(&[p, b" conflicts with always true ", dependency])
            }
            (Self::AlwaysTrue, None) => concat(&[b"conflict with always true ", dependency]),
            (Self::Limit, Some(p)) => concat(&[
                b"rich dependency normalization limit exceeded for ",
                dependency,
                b" from ",
                p,
            ]),
            (Self::Limit, None) => concat(&[
                b"rich dependency normalization limit exceeded for ",
                dependency,
            ]),
        }
    }
}

pub(super) fn normalize<'repo>(
    query: &mut impl RepoQuery<'repo>,
    dependency: &[u8],
    owner: Option<&[u8]>,
    kind: Kind,
    ignore: Option<&Ignores<'_>>,
) -> Result<Vec<Clause<'repo>>, RichError> {
    let expression = deps::parse_rich_dep(dependency).ok_or(RichError::Parse)?;
    let mut ctx = Normalize {
        query,
        owner,
        ignore,
        remaining: 1 << 18,
    };
    let form = if kind == Kind::Conflicts {
        ctx.visit(&expression, Mode::Dnf)?.invert()
    } else {
        ctx.visit(&expression, Mode::Cnf)?
    };
    match form {
        Form::True => Ok(Vec::new()),
        Form::False if kind == Kind::Recommends => Ok(Vec::new()),
        Form::False if kind == Kind::Conflicts => Err(RichError::AlwaysTrue),
        Form::False => Err(RichError::Missing),
        Form::Group(groups) => Ok(groups
            .into_iter()
            .map(|row| {
                let mut clause = Clause {
                    positives: Vec::new(),
                    conditions: Vec::new(),
                };
                for term in row {
                    if !term.negated {
                        clause.positives.push(term.name);
                    } else if Some(term.name) != owner {
                        clause.conditions.push(term.name);
                    }
                }
                clause
            })
            .collect()),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Term<'a> {
    name: Name<'a>,
    negated: bool,
}

enum Form<'a> {
    False,
    True,
    Group(Vec<Vec<Term<'a>>>),
}

impl<'a> Form<'a> {
    fn providers(names: Vec<Name<'a>>, mode: Mode) -> Self {
        if names.is_empty() {
            return Self::False;
        }
        let terms = names.into_iter().map(|name| Term {
            name,
            negated: false,
        });
        Self::Group(match mode {
            Mode::Cnf => vec![terms.collect()],
            Mode::Dnf => terms.map(|term| vec![term]).collect(),
        })
    }

    fn invert(self) -> Self {
        match self {
            Self::False => Self::True,
            Self::True => Self::False,
            Self::Group(mut rows) => {
                for term in rows.iter_mut().flatten() {
                    term.negated = !term.negated;
                }
                Self::Group(rows)
            }
        }
    }

    fn positive_names(self) -> Option<Vec<Name<'a>>> {
        let Self::Group(mut groups) = self else {
            return None;
        };
        if groups.len() != 1 {
            return None;
        }
        let terms = groups.pop()?;
        terms
            .into_iter()
            .map(|term| (!term.negated).then_some(term.name))
            .collect()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Cnf,
    Dnf,
}

impl Mode {
    fn opposite(self) -> Self {
        match self {
            Self::Cnf => Self::Dnf,
            Self::Dnf => Self::Cnf,
        }
    }
}

struct Normalize<'a, R> {
    query: &'a mut R,
    owner: Option<&'a [u8]>,
    ignore: Option<&'a Ignores<'a>>,
    remaining: usize,
}

impl<'repo, R: RepoQuery<'repo>> Normalize<'_, R> {
    fn visit(&mut self, expr: &deps::RichDep, mode: Mode) -> Result<Form<'repo>, RichError> {
        use deps::RichDep::{And, Atom, If, Or, Unless, With, Without};

        self.spend(1)?;
        match expr {
            Atom(atom) => {
                if mode == Mode::Cnf
                    && self
                        .ignore
                        .is_some_and(|ignore| ignore.contains(self.owner, capability_name(atom)))
                {
                    return Ok(Form::True);
                }
                let providers = self.query.what_provides(atom);
                self.spend(providers.len())?;
                Ok(Form::providers(providers, mode))
            }
            And(left, right) | Or(left, right) => {
                let left = self.visit(left, mode)?;
                let right = self.visit(right, mode)?;
                self.join(left, right, mode, matches!(expr, And(..)))
            }
            If {
                then,
                condition,
                otherwise,
            }
            | Unless {
                then,
                condition,
                otherwise,
            } => {
                let unless = matches!(expr, Unless { .. });
                let left = self.visit(then, mode)?;
                let opposite = self.visit(condition, mode.opposite())?.invert();
                let main = self.join(left, opposite, mode, unless)?;
                let Some(otherwise) = otherwise else {
                    return Ok(main);
                };
                let condition = self.visit(condition, mode)?;
                let otherwise = self.visit(otherwise, mode)?;
                let alternate = self.join(condition, otherwise, mode, unless)?;
                self.join(main, alternate, mode, !unless)
            }
            With(left, right) | Without(left, right) => {
                let excluding = matches!(expr, Without(..));
                let left = self.visit(left, Mode::Cnf)?;
                let right = self.visit(right, Mode::Cnf)?;
                let Some(mut left) = left.positive_names() else {
                    return Ok(Form::False);
                };
                if excluding && matches!(right, Form::False) {
                    return Ok(Form::providers(left, mode));
                }
                let Some(right) = right.positive_names() else {
                    return Ok(Form::False);
                };
                let right: BTreeSet<_> = right.into_iter().collect();
                left.retain(|name| right.contains(name) != excluding);
                Ok(Form::providers(left, mode))
            }
        }
    }

    fn spend(&mut self, amount: usize) -> Result<(), RichError> {
        self.remaining = self.remaining.checked_sub(amount).ok_or(RichError::Limit)?;
        Ok(())
    }

    fn join(
        &mut self,
        left: Form<'repo>,
        right: Form<'repo>,
        mode: Mode,
        and: bool,
    ) -> Result<Form<'repo>, RichError> {
        let (mut left, right) = match (left, right, and) {
            (Form::False, _, true) | (_, Form::False, true) => return Ok(Form::False),
            (Form::True, _, false) | (_, Form::True, false) => return Ok(Form::True),
            (Form::True, form, true)
            | (form, Form::True, true)
            | (Form::False, form, false)
            | (form, Form::False, false) => return Ok(form),
            (Form::Group(left), Form::Group(right), _) => (left, right),
        };
        if (mode == Mode::Cnf) == and {
            left.extend(right);
            return Ok(Form::Group(left));
        }

        let mut mixed = Vec::new();
        for first in &left {
            for second in &right {
                self.spend(first.len() + second.len())?;
                let mut terms: Vec<_> = first.iter().chain(second).copied().collect();
                terms.sort_unstable_by_key(|term| (term.name, term.negated));
                terms.dedup();
                if !terms.windows(2).any(|pair| pair[0].name == pair[1].name) {
                    mixed.push(terms);
                }
            }
        }
        Ok(if mixed.is_empty() {
            if mode == Mode::Cnf {
                Form::True
            } else {
                Form::False
            }
        } else {
            Form::Group(mixed)
        })
    }
}

pub(super) fn fulfilled<'repo>(
    query: &mut impl RepoQuery<'repo>,
    installed: &BTreeSet<&[u8]>,
    expr: &deps::RichDep,
) -> bool {
    use deps::RichDep::{And, Atom, If, Or, Unless, With, Without};

    match expr {
        Atom(atom) => query
            .what_provides(atom)
            .iter()
            .any(|name| installed.contains(name)),
        And(a, b) => fulfilled(query, installed, a) && fulfilled(query, installed, b),
        Or(a, b) => fulfilled(query, installed, a) || fulfilled(query, installed, b),
        If {
            then,
            condition,
            otherwise,
        } => {
            if fulfilled(query, installed, condition) {
                fulfilled(query, installed, then)
            } else {
                otherwise
                    .as_ref()
                    .is_none_or(|alt| fulfilled(query, installed, alt))
            }
        }
        Unless {
            then,
            condition,
            otherwise,
        } => {
            if fulfilled(query, installed, condition) {
                otherwise
                    .as_ref()
                    .is_some_and(|alt| fulfilled(query, installed, alt))
            } else {
                fulfilled(query, installed, then)
            }
        }
        With(..) | Without(..) => provider_set(query, expr)
            .iter()
            .any(|name| installed.contains(name)),
    }
}

fn provider_set<'repo>(
    query: &mut impl RepoQuery<'repo>,
    expr: &deps::RichDep,
) -> BTreeSet<Name<'repo>> {
    use deps::RichDep::{And, Atom, If, Or, Unless, With, Without};

    match expr {
        Atom(atom) => query.what_provides(atom).into_iter().collect(),
        If {
            then, otherwise, ..
        }
        | Unless {
            then, otherwise, ..
        } => {
            let mut set = provider_set(query, then);
            if let Some(alt) = otherwise {
                set.extend(provider_set(query, alt));
            }
            set
        }
        And(a, b) | Or(a, b) => {
            let mut set = provider_set(query, a);
            set.extend(provider_set(query, b));
            set
        }
        With(a, b) | Without(a, b) => {
            let mut set = provider_set(query, a);
            let rhs = provider_set(query, b);
            set.retain(|name| rhs.contains(name) == matches!(expr, With(..)));
            set
        }
    }
}
