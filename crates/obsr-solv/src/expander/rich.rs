use std::cmp::Ordering;

use crate::{DepId, PkgId, Pool, Relation};

use super::engine::Expansion;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Literal {
    Absent(PkgId),
    Present(PkgId),
}

impl Literal {
    fn invert(self) -> Self {
        match self {
            Self::Absent(package) => Self::Present(package),
            Self::Present(package) => Self::Absent(package),
        }
    }

    fn signed_cmp(self, right: Self) -> Ordering {
        match (self, right) {
            (Self::Absent(left), Self::Absent(right)) => right.cmp(&left),
            (Self::Present(left), Self::Present(right)) => left.cmp(&right),
            (Self::Absent(_), Self::Present(_)) => Ordering::Less,
            (Self::Present(_), Self::Absent(_)) => Ordering::Greater,
        }
    }
}

pub(super) type Clause = Vec<Literal>;

#[derive(Debug)]
pub(super) enum Formula {
    Constant(bool),
    Blocks(Vec<Clause>),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Form {
    /// Conjunction of disjunctions; each clause must be satisfied.
    Cnf,
    /// Disjunction of conjunctions; used to normalize the inverse of a conflict.
    Dnf,
}

impl Form {
    fn dual(self) -> Self {
        match self {
            Self::Cnf => Self::Dnf,
            Self::Dnf => Self::Cnf,
        }
    }
}

impl Formula {
    pub(super) fn invert(self) -> Self {
        match self {
            Self::Constant(value) => Self::Constant(!value),
            Self::Blocks(mut clauses) => {
                for clause in &mut clauses {
                    for literal in &mut *clause {
                        *literal = literal.invert();
                    }
                    clause.reverse();
                }
                Self::Blocks(clauses)
            }
        }
    }

    fn combine(self, form: Form, and: bool, right: impl FnOnce() -> Self) -> Self {
        let left = match self {
            Self::Constant(value) if value != and => return Self::Constant(value),
            Self::Constant(_) => return right(),
            Self::Blocks(left) => left,
        };
        let right = match right() {
            Self::Constant(value) if value != and => return Self::Constant(value),
            Self::Constant(_) => return Self::Blocks(left),
            Self::Blocks(right) => right,
        };
        if and == (form == Form::Cnf) {
            let mut joined = left;
            joined.extend(right);
            return Self::Blocks(joined);
        }
        let blocks: Vec<_> = left
            .iter()
            .flat_map(|left| right.iter().filter_map(|right| merge(left, right)))
            .collect();
        if blocks.is_empty() {
            Self::Constant(form == Form::Cnf)
        } else {
            Self::Blocks(blocks)
        }
    }
}

// Merge signed, sorted package IDs. A block containing both A and not A
// contributes nothing to a DNF union or a CNF intersection.
fn merge(left: &[Literal], right: &[Literal]) -> Option<Clause> {
    let mut merged = Vec::with_capacity(left.len() + right.len());
    let (mut i, mut j) = (0, 0);
    while let (Some(&a), Some(&b)) = (left.get(i), right.get(j)) {
        let order = a.signed_cmp(b);
        if order != Ordering::Greater {
            i += 1;
        }
        if order != Ordering::Less {
            j += 1;
        }
        merged.push(if order == Ordering::Less { a } else { b });
    }
    merged.extend_from_slice(&left[i..]);
    merged.extend_from_slice(&right[j..]);

    let mut opposite = merged.iter().rev();
    let mut positive = opposite.next();
    for literal in &merged {
        let Literal::Absent(absent) = *literal else {
            break;
        };
        while let Some(Literal::Present(present)) = positive.copied() {
            match absent.cmp(&present) {
                Ordering::Equal => return None,
                Ordering::Greater => break,
                Ordering::Less => positive = opposite.next(),
            }
        }
    }
    Some(merged)
}

pub(super) fn is_complex(pool: &Pool, mut dep: DepId) -> bool {
    while let Some((left, right, relation)) = pool.relation(dep) {
        match relation {
            Relation::And | Relation::If | Relation::Unless => return true,
            Relation::Or if is_complex(pool, left) => return true,
            Relation::Or => dep = right,
            _ => return false,
        }
    }
    false
}

impl Expansion<'_> {
    pub(super) fn normalize(
        &mut self,
        dep: DepId,
        form: Form,
        ignored_by: Option<PkgId>,
    ) -> Formula {
        if is_complex(self.pool, dep)
            && let Some((left, right, relation)) = self.pool.relation(dep)
        {
            match relation {
                Relation::And | Relation::Or => {
                    let and = relation == Relation::And;
                    return self
                        .normalize(left, form, ignored_by)
                        .combine(form, and, || self.normalize(right, form, ignored_by));
                }
                Relation::If | Relation::Unless => {
                    let unless = relation == Relation::Unless;
                    let (condition, alternative) = match self.pool.relation(right) {
                        Some((condition, alternative, Relation::Else)) => {
                            (condition, Some(alternative))
                        }
                        _ => (right, None),
                    };
                    // A if B => A or !B; A unless B => A and !B.
                    // With else C, add the opposite branch: (B or C) for
                    // if/else, (B and C) for unless/else.
                    let branch =
                        self.normalize(left, form, ignored_by)
                            .combine(form, unless, || {
                                self.normalize(condition, form.dual(), ignored_by).invert()
                            });
                    return match alternative {
                        None => branch,
                        Some(alternative) => branch.combine(form, !unless, || {
                            self.normalize(condition, form, ignored_by).combine(
                                form,
                                unless,
                                || self.normalize(alternative, form, ignored_by),
                            )
                        }),
                    };
                }
                _ => {}
            }
        }

        if form == Form::Cnf && ignored_by.is_some_and(|package| self.ignored(package, dep)) {
            return Formula::Constant(true);
        }

        let providers = self.pool.providers(dep);
        if providers.first().is_some_and(|id| id.is_system()) {
            return Formula::Constant(true);
        }
        if providers.is_empty() {
            return Formula::Constant(false);
        }
        let blocks = match form {
            Form::Cnf => vec![providers.into_iter().map(Literal::Present).collect()],
            Form::Dnf => providers
                .into_iter()
                .map(|package| vec![Literal::Present(package)])
                .collect(),
        };
        Formula::Blocks(blocks)
    }

    pub(super) fn fulfilled(&mut self, dep: DepId) -> bool {
        match self.pool.relation(dep) {
            Some((left, right, Relation::And)) => self.fulfilled(left) && self.fulfilled(right),
            Some((left, right, Relation::Or)) => self.fulfilled(left) || self.fulfilled(right),
            Some((left, right, relation @ (Relation::If | Relation::Unless))) => {
                let unless = relation == Relation::Unless;
                if let Some((condition, alternative, Relation::Else)) = self.pool.relation(right) {
                    let branch = if self.fulfilled(condition) != unless {
                        left
                    } else {
                        alternative
                    };
                    self.fulfilled(branch)
                } else if unless {
                    self.fulfilled(left) && !self.fulfilled(right)
                } else {
                    self.fulfilled(left) || !self.fulfilled(right)
                }
            }
            _ => self
                .pool
                .providers(dep)
                .iter()
                .any(|package| self.installed.contains(package)),
        }
    }
}
