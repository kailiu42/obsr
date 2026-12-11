use std::{
    collections::{BTreeMap, BTreeSet},
    error::Error,
    fmt, mem,
};

use bstr::BString;

use crate::{deps, prjconf::BuildConfig};

use super::{
    repo::{MemQuery, MemRepo, RepoQuery, alternatives, capability_name},
    request::{ConflictKind, ExpandRequest, concat},
    rich::{self, Clause, Ignores, Kind, Name, is_rich, other_providers},
    trim, trim_end,
};

/// Successful expansion and any requirements forwarded to the native environment.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExpandResult {
    /// Unique installed package names in bytewise order.
    pub packages: Vec<BString>,
    /// Ordered list of native dependencies, with the direct/deferred boundary if needed.
    pub native: Vec<BString>,
}

/// Dependency expansion failed with one or more upstream-compatible diagnostics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpandError {
    /// Diagnostics retain the original byte strings, unlike their display representation.
    pub diagnostics: Vec<BString>,
}

impl fmt::Display for ExpandError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, message) in self.diagnostics.iter().enumerate() {
            if index != 0 {
                f.write_str("\n")?;
            }
            write!(f, "{message}")?;
        }
        Ok(())
    }
}

impl Error for ExpandError {}

/// Result shared by build environment assembly and interchangeable expansion engines.
pub type Expansion = Result<ExpandResult, ExpandError>;

/// Resolve a build job against a repository using project expansion policy.
pub trait DepExpander {
    /// Expand a job, returning a failure with diagnostics rather than a partial result.
    ///
    /// # Errors
    ///
    /// Returns dependency diagnostics when no complete expansion was selected.
    fn expand(&mut self, config: &BuildConfig, request: &ExpandRequest) -> Expansion;
}

/// obs-build's staged package selection with a reusable repository query.
#[derive(Debug)]
pub struct BuildExpander<'config, R> {
    config: &'config BuildConfig,
    query: R,
}

impl<'config, 'repo> BuildExpander<'config, MemQuery<'repo>> {
    /// Bind a project configuration and an in-memory package repository.
    #[must_use]
    pub fn new(config: &'config BuildConfig, repo: &'repo MemRepo) -> Self {
        Self::with_query(config, repo.query(config))
    }
}

impl<'config, 'repo, R: RepoQuery<'repo>> BuildExpander<'config, R> {
    /// Bind a project configuration and a custom repository query.
    #[must_use]
    pub fn with_query(config: &'config BuildConfig, query: R) -> Self {
        Self { config, query }
    }

    /// Expand a job with this expander's bound project configuration.
    ///
    /// # Errors
    ///
    /// Returns dependency diagnostics when no complete expansion was selected.
    pub fn expand(&mut self, request: &ExpandRequest) -> Expansion {
        let config = self.config;
        DepExpander::expand(self, config, request)
    }
}

impl<'repo, R: RepoQuery<'repo>> DepExpander for BuildExpander<'_, R> {
    fn expand(&mut self, config: &BuildConfig, request: &ExpandRequest) -> Expansion {
        self.query.configure(config);
        Solver::new(config, request, &mut self.query).run(request)
    }
}

type Forbidden<'a> = BTreeMap<Name<'a>, Vec<BString>>;

struct Pending<'a> {
    dep: &'a [u8],
    owner: Option<Name<'a>>,
    providers: Option<Vec<Name<'a>>>,
}

struct Conditional<'a> {
    dep: &'a [u8],
    owner: Option<Name<'a>>,
    kind: Kind,
    clause: Clause<'a>,
    handled: bool,
}

struct Solver<'a, 'repo, R> {
    query: &'a mut R,
    config: &'a BuildConfig,
    ignored: Ignores<'a>,
    ignore_conflicts: bool,
    keep_file_requires: bool,
    recommends: bool,
    supplements: bool,
    extract: bool,
    installed: BTreeSet<Name<'a>>,
    forbidden: Forbidden<'a>,
    conditional: Vec<Conditional<'a>>,
    watched: BTreeMap<Name<'a>, Vec<usize>>,
    pending: Vec<Pending<'a>>,
    chosen: Vec<Name<'a>>,
    recommendations: Vec<Name<'a>>,
    recommendation_choices: Vec<Name<'a>>,
    recommended: BTreeSet<Name<'a>>,
    native: Vec<&'a [u8]>,
    errors: Vec<BString>,
    repo: std::marker::PhantomData<&'repo ()>,
}

impl<'a, 'repo: 'a, R: RepoQuery<'repo>> Solver<'a, 'repo, R> {
    fn new(config: &'a BuildConfig, request: &'a ExpandRequest, query: &'a mut R) -> Self {
        let flag = |name: &[u8]| config.expandflag(name).is_some_and(|v| v.is_truthy());
        let flags = &request.flags;
        let extract = request.extract_native && query.has_multiarch();
        Self {
            query,
            config,
            ignored: Ignores {
                config: (!flags.ignore_config_ignores).then_some(config),
                request: request.ignores.iter().map(|name| name.as_slice()).collect(),
            },
            ignore_conflicts: flags.ignore_conflicts || flag(b"ignoreconflicts"),
            keep_file_requires: flags.keep_file_requires
                || flag(b"keepfilerequires")
                || !matches!(
                    config.binarytype.as_slice(),
                    b"" | b"0" | b"rpm" | b"UNDEFINED"
                ),
            recommends: flags.recommends || flag(b"dorecommends"),
            supplements: flags.supplements || flag(b"dosupplements"),
            extract,
            installed: BTreeSet::new(),
            forbidden: BTreeMap::new(),
            conditional: Vec::new(),
            watched: BTreeMap::new(),
            pending: Vec::new(),
            chosen: Vec::new(),
            recommendations: Vec::new(),
            recommendation_choices: Vec::new(),
            recommended: BTreeSet::new(),
            native: Vec::new(),
            errors: Vec::new(),
            repo: std::marker::PhantomData,
        }
    }

    fn run(mut self, request: &'a ExpandRequest) -> Expansion {
        self.seed(request);
        while self.errors.is_empty() && (!self.pending.is_empty() || !self.chosen.is_empty()) {
            if !self.chosen.is_empty() {
                self.install_chosen();
                if !self.errors.is_empty() {
                    break;
                }
            }
            self.resolve_pending();
            if !self.errors.is_empty() {
                break;
            }
            if self.pending.is_empty() && self.chosen.is_empty() {
                self.queue_recommendations();
            }
            if self.supplements {
                self.queue_supplements();
            }
        }
        if !self.errors.is_empty() {
            return Err(ExpandError {
                diagnostics: self.errors,
            });
        }
        let mut native = Vec::new();
        let mut seen = BTreeSet::new();
        for item in self.native {
            if seen.insert(item)
                && (item == b"--directdepsend--"
                    || !self
                        .query
                        .what_provides(item)
                        .iter()
                        .any(|pkg| self.installed.contains(pkg)))
            {
                native.push(item.into());
            }
        }
        if native
            .last()
            .is_some_and(|item: &BString| item == b"--directdepsend--")
        {
            native.pop();
        }
        Ok(ExpandResult {
            packages: self.installed.into_iter().map(BString::from).collect(),
            native,
        })
    }

    fn seed(&mut self, request: &'a ExpandRequest) {
        if let Some(banned) = self.config.conflicth.get(b":".as_slice()) {
            for pkg in banned {
                self.forbidden
                    .entry(pkg)
                    .or_default()
                    .push("is in conflict".into());
            }
        }
        for conflict in &request.conflicts {
            let dep = &conflict.dependency;
            if is_rich(dep) {
                let mut banned = BTreeMap::new();
                self.add_rich(dep, None, Kind::Conflicts, &mut banned);
                self.commit_forbidden(banned);
            } else {
                for name in self.query.what_provides(dep) {
                    if conflict.kind == ConflictKind::Capability || name == nevr_name(dep) {
                        self.forbidden
                            .entry(name)
                            .or_default()
                            .push("is in conflict".into());
                    }
                }
            }
        }
        let mut unresolved = Vec::new();
        for dep in &request.direct {
            if !is_rich(dep) {
                let mut providers = self.query.what_provides(dep);
                if providers.len() > 1 {
                    providers.retain(|pkg| !self.forbidden.contains_key(pkg));
                }
                let name = dep.split(|&b| b == b' ').next().unwrap_or_default();
                if let Some(pkg) = providers.into_iter().find(|&pkg| pkg == name) {
                    self.choose(dep, pkg);
                    continue;
                }
            }
            unresolved.push(dep);
        }
        for dep in unresolved.into_iter().chain(&request.deferred) {
            if is_rich(dep) {
                let mut banned = BTreeMap::new();
                self.add_rich(dep, None, Kind::Requires, &mut banned);
                self.commit_forbidden(banned);
            } else {
                self.pending.push(Pending {
                    dep,
                    owner: None,
                    providers: None,
                });
            }
        }
        Self::report_forbidden(&self.forbidden, &mut self.errors, &self.chosen);
        if self.extract {
            self.native.push(b"--directdepsend--");
        }
    }

    fn report_forbidden(forbidden: &Forbidden<'a>, errors: &mut Vec<BString>, chosen: &[Name<'a>]) {
        for pkg in chosen {
            if let Some(reasons) = forbidden.get(pkg) {
                errors.extend(reasons.iter().map(|reason| concat(&[pkg, b" ", reason])));
            }
        }
    }

    fn commit_forbidden(&mut self, banned: BTreeMap<Name<'a>, BString>) {
        for (name, reason) in banned {
            self.forbidden.entry(name).or_default().push(reason);
        }
    }

    fn add_rich(
        &mut self,
        dep: &'a [u8],
        owner: Option<Name<'a>>,
        kind: Kind,
        banned: &mut BTreeMap<Name<'a>, BString>,
    ) {
        let ignore = (kind != Kind::Conflicts && owner.is_some()).then_some(&self.ignored);
        match rich::normalize(self.query, dep, owner, kind, ignore) {
            Ok(clauses) => {
                for clause in clauses {
                    let id = self.conditional.len();
                    self.conditional.push(Conditional {
                        dep,
                        owner,
                        kind,
                        clause,
                        handled: false,
                    });
                    self.check_conditional(id, banned, true);
                }
            }
            Err(error) => self.errors.push(error.diagnostic(dep, owner)),
        }
    }

    fn check_conditional(
        &mut self,
        id: usize,
        banned: &mut BTreeMap<Name<'a>, BString>,
        register: bool,
    ) {
        let state = &mut self.conditional[id];
        let clause = &state.clause;
        if state.handled || clause.positives.iter().any(|p| self.installed.contains(p)) {
            return;
        }
        let mut unmet = clause
            .conditions
            .iter()
            .copied()
            .filter(|p| !self.installed.contains(p));
        let first = unmet.next();
        match (first, unmet.next()) {
            (None, _) => {
                state.handled = true;
                if !clause.positives.is_empty() {
                    self.pending.push(Pending {
                        dep: state.dep,
                        owner: state.owner,
                        providers: Some(mem::take(&mut state.clause.positives)),
                    });
                } else if !clause.conditions.is_empty() {
                    match state.kind {
                        Kind::Requires => self.errors.push(missing(state.dep, state.owner)),
                        Kind::Conflicts => {
                            let mut others = clause.conditions.clone();
                            others.sort_unstable();
                            self.errors
                                .extend(others.into_iter().map(|p| match state.owner {
                                    Some(owner) => concat(&[owner, b" conflicts with ", p]),
                                    None => concat(&[b"conflicts with ", p]),
                                }));
                        }
                        Kind::Recommends => {}
                    }
                }
            }
            (Some(name), None) if clause.positives.is_empty() => match state.kind {
                Kind::Requires => {
                    banned.insert(name, with_owner(b"conflicts with ", state.dep, state.owner));
                }
                Kind::Conflicts => {
                    banned.insert(
                        name,
                        match state.owner {
                            Some(owner) => concat(&[b"is in conflict with ", owner]),
                            None => "is in conflict".into(),
                        },
                    );
                }
                Kind::Recommends => {}
            },
            _ if register => {
                for p in clause
                    .conditions
                    .iter()
                    .filter(|p| !self.installed.contains(*p))
                {
                    self.watched.entry(p).or_default().push(id);
                }
            }
            _ => {}
        }
    }

    fn install_chosen(&mut self) {
        let mut chosen = mem::take(&mut self.chosen);
        let mut seen = BTreeSet::new();
        chosen.retain(|name| seen.insert(*name));
        Self::report_forbidden(&self.forbidden, &mut self.errors, &chosen);
        if !self.errors.is_empty() {
            return;
        }

        // The entire batch is present when examining its own metadata; only old
        // conditional clauses see packages entering the batch one at a time.
        for name in &chosen {
            self.installed.insert(name);
            if let Some(ids) = self.watched.remove(name) {
                for id in ids {
                    let mut banned = BTreeMap::new();
                    self.check_conditional(id, &mut banned, false);
                    self.commit_forbidden(banned);
                }
            }
            self.forbidden.remove(name);
        }
        if !self.errors.is_empty() {
            return;
        }
        for name in chosen {
            self.install_requirements(name);
            self.recommendation_choices.push(name);
            if self.recommends {
                self.recommendations.push(name);
            }
        }
    }

    fn install_requirements(&mut self, name: Name<'a>) {
        let mut conflicts = BTreeMap::new();
        let mut obsoletes = BTreeMap::new();
        if let Some(names) = self.config.conflicth.get(name) {
            for other in names {
                conflicts.insert(other.as_slice(), concat(&[b"is in conflict with ", name]));
            }
        }
        if let Some(pkg) = self.query.package(name) {
            for dep in &pkg.requires {
                let cap = capability_name(dep);
                if is_rich(dep) {
                    self.add_rich(dep, Some(name), Kind::Requires, &mut conflicts);
                } else if !self.ignored.contains(Some(name), cap)
                    && !cap.starts_with(b"rpmlib(\"")
                    && (self.keep_file_requires
                        || !cap.starts_with(b"/")
                        || self.query.has_provider(cap))
                {
                    self.pending.push(Pending {
                        dep,
                        owner: Some(name),
                        providers: None,
                    });
                }
            }
            if !self.ignore_conflicts {
                for dep in &pkg.conflicts {
                    if is_rich(dep) {
                        self.add_rich(dep, Some(name), Kind::Conflicts, &mut conflicts);
                    } else {
                        for other in self.query.what_provides(other_providers(dep)) {
                            conflicts.insert(other, concat(&[b"is in conflict with ", name]));
                        }
                    }
                }
                for dep in &pkg.obsoletes {
                    for other in self
                        .query
                        .what_provides(dep)
                        .into_iter()
                        .filter(|&p| p == nevr_name(dep))
                    {
                        obsoletes.insert(other, concat(&[b"is obsoleted by ", name]));
                    }
                }
            }
        }
        for (banned, verb) in [
            (&conflicts, b" conflicts with ".as_slice()),
            (&obsoletes, b" obsoletes "),
        ] {
            self.errors.extend(
                banned
                    .keys()
                    .filter(|&&p| p != name && self.installed.contains(p))
                    .map(|p| concat(&[name, verb, p])),
            );
        }
        self.commit_forbidden(conflicts);
        self.commit_forbidden(obsoletes);
    }

    fn choose(&mut self, dependency: &'a [u8], package: Name<'a>) {
        if !self.extract_native(dependency, package) {
            self.chosen.push(package);
        }
    }

    fn extract_native(&mut self, dependency: &'a [u8], package: Name<'a>) -> bool {
        if self.extract
            && self
                .query
                .package(package)
                .and_then(|pkg| pkg.multiarch.as_ref())
                .is_some_and(|arch| {
                    arch == b"foreign"
                        || (arch == b"allowed" && dependency.windows(4).any(|w| w == b":any"))
                })
        {
            self.native.push(dependency);
            true
        } else {
            false
        }
    }

    fn resolve_pending(&mut self) {
        // Resolve a pass for every item before installing any newly selected
        // provider. Start over after installation so pass 0 always gets priority.
        for pass in Pass::ALL {
            if pass == Pass::Supplements && !self.supplements {
                continue;
            }
            for pending in mem::take(&mut self.pending) {
                self.resolve_one(pending, pass);
            }
            if !self.chosen.is_empty() {
                break;
            }
        }
    }

    fn resolve_one(&mut self, pending: Pending<'a>, pass: Pass) {
        let from_repo;
        let candidates = if let Some(providers) = &pending.providers {
            &providers[..]
        } else {
            from_repo = self.query.what_provides(pending.dep);
            &from_repo
        };
        if candidates.iter().any(|p| self.installed.contains(p))
            || pending.owner.is_some()
                && candidates
                    .iter()
                    .any(|p| self.ignored.contains(pending.owner, p))
        {
            return;
        }
        if candidates.is_empty() {
            if pending.owner.is_none()
                || !(pending.dep.starts_with(b"rpmlib(")
                    || !self.keep_file_requires && pending.dep.starts_with(b"/"))
            {
                self.errors.push(missing(pending.dep, pending.owner));
            }
            return;
        }
        if candidates.len() > 1 && pass == Pass::Unique {
            self.pending.push(pending);
            return;
        }
        let mut reasons = Vec::new();
        let mut choices = self.prune_conflicts(candidates, &mut reasons);
        if choices.is_empty() {
            self.errors.push(with_owner(
                b"conflict for providers of ",
                pending.dep,
                pending.owner,
            ));
            reasons.sort_unstable();
            self.errors.extend(reasons);
            return;
        }
        if choices.len() > 1 && pass >= Pass::Preferences {
            self.prefer(pending.owner, &mut choices, pass >= Pass::Alternatives);
        }
        if choices.len() > 1 && pass >= Pass::Alternatives && pending.dep.contains(&b'|') {
            for alternative in alternatives(pending.dep) {
                let available: Vec<_> = self
                    .query
                    .what_provides(alternative)
                    .into_iter()
                    .filter(|p| choices.contains(p))
                    .collect();
                if !available.is_empty() {
                    choices = available;
                    break;
                }
            }
        }
        if choices.len() > 1 && pass >= Pass::Recommendations {
            self.populate_recommendation_choices();
            retain_if_any(&mut choices, |p| self.recommended.contains(p));
        }
        if choices.len() > 1 && pass >= Pass::Supplements && self.supplements {
            let mut preferred = Vec::new();
            for pkg in &choices {
                if self.query.package(pkg).is_some_and(|p| {
                    p.supplements
                        .iter()
                        .any(|dep| self.supplement_applies(dep, SupplementUse::Choice))
                }) {
                    preferred.push(*pkg);
                }
            }
            if !preferred.is_empty() {
                choices = preferred;
            }
        }
        match choices.as_mut_slice() {
            [choice] => self.choose(pending.dep, choice),
            _ if pass != Pass::Report => self.pending.push(pending),
            _ => {
                let mut message = with_owner(b"have choice for ", pending.dep, pending.owner);
                message.push(b':');
                choices.sort_unstable();
                for pkg in choices {
                    message.push(b' ');
                    message.extend_from_slice(pkg);
                }
                self.errors.push(message);
            }
        }
    }

    fn prune_conflicts(
        &mut self,
        candidates: &[Name<'a>],
        reasons: &mut Vec<BString>,
    ) -> Vec<Name<'a>> {
        candidates
            .iter()
            .copied()
            .filter(|p| {
                if let Some(banned) = self.forbidden.get(p) {
                    reasons.extend(banned.iter().map(|reason| provider_reason(p, reason)));
                    false
                } else {
                    !self.candidate_conflicts(p, Some(reasons))
                }
            })
            .collect()
    }

    fn candidate_conflicts(
        &mut self,
        name: Name<'a>,
        mut reasons: Option<&mut Vec<BString>>,
    ) -> bool {
        if self.ignore_conflicts {
            return false;
        }
        let Some(pkg) = self.query.package(name) else {
            return false;
        };
        let mut conflicts = false;
        for dep in &pkg.conflicts {
            if is_rich(dep) {
                if let Ok(clauses) =
                    rich::normalize(self.query, dep, Some(name), Kind::Conflicts, None)
                {
                    for mut clause in clauses {
                        if clause.positives.is_empty()
                            && !clause.conditions.is_empty()
                            && clause.conditions.iter().all(|p| self.installed.contains(p))
                        {
                            conflicts = true;
                            if let Some(reasons) = &mut reasons {
                                clause.conditions.sort_unstable();
                                reasons.extend(clause.conditions.iter().map(|p| {
                                    concat(&[b"(provider ", name, b" conflicts with ", p, b")"])
                                }));
                            }
                        }
                    }
                }
            } else {
                for p in self
                    .query
                    .what_provides(other_providers(dep))
                    .into_iter()
                    .filter(|p| self.installed.contains(p))
                {
                    conflicts = true;
                    if let Some(reasons) = &mut reasons {
                        reasons.push(concat(&[b"(provider ", name, b" conflicts with ", p, b")"]));
                    }
                }
            }
        }
        // Upstream prunes obsoletes only from candidates surviving the conflict pass.
        if !conflicts {
            for dep in &pkg.obsoletes {
                for p in self
                    .query
                    .what_provides(dep)
                    .into_iter()
                    .filter(|&p| p == nevr_name(dep) && self.installed.contains(p))
                {
                    conflicts = true;
                    if let Some(reasons) = &mut reasons {
                        reasons.push(concat(&[b"(provider ", name, b" obsoletes ", p, b")"]));
                    }
                }
            }
        }
        conflicts
    }

    fn prefer(&self, owner: Option<Name<'a>>, choices: &mut Vec<Name<'a>>, ordered: bool) {
        let preferred = |pkg: Name<'a>, negative: bool| {
            let has = |key: &[u8]| self.config.preferh.contains(key);
            if negative {
                has(&concat(&[b"-", pkg]))
                    || owner.is_some_and(|owner| has(&concat(&[b"-", owner, b":", pkg])))
            } else {
                has(pkg) || owner.is_some_and(|owner| has(&concat(&[owner, b":", pkg])))
            }
        };
        if self.config.preferh.is_empty() {
            return;
        }
        retain_if_any(choices, |p| !preferred(p, true));
        let mut positive = choices.iter().copied().filter(|p| preferred(p, false));
        if let Some(first) = positive.next() {
            if positive.next().is_none() {
                choices.clear();
                choices.push(first);
            } else if ordered {
                let chosen = self.config.prefer.iter().find_map(|pref| {
                    choices
                        .iter()
                        .copied()
                        .find(|&p| p == pref.as_slice() && preferred(p, false))
                });
                // obs-build selects the first *unqualified* matching entry; when
                // all matches were qualified, Perl installs the empty key.
                choices.clear();
                choices.push(chosen.unwrap_or_default());
            }
        }
    }

    fn populate_recommendation_choices(&mut self) {
        for name in self.recommendation_choices.drain(..) {
            if let Some(pkg) = self.query.package(name) {
                for dep in &pkg.recommends {
                    self.recommended.extend(self.query.what_provides(dep));
                }
            }
        }
    }

    fn queue_recommendations(&mut self) {
        for name in mem::take(&mut self.recommendations) {
            if let Some(pkg) = self.query.package(name) {
                for dep in &pkg.recommends {
                    if is_rich(dep) {
                        self.add_rich(dep, Some(name), Kind::Recommends, &mut BTreeMap::new());
                    } else {
                        let providers = self.query.what_provides(dep);
                        if !providers.iter().any(|p| self.installed.contains(p))
                            && providers.into_iter().any(|p| {
                                !self.forbidden.contains_key(p)
                                    && !self.candidate_conflicts(p, None)
                            })
                        {
                            self.pending.push(Pending {
                                dep,
                                owner: Some(name),
                                providers: None,
                            });
                        }
                    }
                }
            }
        }
    }

    fn queue_supplements(&mut self) {
        for index in 0..self.query.supplement_packages().len() {
            let pkg = self.query.supplement_packages()[index];
            let name = pkg.name.as_slice();
            if self.installed.contains(name)
                || self.forbidden.contains_key(name)
                || self.candidate_conflicts(name, None)
            {
                continue;
            }
            if let Some(dependency) = pkg
                .supplements
                .iter()
                .find(|dep| self.supplement_applies(dep, SupplementUse::Install))
            {
                self.choose(dependency, name);
            }
        }
    }

    fn supplement_applies(&mut self, dep: &[u8], purpose: SupplementUse) -> bool {
        if is_rich(dep) {
            // Choice pruning in Build::Expand skips a *fulfilled* rich supplement.
            // Installing supplemental packages below uses the ordinary predicate.
            return deps::parse_rich_dep(dep).is_some_and(|expr| {
                rich::fulfilled(self.query, &self.installed, &expr)
                    == (purpose == SupplementUse::Install)
            });
        }
        let mut has_installed = |cap: &[u8]| {
            self.query
                .what_provides(cap)
                .iter()
                .any(|p| self.installed.contains(p))
        };
        if purpose == SupplementUse::Install && dep.windows(3).any(|w| w == b" & ") {
            dep.split(|&b| b == b'&').map(trim).all(has_installed)
        } else {
            has_installed(dep)
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Pass {
    Unique,
    Conflicts,
    Preferences,
    Alternatives,
    Recommendations,
    Supplements,
    Report,
}

impl Pass {
    const ALL: [Self; 7] = [
        Self::Unique,
        Self::Conflicts,
        Self::Preferences,
        Self::Alternatives,
        Self::Recommendations,
        Self::Supplements,
        Self::Report,
    ];
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SupplementUse {
    Choice,
    Install,
}

fn with_owner(prefix: &[u8], dep: &[u8], owner: Option<&[u8]>) -> BString {
    match owner {
        Some(owner) => concat(&[prefix, dep, b" needed by ", owner]),
        None => concat(&[prefix, dep]),
    }
}

fn missing(dep: &[u8], owner: Option<&[u8]>) -> BString {
    with_owner(b"nothing provides ", dep, owner)
}

fn provider_reason(provider: &[u8], reason: &[u8]) -> BString {
    concat(&[b"(provider ", provider, b" ", reason, b")"])
}

fn retain_if_any<'a>(choices: &mut Vec<Name<'a>>, mut keep: impl FnMut(&Name<'a>) -> bool) {
    if choices.iter().any(&mut keep) {
        choices.retain(keep);
    }
}

fn nevr_name(dependency: &[u8]) -> &[u8] {
    dependency
        .iter()
        .position(|b| matches!(b, b'<' | b'=' | b'>'))
        .map_or(dependency, |end| trim_end(&dependency[..end]))
}
