use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::mem;

use crate::{DepId, PkgId, Pool, Relation};

use super::debug::Trace;
use super::rich::{self, Clause, Form, Formula, Literal};
use super::{
    DecodedRequest, ExpandProblem, ExpandResult, Expander, Flags, Kind, NameRules,
    exact_name_providers,
};

const DIRECT_DEPS_END: &str = "--directdepsend--";
const MAX_VERSION_HINTS: usize = 4;

struct Pending {
    dep: DepId,
    who: Option<PkgId>,
    kind: Kind,
    providers: Option<Vec<PkgId>>,
}

impl Pending {
    fn require(dep: DepId, who: Option<PkgId>) -> Self {
        Self {
            dep,
            who,
            kind: Kind::Requires,
            providers: None,
        }
    }
}

struct Choice {
    pending: Pending,
    providers: Vec<PkgId>,
}

struct Conditional {
    dep: DepId,
    who: Option<PkgId>,
    kind: Kind,
    clause: Clause,
}

#[derive(Clone, Copy)]
struct Blocker {
    source: PkgId,
    obsolete: bool,
    requirement: Option<DepId>,
}

#[derive(Clone, Copy)]
struct Hit {
    other: PkgId,
    obsolete: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BlockReport {
    Trace,
    Provider,
    Selected,
}

pub(super) struct Expansion<'pool> {
    pub(super) pool: &'pool mut Pool,
    pub(super) installed: HashSet<PkgId>,
    config: &'pool Expander,
    trace: &'pool mut Trace,
    flags: Flags,
    rpm: bool,
    request_ignores: NameRules,
    ignore_project_ignores: bool,
    native: Option<Vec<Option<DepId>>>,
    selected: Vec<PkgId>,
    todo: Vec<Pending>,
    conditional: Vec<Conditional>,
    watched: HashSet<PkgId>,
    blocked: HashSet<PkgId>,
    blockers: HashMap<PkgId, Vec<Blocker>>,
    indexed_blockers: usize,
    recommended: HashSet<PkgId>,
    have_recommends: bool,
    indexed_recommends: usize,
    expanded_recommends: usize,
    errors: Vec<ExpandProblem>,
}

impl<'pool> Expansion<'pool> {
    pub(super) fn new(
        config: &'pool Expander,
        pool: &'pool mut Pool,
        request: &DecodedRequest<'_>,
        trace: &'pool mut Trace,
    ) -> Self {
        let mut request_ignores = NameRules::default();
        for ignore in &request.ignores {
            request_ignores.add(pool, ignore, 0);
        }
        let rpm = pool.is_rpm();
        let native = (request.extract_native && pool.has_multiarch()).then(Vec::new);
        Self {
            pool,
            installed: HashSet::new(),
            config,
            trace,
            flags: Flags {
                ignore_conflicts: config.flags.ignore_conflicts || request.flags.ignore_conflicts,
                do_recommends: config.flags.do_recommends || request.flags.do_recommends,
                do_supplements: config.flags.do_supplements || request.flags.do_supplements,
                keep_file_requires: !rpm
                    || config.flags.keep_file_requires
                    || request.flags.keep_file_requires,
            },
            rpm,
            request_ignores,
            ignore_project_ignores: request.ignore_project_ignores,
            native,
            selected: Vec::new(),
            todo: Vec::new(),
            conditional: Vec::new(),
            watched: HashSet::new(),
            blocked: HashSet::new(),
            blockers: HashMap::new(),
            indexed_blockers: 0,
            recommended: HashSet::new(),
            have_recommends: false,
            indexed_recommends: 0,
            expanded_recommends: 0,
            errors: Vec::new(),
        }
    }

    pub(super) fn run(
        mut self,
        request: &DecodedRequest<'_>,
    ) -> Result<ExpandResult, Vec<ExpandProblem>> {
        let mut to_install = Vec::new();
        for (source, target) in &self.config.conflicts {
            if source.is_none() {
                self.blocked
                    .extend(exact_name_providers(self.pool, *target));
            }
        }
        for (kind, dep) in &request.deps {
            let dep = self.pool.parse_dep(dep);
            if self.bad_dependency(dep, None) {
                continue;
            }
            match kind {
                Kind::Requires | Kind::Conflicts if rich::is_complex(self.pool, dep) => {
                    self.add_complex(dep, None, *kind);
                }
                Kind::Requires => self.todo.push(Pending::require(dep, None)),
                Kind::Conflicts | Kind::Obsoletes => {
                    self.blocked.extend(matching_providers(
                        self.pool,
                        dep,
                        *kind == Kind::Obsoletes,
                    ));
                }
                Kind::Recommends => unreachable!("requests do not contain recommendations"),
            }
        }
        for dep in &request.direct {
            let dep = self.pool.parse_dep(dep);
            if self.bad_dependency(dep, None) {
                continue;
            }
            if rich::is_complex(self.pool, dep) {
                self.add_complex(dep, None, Kind::Requires);
                continue;
            }
            let mut exact = None;
            let mut alternative = false;
            for package in self.pool.providers(dep) {
                if !self.pool.matches_nevr(package, dep) {
                    alternative = true;
                } else if exact.replace(package).is_some() {
                    exact = None;
                    break;
                }
            }
            if let Some(package) = exact
                && alternative
                && self.blocked.contains(&package)
            {
                if self.trace.enabled() {
                    self.describe_blockers(package, BlockReport::Trace);
                }
                exact = None;
            }
            if let Some(package) = exact {
                self.select(&mut to_install, package, dep, None);
            } else {
                self.todo.push(Pending::require(dep, None));
            }
        }
        if let Some(native) = &mut self.native {
            native.push(None);
        }

        // Direct conflicts are reported before expanding any selected package.
        let mut checked = HashSet::new();
        for &package in &to_install {
            if self.blocked.contains(&package) && checked.insert(package) {
                self.describe_blockers(package, BlockReport::Selected);
            }
        }
        while self.errors.is_empty() {
            if !to_install.is_empty() {
                self.install_batch(&mut to_install);
                continue;
            }
            if self.todo.is_empty() {
                if self.flags.do_recommends {
                    self.trace
                        .write(format_args!("--- now doing recommended packages\n"));
                    self.add_recommends();
                    if !self.todo.is_empty() {
                        continue;
                    }
                }
                if self.flags.do_supplements {
                    self.trace
                        .write(format_args!("--- now doing supplemented packages\n"));
                    self.add_supplements(&mut to_install);
                    if !to_install.is_empty() {
                        continue;
                    }
                }
                break;
            }

            self.trace
                .write(format_args!("--- now doing normal dependencies\n"));
            let progress = self.process_todo(false, &mut to_install);
            if !progress && self.errors.is_empty() && !self.todo.is_empty() {
                self.trace
                    .write(format_args!("--- now doing normal dependencies\n"));
                self.process_todo(true, &mut to_install);
            }
        }

        if !self.errors.is_empty() {
            return Err(self.errors);
        }

        let mut native = self.native.take().unwrap_or_default();
        native.retain(|dep| {
            dep.is_none_or(|dep| {
                self.pool
                    .providers(dep)
                    .iter()
                    .all(|package| !self.installed.contains(package))
            })
        });
        if native.last() == Some(&None) {
            native.pop();
        }
        let native = native
            .into_iter()
            .map(|dep| {
                dep.map_or_else(|| DIRECT_DEPS_END.to_owned(), |dep| self.pool.dep_text(dep))
            })
            .collect();
        let packages = self
            .selected
            .iter()
            .map(|&package| self.name(package))
            .collect();
        Ok(ExpandResult { packages, native })
    }

    fn name(&self, package: PkgId) -> String {
        self.pool
            .pkg(package)
            .map_or("system:system", |pkg| pkg.name())
            .to_owned()
    }

    fn name_id(&self, package: Option<PkgId>) -> Option<DepId> {
        package
            .and_then(|package| self.pool.pkg(package))
            .map(|pkg| pkg.name_id())
    }

    fn select(
        &mut self,
        to_install: &mut Vec<PkgId>,
        package: PkgId,
        dep: DepId,
        who: Option<PkgId>,
    ) {
        if self.native.is_some() {
            let multiarch = self.pool.pkg(package).and_then(|pkg| pkg.multiarch());
            let native = match multiarch {
                Some("foreign") => true,
                Some("allowed") => self.pool.dep_text(dep).contains(":any"),
                _ => false,
            };
            if native {
                if self.trace.enabled() {
                    let dep = self.pool.dep_text(dep);
                    let package = self.trace_name(package);
                    let multiarch = multiarch.expect("native providers have multiarch metadata");
                    self.trace.write(format_args!(
                        "set {dep} to native because of {package} [{multiarch}]\n"
                    ));
                }
                if let Some(entries) = &mut self.native
                    && (multiarch == Some("allowed") || !entries.contains(&Some(dep)))
                {
                    entries.push(Some(dep));
                }
                return;
            }
        }
        if self.trace.enabled() {
            let package = self.trace_name(package);
            let who = who.map_or_else(|| "(direct)".to_owned(), |who| self.name(who));
            let dep = self.pool.dep_text(dep);
            self.trace
                .write(format_args!("added {package} because of {who}:{dep}\n"));
        }
        to_install.push(package);
    }

    fn trace_name(&self, package: PkgId) -> String {
        self.pool.pkg(package).map_or_else(
            || self.name(package),
            |pkg| format!("{}@{}", pkg.name(), pkg.repo_name()),
        )
    }

    fn trace_package(&self, package: PkgId, repo: bool) -> String {
        let Some(pkg) = self.pool.pkg(package) else {
            return self.name(package);
        };
        let mut text = pkg.name().to_owned();
        let evr = self.pool.dep_text(pkg.evr_id());
        let mut version = evr.as_str();
        if self.rpm
            && let Some((before_release, release)) = version.rsplit_once('-')
            && let Some((release, _)) = release.split_once(':')
        {
            version = &version[..before_release.len() + 1 + release.len()];
        }
        if !version.is_empty() {
            text.push('-');
            text.push_str(version);
        }
        if !pkg.arch().is_empty() {
            text.push('.');
            text.push_str(pkg.arch());
        }
        if repo {
            text.push('@');
            text.push_str(pkg.repo_name());
        }
        text
    }

    fn bad_dependency(&mut self, dep: DepId, package: Option<PkgId>) -> bool {
        let Some((_, text, Relation::Error)) = self.pool.relation(dep) else {
            return false;
        };
        self.errors.push(ExpandProblem::BadDependency {
            dependency: self.pool.dep_text(text),
            package: package.map(|package| self.name(package)),
        });
        true
    }

    fn matches_ignore(&self, consumer: Option<DepId>, target: DepId) -> bool {
        self.request_ignores.rank(consumer, target).is_some()
            || (!self.ignore_project_ignores
                && self.config.ignores.rank(consumer, target).is_some())
    }

    pub(super) fn ignored(&mut self, package: PkgId, mut dep: DepId) -> bool {
        while let Some((left, _, _)) = self.pool.relation(dep) {
            dep = left;
        }
        if self.matches_ignore(self.name_id(Some(package)), dep) {
            return true;
        }
        let name = self.pool.dep_atom_bytes(dep).unwrap_or_default();
        name.starts_with(b"rpmlib(")
            || (name.starts_with(b"/")
                && !self.flags.keep_file_requires
                && (self.config.fileprovides.is_empty() || self.pool.providers(dep).is_empty()))
    }

    fn install_batch(&mut self, to_install: &mut Vec<PkgId>) {
        let mut recheck = false;
        to_install.retain(|&package| {
            if !self.installed.insert(package) {
                return false;
            }
            recheck |= self.watched.remove(&package);
            true
        });
        if recheck {
            self.recheck_conditions();
        }
        if self.errors.is_empty() {
            for package in to_install.drain(..) {
                self.install(package);
            }
        } else {
            to_install.clear();
        }
    }

    fn install(&mut self, package: PkgId) {
        self.selected.push(package);
        if self.blocked.contains(&package) {
            self.describe_blockers(package, BlockReport::Selected);
        }

        if let Some(name) = self.name_id(Some(package)) {
            let blocker = Blocker {
                source: package,
                obsolete: false,
                requirement: None,
            };
            for &(left, right) in &self.config.conflicts {
                let Some(left) = left else { continue };
                for (from, to) in [(left, right), (right, left)] {
                    if from == name {
                        for other in exact_name_providers(self.pool, to) {
                            if self.installed.contains(&other) {
                                self.conflict(Some(package), other, false, false);
                            } else {
                                self.block(other, Some(blocker));
                            }
                        }
                    }
                }
            }
        }

        for index in 0.. {
            let Some(dep) = dependency(self.pool, package, Kind::Requires, index) else {
                break;
            };
            if dep.is_prereq_marker() || self.bad_dependency(dep, Some(package)) {
                continue;
            }
            if rich::is_complex(self.pool, dep) {
                self.add_complex(dep, Some(package), Kind::Requires);
            } else if !self.ignored(package, dep) {
                self.todo.push(Pending::require(dep, Some(package)));
            }
        }
        if !self.flags.ignore_conflicts {
            for kind in [Kind::Conflicts, Kind::Obsoletes] {
                let obsolete = kind == Kind::Obsoletes;
                for index in 0.. {
                    let Some(dep) = dependency(self.pool, package, kind, index) else {
                        break;
                    };
                    if !obsolete {
                        if self.bad_dependency(dep, Some(package)) {
                            continue;
                        }
                        if rich::is_complex(self.pool, dep) {
                            self.add_complex(dep, Some(package), kind);
                            continue;
                        }
                    }
                    for other in matching_providers(self.pool, dep, obsolete) {
                        if other != package {
                            if self.installed.contains(&other) {
                                self.conflict(Some(package), other, obsolete, false);
                            } else {
                                let blocker = self.trace.enabled().then_some(Blocker {
                                    source: package,
                                    obsolete,
                                    requirement: None,
                                });
                                self.block(other, blocker);
                            }
                        }
                    }
                }
            }
            if self.trace.enabled() {
                self.indexed_blockers = self.selected.len();
            }
        }
    }

    fn block(&mut self, package: PkgId, blocker: Option<Blocker>) {
        self.blocked.insert(package);
        if let Some(blocker) = blocker {
            self.blockers.entry(package).or_default().push(blocker);
        }
    }

    fn describe_blockers(&mut self, package: PkgId, report: BlockReport) {
        // Simple blockers are indexed only on failure. Synthetic and rich reasons
        // are recorded when created; that diagnostic ordering is observable in XS.
        if !self.flags.ignore_conflicts {
            for i in self.indexed_blockers..self.selected.len() {
                let source = self.selected[i];
                for kind in [Kind::Conflicts, Kind::Obsoletes] {
                    let obsolete = kind == Kind::Obsoletes;
                    for index in 0.. {
                        let Some(dep) = dependency(self.pool, source, kind, index) else {
                            break;
                        };
                        if !obsolete && rich::is_complex(self.pool, dep) {
                            continue;
                        }
                        let blocker = Blocker {
                            source,
                            obsolete,
                            requirement: None,
                        };
                        for other in matching_providers(self.pool, dep, obsolete) {
                            if other != source {
                                self.blockers.entry(other).or_default().push(blocker);
                            }
                        }
                    }
                }
            }
            self.indexed_blockers = self.selected.len();
        }
        let provider = report == BlockReport::Provider;
        let Some(blockers) = self.blockers.get(&package) else {
            if report == BlockReport::Trace {
                let package = self.trace_package(package, false);
                self.trace
                    .write(format_args!("ignoring conflicted provider {package}\n"));
            } else {
                self.errors.push(ExpandProblem::Blocked {
                    package: self.name(package),
                    by: None,
                    obsolete: false,
                    provider,
                });
            }
            return;
        };
        for blocker in blockers {
            if report == BlockReport::Trace {
                let package = self.trace_package(package, false);
                let source = self.trace_package(blocker.source, false);
                let verb = if blocker.obsolete {
                    "obsoletes"
                } else {
                    "conflicts with"
                };
                self.trace.write(format_args!(
                    "ignoring provider {package} because installed {source} {verb} it\n"
                ));
                continue;
            }
            let problem = if let Some(dep) = blocker.requirement.filter(|_| provider) {
                ExpandProblem::ProviderBreaksRequirement {
                    provider: self.name(package),
                    dependency: self.pool.dep_text(dep),
                    required_by: self.name(blocker.source),
                }
            } else {
                ExpandProblem::Blocked {
                    package: self.name(package),
                    by: Some(self.name(blocker.source)),
                    obsolete: blocker.obsolete,
                    provider,
                }
            };
            self.errors.push(problem);
        }
    }

    fn conflict(&mut self, package: Option<PkgId>, other: PkgId, obsolete: bool, provider: bool) {
        self.errors.push(ExpandProblem::Conflict {
            package: package.map(|package| self.name(package)),
            other: self.name(other),
            obsolete,
            provider,
        });
    }

    fn add_complex(&mut self, dep: DepId, who: Option<PkgId>, kind: Kind) {
        let formula = if kind == Kind::Conflicts {
            self.normalize(dep, Form::Dnf, None).invert()
        } else {
            let ignored_by = if kind == Kind::Requires { who } else { None };
            self.normalize(dep, Form::Cnf, ignored_by)
        };
        match formula {
            Formula::Constant(true) => {}
            Formula::Constant(false) => match kind {
                Kind::Conflicts => {
                    self.errors.push(ExpandProblem::AlwaysConflicts {
                        dependency: self.pool.dep_text(dep),
                        package: who.map(|package| self.name(package)),
                    });
                }
                Kind::Requires => self.no_provider(dep, who, false),
                _ => {}
            },
            Formula::Blocks(clauses) => {
                for clause in clauses {
                    let conditional = Conditional {
                        dep,
                        who,
                        kind,
                        clause,
                    };
                    if let Some(conditional) = self.check_condition(conditional) {
                        for literal in &conditional.clause {
                            if let Literal::Absent(package) = literal {
                                self.watched.insert(*package);
                            }
                        }
                        self.conditional.push(conditional);
                    }
                }
            }
        }
    }

    fn check_condition(&mut self, conditional: Conditional) -> Option<Conditional> {
        let Conditional {
            dep,
            who,
            kind,
            clause,
        } = &conditional;
        let mut positives = false;
        let mut missing = None;
        let mut several_missing = false;
        for &literal in clause {
            match literal {
                Literal::Present(package) => {
                    if self.installed.contains(&package) {
                        return None;
                    }
                    positives = true;
                }
                Literal::Absent(package)
                    if Some(package) != *who && !self.installed.contains(&package) =>
                {
                    several_missing |= missing.replace(package).is_some();
                }
                Literal::Absent(_) => {}
            }
        }
        if !positives && *kind == Kind::Recommends {
            return None;
        }
        match missing {
            None if positives => {
                let providers = conditional
                    .clause
                    .into_iter()
                    .filter_map(|literal| match literal {
                        Literal::Present(package) => Some(package),
                        Literal::Absent(_) => None,
                    })
                    .collect();
                self.todo.push(Pending {
                    dep: conditional.dep,
                    who: conditional.who,
                    kind: conditional.kind,
                    providers: Some(providers),
                });
            }
            None => {
                for &literal in clause {
                    if let Literal::Absent(other) = literal
                        && Some(other) != *who
                    {
                        if *kind == Kind::Requires {
                            self.no_provider(*dep, *who, false);
                            break;
                        }
                        self.conflict(*who, other, false, false);
                    }
                }
            }
            Some(package) if !positives && !several_missing => {
                let blocker = who.map(|source| Blocker {
                    source,
                    obsolete: false,
                    requirement: (*kind == Kind::Requires).then_some(*dep),
                });
                self.block(package, blocker);
            }
            Some(_) => return Some(conditional),
        }
        None
    }

    fn recheck_conditions(&mut self) {
        let mut conditional = mem::take(&mut self.conditional);
        let mut active = 0;
        // Preserve the order in which clauses declare new jobs or conflicts.
        for i in 0..conditional.len() {
            conditional.swap(active, i);
            // Retaining an owned clause without cloning needs a move out of the list.
            let clause = mem::take(&mut conditional[active].clause);
            let entry = &conditional[active];
            let entry = Conditional {
                dep: entry.dep,
                who: entry.who,
                kind: entry.kind,
                clause,
            };
            if let Some(entry) = self.check_condition(entry) {
                conditional[active] = entry;
                active += 1;
            }
        }
        conditional.truncate(active);
        self.conditional = conditional;
    }

    fn allowed(&mut self, package: PkgId, report_blocked: bool) -> bool {
        if self.blocked.contains(&package) {
            if report_blocked && self.trace.enabled() {
                self.describe_blockers(package, BlockReport::Trace);
            }
            return false;
        }
        if !self.trace.enabled() {
            return !self.outgoing_conflicts(package, true, |_| false);
        }
        let mut hits = Vec::new();
        self.outgoing_conflicts(package, true, |hit| {
            hits.push(hit);
            true
        });
        for &Hit { other, obsolete } in &hits {
            let package = self.trace_package(package, false);
            let other = self.trace_package(other, false);
            let verb = if obsolete {
                "obsoletes"
            } else {
                "conflicts with"
            };
            self.trace.write(format_args!(
                "ignoring provider {package} because it {verb} installed {other}\n"
            ));
        }
        hits.is_empty()
    }

    fn outgoing_conflicts(
        &mut self,
        package: PkgId,
        first_kind: bool,
        mut on_hit: impl FnMut(Hit) -> bool,
    ) -> bool {
        if self.flags.ignore_conflicts {
            return false;
        }
        let mut found = false;
        for kind in [Kind::Conflicts, Kind::Obsoletes] {
            let obsolete = kind == Kind::Obsoletes;
            for index in 0.. {
                let Some(dep) = dependency(self.pool, package, kind, index) else {
                    break;
                };
                if !obsolete && rich::is_complex(self.pool, dep) {
                    // Do not prune an always-conflicting package here. Its detailed
                    // error is emitted when selected, as for a malformed conflict.
                    if let Formula::Blocks(clauses) = self.normalize(dep, Form::Dnf, None).invert()
                    {
                        for clause in clauses {
                            if clause.iter().all(|literal| match literal {
                                Literal::Absent(other) => self.installed.contains(other),
                                Literal::Present(_) => false,
                            }) {
                                for literal in clause {
                                    if let Literal::Absent(other) = literal {
                                        found = true;
                                        if !on_hit(Hit { other, obsolete }) {
                                            return true;
                                        }
                                    }
                                }
                            }
                        }
                    }
                    continue;
                }
                for other in matching_providers(self.pool, dep, obsolete) {
                    if other != package && self.installed.contains(&other) {
                        found = true;
                        if !on_hit(Hit { other, obsolete }) {
                            return true;
                        }
                    }
                }
            }
            if found && first_kind {
                break;
            }
        }
        found
    }

    fn process_todo(&mut self, prune: bool, to_install: &mut Vec<PkgId>) -> bool {
        let mut progress = false;
        let mut choices = Vec::new();
        let mut todo = mem::take(&mut self.todo);
        for pending in todo.drain(..) {
            let Pending { dep, who, kind, .. } = pending;
            let providers = match &pending.providers {
                Some(providers) => Cow::Borrowed(providers.as_slice()),
                None => Cow::Owned(self.pool.providers(dep)),
            };
            if providers.is_empty() {
                if kind != Kind::Recommends {
                    self.no_provider(dep, who, true);
                }
                continue;
            }
            let consumer = self.name_id(who);
            if providers.iter().any(|&package| {
                self.installed.contains(&package)
                    || (kind == Kind::Requires
                        && who.is_some()
                        && self
                            .name_id(Some(package))
                            .is_some_and(|name| self.matches_ignore(consumer, name)))
            }) {
                continue;
            }
            if !prune && providers.len() > 1 {
                self.todo.push(pending);
                continue;
            }

            // Keep the original provider order for diagnostics and deferred clauses.
            let mut allowed = providers
                .iter()
                .copied()
                .filter(|&package| self.allowed(package, true));
            match (allowed.next(), allowed.next()) {
                (None, _) => {
                    if kind != Kind::Recommends {
                        self.conflicting_providers(dep, who, &providers);
                    }
                }
                (Some(package), None) => {
                    self.select(to_install, package, dep, who);
                    progress = true;
                }
                (Some(first), Some(second)) => {
                    let mut remaining = vec![first, second];
                    remaining.extend(allowed);
                    if self.trace.enabled() {
                        let who = who.map_or_else(|| "(direct)".to_owned(), |who| self.name(who));
                        let dep = self.pool.dep_text(dep);
                        self.trace
                            .write(format_args!("undecided about {who}:{dep}:"));
                        for &package in &remaining {
                            let package = self.trace_name(package);
                            self.trace.write(format_args!(" {package}"));
                        }
                        self.trace.write(format_args!("\n"));
                    }
                    choices.push(Choice {
                        pending,
                        providers: remaining,
                    });
                }
            }
        }
        if !choices.is_empty() {
            if progress {
                self.todo
                    .extend(choices.into_iter().map(|choice| choice.pending));
            } else {
                progress = self.resolve_choices(choices, to_install);
            }
        }
        progress
    }

    fn conflicting_providers(&mut self, dep: DepId, who: Option<PkgId>, providers: &[PkgId]) {
        self.errors.push(ExpandProblem::ConflictingProviders {
            dependency: self.pool.dep_text(dep),
            required_by: who.map(|package| self.name(package)),
        });
        for &package in providers {
            if self.blocked.contains(&package) {
                self.describe_blockers(package, BlockReport::Provider);
                if providers.len() == 1 {
                    continue;
                }
            }
            let mut hits = Vec::new();
            self.outgoing_conflicts(package, false, |hit| {
                hits.push(hit);
                true
            });
            for Hit { other, obsolete } in hits {
                self.conflict(Some(package), other, obsolete, true);
            }
        }
    }

    fn no_provider(&mut self, dep: DepId, who: Option<PkgId>, hints: bool) {
        if hints && self.trace.enabled() {
            let dep = self.pool.dep_text(dep);
            if let Some(who) = who {
                let who = self.trace_package(who, true);
                self.trace
                    .write(format_args!("nothing provides {dep} needed by {who}\n"));
            } else {
                self.trace.write(format_args!("nothing provides {dep}\n"));
            }
        }
        self.errors.push(ExpandProblem::NoProvider {
            dependency: self.pool.dep_text(dep),
            required_by: who.map(|package| self.name(package)),
        });
        let Some((name, evr, relation)) = self.pool.relation(dep).filter(|_| hints) else {
            return;
        };
        if !matches!(
            relation,
            Relation::Less
                | Relation::Equal
                | Relation::Greater
                | Relation::LessEqual
                | Relation::GreaterEqual
                | Relation::NotEqual
                | Relation::AnyVersion
        ) || self.pool.relation(name).is_some()
            || self.pool.relation(evr).is_some()
        {
            return;
        }
        let mut count = 0;
        for package in self.pool.providers(name) {
            for index in 0.. {
                let Some(provide) = self
                    .pool
                    .pkg(package)
                    .and_then(|pkg| pkg.provides().get(index).copied())
                else {
                    break;
                };
                let Some((provided_name, version, _)) = self.pool.relation(provide) else {
                    continue;
                };
                if provided_name != name || self.pool.relation(version).is_some() {
                    continue;
                }
                let Some(pkg) = self.pool.pkg(package) else {
                    continue;
                };
                let provider = (pkg.name_id() != name || pkg.evr_id() != version)
                    .then(|| pkg.name().to_owned());
                let version = self.pool.dep_text(version);
                if self.trace.enabled() {
                    let package = self.trace_package(package, true);
                    let verb = if provider.is_some() {
                        "provides"
                    } else {
                        "has"
                    };
                    self.trace
                        .write(format_args!("{package} {verb} version {version}\n"));
                }
                self.errors
                    .push(ExpandProblem::ProvidedVersion { version, provider });
                count += 1;
                if count >= MAX_VERSION_HINTS {
                    return;
                }
            }
        }
    }

    fn resolve_choices(&mut self, mut choices: Vec<Choice>, to_install: &mut Vec<PkgId>) -> bool {
        // Try every choice at the same priority before selecting a package.
        // Any progress restarts expansion before the next weaker tie-breaker.
        self.trace
            .write(format_args!("--- now doing undecided dependencies\n"));
        for stage in [
            Stage::Preference,
            Stage::Ordered,
            Stage::Recommended,
            Stage::Supplemented,
        ] {
            if stage == Stage::Recommended {
                self.index_recommends();
                if !self.have_recommends {
                    continue;
                }
                self.trace.write(format_args!(
                    "now doing undecided dependencies with recommends\n"
                ));
            } else if stage == Stage::Supplemented {
                if !self.flags.do_supplements {
                    continue;
                }
                self.trace.write(format_args!(
                    "now doing undecided dependencies with supplements\n"
                ));
            }
            let before = choices.len();
            choices.retain_mut(|choice| {
                self.prune_choice(choice, stage);
                if let [package] = choice.providers.as_slice() {
                    self.select(to_install, *package, choice.pending.dep, choice.pending.who);
                    false
                } else {
                    true
                }
            });
            if choices.len() != before {
                self.todo
                    .extend(choices.into_iter().map(|choice| choice.pending));
                return true;
            }
        }

        for Choice { pending, providers } in choices {
            let mut providers: Vec<_> = providers
                .into_iter()
                .map(|package| self.name(package))
                .collect();
            providers.sort_unstable();
            self.errors.push(ExpandProblem::Choice {
                dependency: self.pool.dep_text(pending.dep),
                required_by: pending.who.map(|package| self.name(package)),
                providers,
            });
        }
        false
    }

    fn prune_choice(&mut self, choice: &mut Choice, stage: Stage) {
        let dep = choice.pending.dep;
        let consumer = self.name_id(choice.pending.who);
        let providers = &mut choice.providers;
        match stage {
            Stage::Preference | Stage::Ordered => {
                if stage == Stage::Preference {
                    retain_if_any(providers, |&package| {
                        !self
                            .name_id(Some(package))
                            .is_some_and(|name| self.config.disfavor.rank(consumer, name).is_some())
                    });
                }
                if providers.len() < 2 {
                    return;
                }
                let mut preferences = providers.iter().filter_map(|&package| {
                    let name = self.name_id(Some(package))?;
                    Some((self.config.prefer.rank(consumer, name)?, package))
                });
                if let Some(first) = preferences.next() {
                    let preferred = if stage == Stage::Ordered {
                        preferences.fold(first, |best, current| best.min(current)).1
                    } else if preferences.next().is_none() {
                        first.1
                    } else {
                        return;
                    };
                    providers.clear();
                    providers.push(preferred);
                    return;
                }
                if stage == Stage::Ordered
                    && !self.rpm
                    && matches!(self.pool.relation(dep), Some((_, _, Relation::Or)))
                {
                    self.prune_or(dep, providers);
                }
            }
            Stage::Recommended => {
                retain_if_any(providers, |package| self.recommended.contains(package));
            }
            Stage::Supplemented => {
                let mut matching = Vec::new();
                matching.extend(
                    providers
                        .iter()
                        .copied()
                        .filter(|&package| self.supplement(package).is_some()),
                );
                if !matching.is_empty() {
                    *providers = matching;
                }
            }
        }
    }

    fn prune_or(&mut self, mut dep: DepId, providers: &mut Vec<PkgId>) {
        loop {
            let (branch, rest) = match self.pool.relation(dep) {
                Some((left, right, Relation::Or)) => (left, Some(right)),
                _ => (dep, None),
            };
            let branch = self.pool.providers(branch);
            if retain_if_any(providers, |package| branch.binary_search(package).is_ok()) {
                return;
            }
            let Some(rest) = rest else { return };
            dep = rest;
        }
    }

    fn index_recommends(&mut self) {
        for i in self.indexed_recommends..self.selected.len() {
            let package = self.selected[i];
            for index in 0.. {
                let Some(dep) = dependency(self.pool, package, Kind::Recommends, index) else {
                    break;
                };
                self.have_recommends = true;
                self.recommended.extend(self.pool.providers(dep));
            }
        }
        self.indexed_recommends = self.selected.len();
    }

    fn add_recommends(&mut self) {
        for i in self.expanded_recommends..self.selected.len() {
            let package = self.selected[i];
            for index in 0.. {
                let Some(dep) = dependency(self.pool, package, Kind::Recommends, index) else {
                    break;
                };
                if rich::is_complex(self.pool, dep) {
                    self.add_complex(dep, Some(package), Kind::Recommends);
                } else {
                    let mut available = false;
                    for provider in self.pool.providers(dep) {
                        if self.installed.contains(&provider) {
                            available = false;
                            break;
                        }
                        if !available {
                            available = self.allowed(provider, false);
                        }
                    }
                    if available {
                        // XS accepts simple recommendations into the normal queue after
                        // verifying that at least one usable provider exists.
                        self.todo.push(Pending::require(dep, Some(package)));
                    }
                }
            }
        }
        self.expanded_recommends = self.selected.len();
    }

    fn supplement(&mut self, package: PkgId) -> Option<DepId> {
        for index in 0.. {
            let Some(dep) = self
                .pool
                .pkg(package)
                .and_then(|pkg| pkg.supplements().get(index).copied())
            else {
                break;
            };
            if self.fulfilled(dep) {
                return Some(dep);
            }
        }
        None
    }

    fn add_supplements(&mut self, to_install: &mut Vec<PkgId>) {
        // Package IDs are insertion-ordered; simultaneous supplements are installed
        // as one batch, including conflicts among the newly selected packages.
        let candidates: Vec<_> = self
            .pool
            .package_ids()
            .filter(|&id| {
                !self.installed.contains(&id)
                    && !self.blocked.contains(&id)
                    && self
                        .pool
                        .pkg(id)
                        .is_some_and(|pkg| !pkg.supplements().is_empty())
                    && self.pool.is_installable(id)
            })
            .collect();
        for package in candidates {
            if self.allowed(package, false)
                && let Some(dep) = self.supplement(package)
            {
                if self.trace.enabled() {
                    let package = self.trace_name(package);
                    let dep = self.pool.dep_text(dep);
                    self.trace.write(format_args!(
                        "added {package} because it supplements {dep}\n"
                    ));
                }
                to_install.push(package);
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    Preference,
    Ordered,
    Recommended,
    Supplemented,
}

fn retain_if_any<T>(items: &mut Vec<T>, mut keep: impl FnMut(&T) -> bool) -> bool {
    let Some(first) = items.iter().position(&mut keep) else {
        return false;
    };
    items.drain(..first);
    let mut index = 0;
    items.retain(|item| {
        index += 1;
        index == 1 || keep(item)
    });
    true
}

fn dependency(pool: &Pool, package: PkgId, kind: Kind, index: usize) -> Option<DepId> {
    let pkg = pool.pkg(package)?;
    let deps = match kind {
        Kind::Requires => pkg.requires(),
        Kind::Conflicts => pkg.conflicts(),
        Kind::Obsoletes => pkg.obsoletes(),
        Kind::Recommends => pkg.recommends(),
    };
    deps.get(index).copied()
}

fn matching_providers(pool: &mut Pool, dep: DepId, obsolete: bool) -> Vec<PkgId> {
    let mut providers = pool.providers(dep);
    if obsolete {
        providers.retain(|&package| pool.matches_nevr(package, dep));
    }
    providers
}
