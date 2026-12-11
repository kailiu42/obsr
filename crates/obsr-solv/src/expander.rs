//! OBS build-dependency expansion. This is a greedy expander, not a SAT solver.
//!
//! Based on Perl-BSSolv's expander, copyright 2009–2017 SUSE Linux Products GmbH,
//! available under the same terms as Perl itself.

mod debug;
mod diagnostics;
mod engine;
mod rich;

use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;

pub use diagnostics::ExpandProblem;

use crate::{DepId, PkgId, Pool};

/// Project settings controlling dependency expansion.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExpanderConfig {
    /// Ordered preferences; a leading `-` disfavors a package.
    /// `consumer:provider` limits a preference to one consumer.
    pub prefer: Vec<String>,
    /// Ignored requirements or provider names, optionally scoped as `consumer:name`.
    pub ignore: Vec<String>,
    /// Forbidden packages (`name`) or symmetric conflicts (`name:other,third`).
    pub conflict: Vec<String>,
    /// Additional providers of each file, matched by exact package name.
    pub fileprovides: BTreeMap<String, Vec<String>>,
    /// Ignore repository package conflicts and obsoletes, but not explicit job conflicts.
    pub ignore_conflicts: bool,
    /// Expand recommendations after required dependencies.
    pub do_recommends: bool,
    /// Expand supplements and use them to resolve ambiguous choices.
    pub do_supplements: bool,
    /// Do not implicitly drop file requirements in RPM pools.
    pub keep_file_requires: bool,
    /// XS debug flags: `1` writes both sinks, `2` writes stdout, `4` captures bytes.
    pub expand_debug: u8,
}

/// The selected package names and any dependencies moved to native expansion.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExpandResult {
    /// Package names in the order they were selected.
    pub packages: Vec<String>,
    /// Native dependencies in selection order, possibly separated by `--directdepsend--`.
    pub native: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Requires,
    Conflicts,
    Obsoletes,
    Recommends,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Flags {
    ignore_conflicts: bool,
    do_recommends: bool,
    do_supplements: bool,
    keep_file_requires: bool,
}

/// One expansion job in the OBS expander argument format.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExpandRequest {
    args: Vec<String>,
}

#[derive(Default)]
struct DecodedRequest<'args> {
    direct: Vec<&'args str>,
    deps: Vec<(Kind, &'args str)>,
    ignores: Vec<&'args str>,
    flags: Flags,
    ignore_project_ignores: bool,
    extract_native: bool,
}

impl ExpandRequest {
    /// Parse the OBS argument stream (each dependency is one argument).
    ///
    /// Requirements before `--directdepsend--` favor a single exact-name package.
    /// `!dep`, `!!dep`, and `-name` add a conflict, obsolete, and ignore, respectively.
    /// `--extractnative--` sends eligible dependencies to [`ExpandResult::native`].
    /// As in OBS, unrecognized `--` options are ignored.
    pub fn from_args(args: impl IntoIterator<Item = impl AsRef<str>>) -> Self {
        Self {
            args: args
                .into_iter()
                .map(|arg| arg.as_ref().to_owned())
                .collect(),
        }
    }

    fn decode(&self) -> DecodedRequest<'_> {
        let mut request = DecodedRequest::default();
        let mut direct = true;
        for arg in &self.args {
            let arg = arg.split('\0').next().unwrap_or_default();
            match arg {
                "--directdepsend--" => direct = false,
                "--ignoreignore--" => request.ignore_project_ignores = true,
                "--ignoreconflicts--" => request.flags.ignore_conflicts = true,
                "--dorecommends--" => request.flags.do_recommends = true,
                "--dosupplements--" => request.flags.do_supplements = true,
                "--keepfilerequires--" => request.flags.keep_file_requires = true,
                "--extractnative--" => request.extract_native = true,
                _ if arg.starts_with("--") => {}
                _ => {
                    if let Some(dep) = arg.strip_prefix("!!") {
                        request.deps.push((Kind::Obsoletes, dep));
                    } else if let Some(dep) = arg.strip_prefix('!') {
                        request.deps.push((Kind::Conflicts, dep));
                    } else if let Some(name) = arg.strip_prefix('-') {
                        request.ignores.push(name);
                    } else if direct {
                        request.direct.push(arg);
                    } else {
                        request.deps.push((Kind::Requires, arg));
                    }
                }
            }
        }
        request
    }
}

#[derive(Debug, Default)]
struct NameRules {
    entries: HashMap<(Option<DepId>, DepId), usize>,
}

impl NameRules {
    fn add(&mut self, pool: &mut Pool, name: &str, rank: usize) {
        let plain = pool.intern(name);
        self.entries.entry((None, plain)).or_insert(rank);
        if let Some((consumer, provider)) = name.split_once(':') {
            let consumer = pool.intern(consumer);
            let provider = pool.intern(provider);
            self.entries
                .entry((Some(consumer), provider))
                .or_insert(rank);
        }
    }

    fn rank(&self, consumer: Option<DepId>, provider: DepId) -> Option<usize> {
        self.entries
            .get(&(None, provider))
            .or_else(|| self.entries.get(&(consumer, provider)))
            .copied()
    }
}

/// Project-specific OBS provider selection rules bound to one [`Pool`].
#[derive(Debug)]
pub struct Expander {
    pool_identity: u64,
    prefer: NameRules,
    disfavor: NameRules,
    ignores: NameRules,
    conflicts: Vec<(Option<DepId>, DepId)>,
    fileprovides: Vec<(DepId, Vec<DepId>)>,
    defer_file_provides: bool,
    flags: Flags,
    expand_debug: u8,
    debug_trace: Mutex<Vec<u8>>,
}

impl Expander {
    /// Bind project rules to a pool and register its configured file providers.
    pub fn new(pool: &mut Pool, config: &ExpanderConfig) -> Self {
        let mut prefer = NameRules::default();
        let mut disfavor = NameRules::default();
        for (rank, name) in config.prefer.iter().enumerate() {
            if let Some(name) = name.strip_prefix('-') {
                disfavor.add(pool, name, rank);
            } else {
                prefer.add(pool, name, rank);
            }
        }

        let mut ignores = NameRules::default();
        for name in &config.ignore {
            ignores.add(pool, name, 0);
        }

        let mut conflicts = Vec::new();
        for spec in &config.conflict {
            if let Some((name, others)) = spec.split_once(':') {
                let name = pool.intern(name);
                conflicts.extend(
                    others
                        .split(',')
                        .map(|other| (Some(name), pool.intern(other))),
                );
            } else if !spec.is_empty() {
                conflicts.push((None, pool.intern(spec)));
            }
        }

        let fileprovides = config
            .fileprovides
            .iter()
            .filter_map(|(file, names)| {
                let file = pool.intern(file);
                let names: Vec<_> = names
                    .iter()
                    .filter_map(|name| pool.lookup_name(name))
                    .collect();
                (!names.is_empty()).then_some((file, names))
            })
            .collect();

        let expander = Self {
            pool_identity: pool.identity(),
            prefer,
            disfavor,
            ignores,
            conflicts,
            fileprovides,
            defer_file_provides: !pool.is_prepared(),
            flags: Flags {
                ignore_conflicts: config.ignore_conflicts,
                do_recommends: config.do_recommends,
                do_supplements: config.do_supplements,
                keep_file_requires: config.keep_file_requires,
            },
            expand_debug: config.expand_debug,
            debug_trace: Mutex::default(),
        };
        if !expander.defer_file_provides {
            expander.register_fileprovides(pool);
        }
        expander
    }

    /// Expand one request against the prepared pool used to construct this expander.
    ///
    /// # Errors
    ///
    /// Returns ordered diagnostics for unsatisfied dependencies or conflicts, or
    /// one diagnostic if the pool differs or its provider index is not prepared.
    pub fn expand(
        &self,
        pool: &mut Pool,
        request: &ExpandRequest,
    ) -> Result<ExpandResult, Vec<ExpandProblem>> {
        if self.pool_identity != pool.identity() {
            return Err(vec![ExpandProblem::DifferentPool]);
        }
        if !pool.is_prepared() {
            return Err(vec![ExpandProblem::UnpreparedPool]);
        }
        if self.defer_file_provides {
            self.register_fileprovides(pool);
        }
        let mut trace = debug::Trace::new(self.expand_debug);
        if trace.enabled() {
            trace.write(format_args!("expand args:"));
            for arg in &request.args {
                let arg = arg.split('\0').next().unwrap_or_default();
                trace.write(format_args!(" {arg}"));
            }
            trace.write(format_args!("\n"));
        }
        let request = request.decode();
        let result = engine::Expansion::new(self, pool, &request, &mut trace).run(&request);
        self.save_trace(trace);
        result
    }

    /// Append an application message to the enabled XS debug sinks.
    pub fn debug(&self, message: &str) {
        let mut trace = debug::Trace::new(self.expand_debug);
        let message = message.split('\0').next().unwrap_or_default();
        trace.write(format_args!("{message}"));
        self.save_trace(trace);
    }

    /// Return captured XS debug output and clear the buffer.
    pub fn take_debug_trace(&self) -> Vec<u8> {
        let mut trace = self
            .debug_trace
            .lock()
            .expect("expander debug buffer lock poisoned");
        std::mem::take(&mut *trace)
    }

    fn save_trace(&self, trace: debug::Trace) {
        let bytes = trace.into_bytes();
        if !bytes.is_empty() {
            let mut saved = self
                .debug_trace
                .lock()
                .expect("expander debug buffer lock poisoned");
            if saved.is_empty() {
                *saved = bytes;
            } else {
                saved.extend(bytes);
            }
        }
    }

    fn register_fileprovides(&self, pool: &mut Pool) {
        for (file, names) in &self.fileprovides {
            let mut providers: Vec<_> = names
                .iter()
                .flat_map(|name| exact_name_providers(pool, *name))
                .collect();
            providers.sort_unstable();
            providers.dedup();
            if !providers.is_empty() {
                pool.add_file_providers(*file, &providers);
            }
        }
    }
}

fn exact_name_providers(pool: &mut Pool, name: DepId) -> Vec<PkgId> {
    let mut providers = pool.providers(name);
    providers.retain(|&package| pool.pkg(package).is_some_and(|pkg| pkg.name_id() == name));
    providers
}
