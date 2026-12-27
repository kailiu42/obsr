//! Offline checker for a single RFC-0005 §12 matrix cell. The trusted
//! collector must project public plan/result observations, complete native
//! BitBake start logs, and measured payloads into this versioned format. This
//! checks their consistency and the scenario predicates, not provenance or
//! collector authenticity. Reports use only validated task keys, typed
//! labels, and numeric measurements; raw logs and parser errors stay private.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::Read,
    path::Path,
};

use anyhow::{Context, Result, ensure};
use serde::Deserialize;

const MAX_BYTES: u64 = 16 * 1024 * 1024;
const LEAF: &str = "obsr-precise-leaf";
const IMAGE: &str = "obsr-precise-image";
const ROOT: &str = "zlib";
const PREPARATION: [&str; 5] = [
    "do_fetch",
    "do_unpack",
    "do_patch",
    "do_prepare_recipe_sysroot",
    "do_addto_recipe_sysroot",
];
const TARGET_MS: u64 = 180_000;
const TARGET_CPUS: u64 = 32;
const TARGET_MEMORY_BYTES: u64 = 64 * 1024 * 1024 * 1024;

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Scenario {
    E2,
    E3,
    E4,
}

impl Scenario {
    fn as_str(self) -> &'static str {
        match self {
            Self::E2 => "e2",
            Self::E3 => "e3",
            Self::E4 => "e4",
        }
    }
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Release {
    Kirkstone,
    Scarthgap,
}

impl Release {
    fn as_str(self) -> &'static str {
        match self {
            Self::Kirkstone => "kirkstone",
            Self::Scarthgap => "scarthgap",
        }
    }
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Backend {
    Kvm,
    Podman,
}

impl Backend {
    fn as_str(self) -> &'static str {
        match self {
            Self::Kvm => "kvm",
            Self::Podman => "podman",
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Capture {
    schema_version: u32,
    scenario: Scenario,
    release: Release,
    backend: Backend,
    before_commit: String,
    after_commit: String,
    after_parents: Vec<String>,
    expected_units: Vec<UnitKey>,
    precise: Run,
    batch: Run,
    unchanged_precise: Option<Run>,
    unchanged_batch: Option<Run>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Run {
    commit: String,
    // Canonical frozen-plan identity, including the registered source commit
    // but independent of the scheduling mode.
    warm_input: String,
    // Fixed path, resource limits, and initial cache snapshot identity.
    environment: String,
    warm_tasks: Vec<Task>,
    // Ordered by the observed plan generations for this target.
    waves: Vec<Wave>,
    units: Vec<Unit>,
    timing: Option<Timing>,
    // Exact file contents extracted from the E2 image's regular marker file.
    image_payload: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Wave {
    generation: u64,
    commit: String,
    plan_input: String,
    mode: Option<Mode>,
    mode_reason: Option<ModeReason>,
    planning_started_at_ms: u64,
    planned_at_ms: u64,
    settled_at_ms: u64,
    replan_requested_at_ms: Option<u64>,
    tasks: Vec<Task>,
    // Independently observed from scheduler/job inventory, not from logs.
    expected_attempt_count: usize,
    attempts: Vec<Attempt>,
}

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Mode {
    Precise,
    Batch,
}

impl Mode {
    fn as_str(self) -> &'static str {
        match self {
            Self::Precise => "precise",
            Self::Batch => "batch",
        }
    }
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ModeReason {
    PreciseDisabled,
    ColdStart,
    RootsOverThreshold,
    GlobalConfigChanged,
    PreciseNotConverged,
}

impl ModeReason {
    fn as_str(self) -> &'static str {
        match self {
            Self::PreciseDisabled => "precise_disabled",
            Self::ColdStart => "cold_start",
            Self::RootsOverThreshold => "roots_over_threshold",
            Self::GlobalConfigChanged => "global_config_changed",
            Self::PreciseNotConverged => "precise_not_converged",
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Task {
    package: String,
    task: String,
    input: String,
    // BitBake's effective reuse identity (unihash when present).
    reuse_input: Option<String>,
    // Digest of measured canonical output content, not a task signature.
    output: Option<String>,
    dependencies: Vec<TaskKey>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TaskKey {
    package: String,
    task: String,
}

type Key<'a> = (&'a str, &'a str);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Attempt {
    job: u64,
    attempt: u64,
    started_at_ms: u64,
    ended_at_ms: u64,
    exit_code: i32,
    // Independent native-start total, including setscene, from the closed log.
    start_count: usize,
    starts: Vec<Start>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Start {
    package: String,
    task: String,
    input: String,
    purpose: Purpose,
}

impl Start {
    fn key(&self) -> Key<'_> {
        (&self.package, &self.task)
    }

    fn is_setscene(&self) -> bool {
        self.task.ends_with("_setscene")
    }

    fn is_build(&self) -> bool {
        !self.is_setscene()
            && self.purpose == Purpose::Build
            && !PREPARATION.contains(&self.task.as_str())
    }
}

#[derive(Clone, Copy, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
enum Purpose {
    Prepare,
    Build,
}

#[derive(Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(deny_unknown_fields)]
struct UnitKey {
    project: String,
    repository: String,
    arch: String,
    package: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Unit {
    target: UnitKey,
    status: Status,
}

// Failures, blocked units, and nonterminal states are not admissible.
#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Status {
    Succeeded,
    Finished,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Timing {
    cpus: u64,
    memory_bytes: u64,
    change_at_ms: u64,
    finished_at_ms: u64,
    plan_ready_at_ms: u64,
    executor_started_at_ms: u64,
    image_check_started_at_ms: u64,
    image_finished_at_ms: u64,
}

#[derive(Debug)]
pub(super) struct TimingSample {
    pub(super) mode: &'static str,
    pub(super) wall_ms: u64,
    pub(super) executor_ms: u64,
    pub(super) cpus: u64,
    pub(super) memory_bytes: u64,
}

struct CheckedRun<'a> {
    run: &'a Run,
    warm: Plan<'a>,
    first_outputs: Option<BTreeMap<Key<'a>, &'a str>>,
    last: Plan<'a>,
    downstream: BTreeSet<Key<'a>>,
    root_prerequisites: BTreeSet<Key<'a>>,
    units: BTreeMap<&'a UnitKey, Status>,
}

struct Plan<'a> {
    tasks: BTreeMap<Key<'a>, &'a Task>,
    dependents: BTreeMap<Key<'a>, Vec<Key<'a>>>,
}

impl<'a> Plan<'a> {
    fn read(rows: &'a [Task]) -> Result<Self> {
        ensure!(!rows.is_empty(), "empty task plan");
        let mut tasks = BTreeMap::new();
        let mut dependents: BTreeMap<_, Vec<_>> = BTreeMap::new();
        let mut pending = BTreeMap::new();
        let mut ready = Vec::new();
        for row in rows {
            let key = (row.package.as_str(), row.task.as_str());
            ensure!(valid_task(key), "invalid plan package/task key");
            ensure!(
                digest(&row.input) && row.reuse_input.as_deref().is_none_or(digest),
                "invalid plan task input signature"
            );
            ensure!(
                row.output.as_deref().is_none_or(digest),
                "invalid output digest"
            );
            ensure!(tasks.insert(key, row).is_none(), "duplicate plan task");
            if row.dependencies.is_empty() {
                ready.push(key);
            } else {
                pending.insert(key, row.dependencies.len());
            }
            let mut seen = BTreeSet::new();
            for dependency in &row.dependencies {
                let dependency = (dependency.package.as_str(), dependency.task.as_str());
                ensure!(seen.insert(dependency), "duplicate plan dependency");
                dependents.entry(dependency).or_default().push(key);
            }
        }
        ensure!(
            dependents.keys().all(|key| tasks.contains_key(key)),
            "plan dependency is missing from the task inventory"
        );
        for children in dependents.values_mut() {
            children.sort_unstable();
        }
        while let Some(key) = ready.pop() {
            for &dependent in dependents.get(&key).into_iter().flatten() {
                if let Some(count) = pending.get_mut(&dependent) {
                    *count -= 1;
                    if *count == 0 {
                        pending.remove(&dependent);
                        ready.push(dependent);
                    }
                }
            }
        }
        ensure!(pending.is_empty(), "cycle in task plan");
        Ok(Self { tasks, dependents })
    }

    fn same_tasks(&self, other: &Self) -> bool {
        // Dependency list ordering is not an observable plan change.
        self.tasks.len() == other.tasks.len()
            && self.dependents == other.dependents
            && self.tasks.iter().all(|(key, row)| {
                other.tasks.get(key).is_some_and(|other| {
                    row.input == other.input
                        && row.reuse_input == other.reuse_input
                        && row.output == other.output
                })
            })
    }

    fn root_outputs(&self) -> BTreeMap<Key<'a>, &'a str> {
        self.tasks
            .iter()
            .filter(|(key, _)| zlib_task(key))
            .filter_map(|(&key, &row)| Some((key, row.output.as_deref()?)))
            .collect()
    }

    fn downstream(&self, roots: impl IntoIterator<Item = Key<'a>>) -> BTreeSet<Key<'a>> {
        let mut pending: Vec<_> = roots.into_iter().collect();
        let mut reachable = BTreeSet::new();
        while let Some(key) = pending.pop() {
            for &dependent in self.dependents.get(&key).into_iter().flatten() {
                if reachable.insert(dependent) {
                    pending.push(dependent);
                }
            }
        }
        reachable.retain(|key| !zlib_task(key));
        reachable
    }

    fn prerequisites(&self, roots: impl IntoIterator<Item = Key<'a>>) -> BTreeSet<Key<'a>> {
        let mut pending: Vec<_> = roots.into_iter().collect();
        let mut prerequisite = BTreeSet::new();
        while let Some(key) = pending.pop() {
            for dependency in self
                .tasks
                .get(&key)
                .into_iter()
                .flat_map(|&task| &task.dependencies)
            {
                let key = (dependency.package.as_str(), dependency.task.as_str());
                if prerequisite.insert(key) {
                    pending.push(key);
                }
            }
        }
        prerequisite
    }
}

pub(super) fn verify(
    path: &Path,
    scenario: &str,
    release: &str,
    backend: &str,
) -> Result<Vec<TimingSample>> {
    let metadata = fs::metadata(path).context("cannot inspect Yocto evidence file")?;
    ensure!(
        metadata.is_file() && metadata.len() <= MAX_BYTES,
        "Yocto evidence must be a regular file of at most {MAX_BYTES} bytes"
    );
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    File::open(path)
        .context("cannot open Yocto evidence file")?
        .take(MAX_BYTES + 1)
        .read_to_end(&mut bytes)
        .context("cannot read Yocto evidence file")?;
    ensure!(
        bytes.len() as u64 <= MAX_BYTES,
        "Yocto evidence is too large"
    );
    // Serde's display error can include arbitrary capture strings.
    let capture: Capture = serde_json::from_slice(&bytes).map_err(|error| {
        anyhow::anyhow!(
            "invalid Yocto evidence schema at line {}, column {}",
            error.line(),
            error.column()
        )
    })?;
    drop(bytes);
    ensure!(
        capture.schema_version == 1,
        "unsupported Yocto evidence version"
    );
    ensure!(
        capture.scenario.as_str() == scenario
            && capture.release.as_str() == release
            && capture.backend.as_str() == backend
            && (scenario == "e2" || (release == "scarthgap" && backend == "kvm")),
        "Yocto evidence has the wrong matrix coordinates"
    );
    capture.check()
}

impl Capture {
    fn check(&self) -> Result<Vec<TimingSample>> {
        ensure!(
            git_commit(&self.before_commit)
                && git_commit(&self.after_commit)
                && self.before_commit.len() == self.after_commit.len()
                && self.before_commit != self.after_commit
                && matches!(self.after_parents.as_slice(), [parent] if parent == &self.before_commit),
            "expected a direct one-commit Git change"
        );
        let expected: BTreeSet<_> = self.expected_units.iter().collect();
        ensure!(
            !expected.is_empty()
                && expected.len() == self.expected_units.len()
                && expected.iter().all(|unit| {
                    [&unit.project, &unit.repository, &unit.arch, &unit.package]
                        .into_iter()
                        .all(|value| identifier(value))
                }),
            "expected unit inventory is empty, duplicated, or invalid"
        );
        let precise = CheckedRun::check(
            &self.precise,
            &expected,
            &self.after_commit,
            self.scenario,
            Mode::Precise,
            true,
        )
        .context("changed precise")?;
        let batch = CheckedRun::check(
            &self.batch,
            &expected,
            &self.after_commit,
            self.scenario,
            Mode::Batch,
            true,
        )
        .context("changed batch")?;
        same_warm(&precise, &batch)?;
        same_final_statuses(&precise, &batch)?;
        ensure!(
            self.precise.waves[0].plan_input == self.batch.waves[0].plan_input,
            "changed modes did not plan the same initial inputs"
        );

        if self.scenario == Scenario::E2 {
            let unchanged_precise = self
                .unchanged_precise
                .as_ref()
                .context("missing unchanged precise run")?;
            let unchanged_batch = self
                .unchanged_batch
                .as_ref()
                .context("missing unchanged batch run")?;
            let unchanged_precise = CheckedRun::check(
                unchanged_precise,
                &expected,
                &self.before_commit,
                self.scenario,
                Mode::Precise,
                false,
            )
            .context("unchanged precise")?;
            let unchanged_batch = CheckedRun::check(
                unchanged_batch,
                &expected,
                &self.before_commit,
                self.scenario,
                Mode::Batch,
                false,
            )
            .context("unchanged batch")?;
            same_warm(&precise, &unchanged_precise)?;
            same_warm(&batch, &unchanged_batch)?;
            same_final_statuses(&unchanged_precise, &unchanged_batch)?;
            check_e2("precise", &precise, &unchanged_precise)?;
            check_e2("batch", &batch, &unchanged_batch)?;
        } else {
            ensure!(
                self.unchanged_precise.is_none() && self.unchanged_batch.is_none(),
                "unexpected unchanged baseline runs outside E2"
            );
            check_zlib(self.scenario, &precise, &batch)?;
        }

        let precise_timing = self.timing("precise", &self.precise)?;
        let batch_timing = self.timing("batch", &self.batch)?;
        ensure!(
            (precise_timing.cpus, precise_timing.memory_bytes)
                == (batch_timing.cpus, batch_timing.memory_bytes),
            "changed modes used different timing resources"
        );
        println!(
            "Yocto {} {} {}: matched {} complete terminal unit statuses; precise waves={}, batch waves={}",
            self.scenario.as_str(),
            self.release.as_str(),
            self.backend.as_str(),
            expected.len(),
            self.precise.waves.len(),
            self.batch.waves.len()
        );
        Ok(vec![precise_timing, batch_timing])
    }
}

impl<'a> CheckedRun<'a> {
    fn check(
        run: &'a Run,
        expected: &BTreeSet<&UnitKey>,
        commit: &str,
        scenario: Scenario,
        mode: Mode,
        changed: bool,
    ) -> Result<Self> {
        ensure!(run.commit == commit, "wrong registered source commit");
        ensure!(
            digest(&run.warm_input) && digest(&run.environment),
            "invalid warm plan or environment identity"
        );
        let first = run.waves.first().context("missing plan waves")?;
        ensure!(
            (first.plan_input != run.warm_input) == changed,
            "initial plan input does not reflect the registered source change"
        );
        ensure!(
            !changed || mode != Mode::Precise || first.mode == Some(Mode::Precise),
            "changed precise run did not start in precise mode"
        );
        let warm = Plan::read(&run.warm_tasks).context("warm task plan")?;
        let check_pruning = scenario == Scenario::E3 && mode == Mode::Precise;
        let mut downstream = BTreeSet::new();
        if check_pruning {
            downstream.extend(warm.downstream(warm.tasks.keys().copied().filter(zlib_task)));
        }
        let mut root_prerequisites = BTreeSet::new();
        let mut first_outputs = None;
        let mut last = None;
        for (index, wave) in run.waves.iter().enumerate() {
            let plan = wave
                .check(&run.commit)
                .with_context(|| format!("wave {}", index + 1))?;
            if check_pruning {
                downstream.extend(plan.downstream(plan.tasks.keys().copied().filter(zlib_task)));
            }
            if scenario != Scenario::E2 && index == 0 {
                first_outputs = Some(plan.root_outputs());
                if scenario == Scenario::E4 && mode == Mode::Precise {
                    root_prerequisites = plan.prerequisites(
                        wave.starts()
                            .filter(|start| zlib_task(&start.key()) && start.is_build())
                            .map(Start::key),
                    );
                }
            }
            if let Some(actual) = wave.mode {
                ensure!(
                    actual == mode || (actual == Mode::Batch && wave.mode_reason.is_some()),
                    "scheduled mode disagrees with the run's mode"
                );
                println!(
                    "Yocto {} {} wave={} mode={} reason={} attempts={}",
                    if changed { "changed" } else { "unchanged" },
                    mode.as_str(),
                    index + 1,
                    actual.as_str(),
                    wave.mode_reason.map_or("none", ModeReason::as_str),
                    wave.attempts.len()
                );
            }
            if let Some(next) = run.waves.get(index + 1) {
                let requested = wave
                    .replan_requested_at_ms
                    .context("missing replan marker")?;
                ensure!(
                    wave.generation.checked_add(1) == Some(next.generation)
                        && wave.settled_at_ms <= requested
                        && requested <= next.planning_started_at_ms,
                    "inconsistent replan chronology or missing generation"
                );
            } else {
                ensure!(
                    wave.replan_requested_at_ms.is_none(),
                    "replan left unobserved"
                );
            }
            last = Some(plan);
        }
        let units: BTreeMap<_, _> = run
            .units
            .iter()
            .map(|unit| (&unit.target, unit.status))
            .collect();
        ensure!(
            units.len() == run.units.len()
                && units.len() == expected.len()
                && units.keys().all(|key| expected.contains(key)),
            "terminal unit keys do not match the complete expected inventory"
        );
        Ok(Self {
            run,
            warm,
            first_outputs,
            last: last.context("missing final plan")?,
            downstream,
            root_prerequisites,
            units,
        })
    }
}

impl Wave {
    fn check(&self, commit: &str) -> Result<Plan<'_>> {
        ensure!(
            self.generation > 0
                && self.commit == commit
                && digest(&self.plan_input)
                && self.planning_started_at_ms <= self.planned_at_ms
                && self.planned_at_ms <= self.settled_at_ms,
            "invalid wave identity or chronology"
        );
        ensure!(
            self.expected_attempt_count == self.attempts.len(),
            "attempt logs do not cover the complete scheduled wave"
        );
        ensure!(
            matches!(
                (self.mode, self.mode_reason, self.attempts.is_empty()),
                (None, None, true)
                    | (Some(Mode::Precise), None, false)
                    | (Some(Mode::Batch), _, false)
            ),
            "missing or inconsistent observed scheduler mode for wave"
        );
        let plan = Plan::read(&self.tasks)?;
        let mut attempts = BTreeSet::new();
        for attempt in &self.attempts {
            ensure!(
                attempt.job > 0
                    && attempt.attempt > 0
                    && attempts.insert((attempt.job, attempt.attempt)),
                "invalid or repeated job/attempt identifier within wave"
            );
            ensure!(
                self.planned_at_ms <= attempt.started_at_ms
                    && attempt.started_at_ms < attempt.ended_at_ms
                    && attempt.ended_at_ms <= self.settled_at_ms
                    && attempt.exit_code == 0
                    && attempt.start_count == attempt.starts.len(),
                "attempt failed or has incomplete timing/start evidence"
            );
            for start in &attempt.starts {
                let task = start.task.strip_suffix("_setscene").unwrap_or(&start.task);
                ensure!(
                    plan.tasks
                        .get(&(start.package.as_str(), task))
                        .is_some_and(|task| task.input == start.input),
                    "native task start does not match its generation's task and input"
                );
            }
        }
        Ok(plan)
    }

    fn starts(&self) -> impl Iterator<Item = &Start> {
        self.attempts
            .iter()
            .flat_map(|attempt| &attempt.starts)
            .filter(|start| !start.is_setscene())
    }
}

impl Run {
    fn starts(&self) -> impl Iterator<Item = &Start> {
        self.waves.iter().flat_map(Wave::starts)
    }
}

fn same_warm(left: &CheckedRun<'_>, right: &CheckedRun<'_>) -> Result<()> {
    ensure!(
        left.run.warm_input == right.run.warm_input
            && left.run.environment == right.run.environment
            && left.warm.same_tasks(&right.warm),
        "runs do not share identical warm task plans, inputs, and outputs"
    );
    Ok(())
}

fn same_final_statuses(left: &CheckedRun<'_>, right: &CheckedRun<'_>) -> Result<()> {
    ensure!(
        left.units == right.units,
        "precise and batch terminal statuses differ"
    );
    Ok(())
}

fn check_e2(mode: &'static str, changed: &CheckedRun<'_>, baseline: &CheckedRun<'_>) -> Result<()> {
    ensure!(
        changed.run.image_payload.as_deref() == Some("leaf=changed\n")
            && baseline.run.image_payload.as_deref() == Some("leaf=baseline\n"),
        "{mode}: built image marker does not match the registered source"
    );
    let is_fixed = |start: &Start| {
        start.purpose == Purpose::Prepare
            && PREPARATION.contains(&start.task.as_str())
            && changed
                .warm
                .tasks
                .get(&start.key())
                .is_some_and(|task| task.input == start.input)
    };
    let mut baseline_fixed = BTreeMap::new();
    for start in baseline.run.starts().filter(|start| is_fixed(start)) {
        *baseline_fixed
            .entry((start.key(), start.input.as_str()))
            .or_insert(0_usize) += 1;
    }
    let mut total = 0;
    let mut fixed = BTreeMap::new();
    let mut leaf = 0;
    let mut image = 0;
    let mut other = 0;
    let mut leaf_build = false;
    let mut image_build = false;
    for start in changed.run.starts() {
        total += 1;
        if is_fixed(start)
            && let Some(count) = baseline_fixed.get_mut(&(start.key(), start.input.as_str()))
            && *count > 0
        {
            *count -= 1;
            *fixed.entry(start.key()).or_insert(0) += 1;
            continue;
        }
        match start.package.as_str() {
            LEAF => {
                leaf += 1;
                leaf_build |= start.is_build();
            }
            IMAGE => {
                image += 1;
                image_build |= start.is_build();
            }
            _ => other += 1,
        }
    }
    println!(
        "Yocto E2 {mode}: unchanged_starts={} changed_starts={total} net_leaf={leaf} net_image={image} net_other={other}",
        baseline.run.starts().count(),
    );
    for ((package, task), count) in fixed {
        println!("Yocto E2 {mode}: deducted {count} {package}/{task}");
    }
    ensure!(
        leaf_build && image_build,
        "{mode}: leaf and image did not both build"
    );
    ensure!(
        changed.run.waves[0].starts().any(|start| {
            start.package == LEAF
                && start.is_build()
                && changed
                    .warm
                    .tasks
                    .get(&start.key())
                    .is_some_and(|task| task.input != start.input)
        }),
        "{mode}: leaf did not build with a changed input in the initial generation"
    );
    if mode == "precise" {
        let builds_image = |start: &Start| start.package == IMAGE && start.is_build();
        ensure!(
            !changed.run.waves[0].starts().any(builds_image),
            "precise E2 built the image before replanning"
        );
        ensure!(
            changed
                .run
                .waves
                .iter()
                .skip(1)
                .flat_map(Wave::starts)
                .any(builds_image),
            "precise E2 did not build the image in a later plan"
        );
        ensure!(other == 0, "precise E2 started unrelated ordinary tasks");
    }
    Ok(())
}

fn check_zlib<'a>(
    scenario: Scenario,
    precise: &CheckedRun<'a>,
    batch: &CheckedRun<'a>,
) -> Result<()> {
    ensure!(
        precise.run.waves.len() >= 2,
        "precise run did not observe a later replan"
    );
    for (mode, checked) in [("precise", precise), ("batch", batch)] {
        let first_wave = &checked.run.waves[0];
        ensure!(
            first_wave.starts().any(|start| {
                zlib_task(&start.key())
                    && start.is_build()
                    && checked
                        .warm
                        .tasks
                        .get(&start.key())
                        .is_some_and(|task| task.input != start.input)
            }),
            "{mode}: no ordinary zlib build with a changed input in the initial generation"
        );
    }
    let before = precise.warm.root_outputs();
    let after = precise.last.root_outputs();
    ensure!(
        !before.is_empty()
            && before.keys().eq(after.keys())
            && precise.first_outputs.as_ref() == Some(&after)
            && batch.first_outputs.as_ref() == Some(&after)
            && after == batch.last.root_outputs(),
        "missing, incomplete, or different measured zlib output inventories"
    );
    let changed_outputs: Vec<_> = before
        .iter()
        .filter_map(|(&key, digest)| (after.get(&key) != Some(digest)).then_some(key))
        .collect();
    for (mode, checked) in [("precise", precise), ("batch", batch)] {
        let starts: BTreeSet<_> = checked.run.waves[0].starts().map(Start::key).collect();
        ensure!(
            if scenario == Scenario::E3 {
                before.keys().any(|key| starts.contains(key))
            } else {
                changed_outputs.iter().all(|key| starts.contains(key))
            },
            "{mode}: measured zlib payload does not correspond to ordinary root execution"
        );
        println!(
            "Yocto {mode}: {} ordinary starts across all waves",
            checked.run.starts().count()
        );
    }

    if scenario == Scenario::E3 {
        ensure!(
            changed_outputs.is_empty(),
            "E3 changed the measured zlib payload"
        );
        ensure!(
            !precise.downstream.is_empty(),
            "E3 plan has no zlib downstream tasks to check"
        );
        ensure!(
            precise.downstream.iter().all(|key| {
                precise
                    .warm
                    .tasks
                    .get(key)
                    .zip(precise.last.tasks.get(key))
                    .is_some_and(|(warm, replanned)| {
                        match (&warm.reuse_input, &replanned.reuse_input) {
                            (Some(before), Some(after)) => before == after,
                            (None, None) => warm.input == replanned.input,
                            _ => false,
                        }
                    })
            }),
            "E3 later replan did not restore downstream reuse inputs"
        );
        ensure!(
            !precise
                .run
                .waves
                .iter()
                .skip(1)
                .flat_map(Wave::starts)
                .any(|start| precise.downstream.contains(&start.key())),
            "E3 replan executed a downstream task despite equivalent zlib output"
        );
        ensure!(
            !precise.run.waves[0]
                .starts()
                .any(|start| precise.downstream.contains(&start.key())),
            "E3 executed downstream work before checking equivalence"
        );
        ensure!(
            precise.run.starts().all(|start| {
                zlib_task(&start.key())
                    || (start.purpose == Purpose::Prepare
                        && PREPARATION.contains(&start.task.as_str())
                        && precise
                            .warm
                            .tasks
                            .get(&start.key())
                            .is_some_and(|warm| warm.input == start.input))
            }),
            "E3 precise rebuilt an unrelated package despite equivalent zlib output"
        );
        println!(
            "Yocto E3: zlib rebuilt, {} payload digests equivalent; {} downstream tasks checked, none started",
            before.len(),
            precise.downstream.len()
        );
    } else {
        ensure!(
            !changed_outputs.is_empty(),
            "E4 did not change a measured zlib payload"
        );
        let affected = batch.last.downstream(changed_outputs.iter().copied());
        let batch_starts = batch.run.starts().filter(|start| {
            affected.contains(&start.key())
                && batch
                    .warm
                    .tasks
                    .get(&start.key())
                    .is_none_or(|task| task.input != start.input)
        });
        let rebuilt: BTreeSet<_> = batch_starts
            .map(|start| (start.key(), start.input.as_str()))
            .collect();
        ensure!(
            precise.run.waves[0]
                .starts()
                .all(|start| zlib_task(&start.key())
                    || precise.root_prerequisites.contains(&start.key())),
            "E4 precise performed work unrelated to zlib before the later replan"
        );
        let precise_starts = || {
            precise
                .run
                .waves
                .iter()
                .skip(1)
                .flat_map(Wave::starts)
                .filter(|start| !zlib_task(&start.key()))
        };
        ensure!(
            precise_starts().any(Start::is_build),
            "E4 precise did not rebuild any affected downstream tasks"
        );
        let precise_rebuilt: BTreeSet<_> = precise_starts()
            .map(|start| (start.key(), start.input.as_str()))
            .collect();
        let precise_affected = precise.last.downstream(changed_outputs.iter().copied());
        ensure!(
            precise_rebuilt == rebuilt
                && precise_rebuilt
                    .iter()
                    .all(|(key, _)| precise_affected.contains(key)),
            "E4 precise and batch disagree on the rebuilt affected downstream task set, or precise ran unrelated work"
        );
        println!(
            "Yocto E4: {} zlib payload digests changed; {} affected downstream tasks rebuilt in both modes",
            changed_outputs.len(),
            rebuilt.len()
        );
    }
    Ok(())
}

impl Capture {
    fn timing(&self, mode: &'static str, run: &Run) -> Result<TimingSample> {
        let timing = run
            .timing
            .as_ref()
            .context("missing changed-run timing evidence")?;
        let first = &run.waves[0];
        let last = run.waves.last().context("timing without a final wave")?;
        ensure!(
            timing.cpus > 0
                && timing.memory_bytes > 0
                && timing.change_at_ms <= first.planning_started_at_ms
                && first.planned_at_ms == timing.plan_ready_at_ms
                && last.settled_at_ms <= timing.image_check_started_at_ms
                && timing.executor_started_at_ms < timing.image_check_started_at_ms
                && timing.image_check_started_at_ms < timing.image_finished_at_ms
                && timing.image_finished_at_ms <= timing.finished_at_ms,
            "{mode}: invalid timing stage bounds"
        );
        let attempts = run.waves.iter().flat_map(|wave| &wave.attempts);
        ensure!(
            attempts.clone().map(|attempt| attempt.started_at_ms).min()
                == Some(timing.executor_started_at_ms),
            "{mode}: timing does not refer to the first observed executor start"
        );
        let active = union_ms(
            attempts
                .map(|attempt| (attempt.started_at_ms, attempt.ended_at_ms))
                .collect(),
        );
        let replan = union_ms(
            run.waves
                .iter()
                .skip(1)
                .map(|wave| (wave.planning_started_at_ms, wave.planned_at_ms))
                .collect(),
        );
        // Replans do not overlap executor activity: wave checks require all
        // attempts to finish before a later generation can begin planning.
        let image_check = timing.image_finished_at_ms - timing.image_check_started_at_ms;
        let sample = TimingSample {
            mode,
            wall_ms: timing.finished_at_ms - timing.change_at_ms,
            executor_ms: active + replan + image_check,
            cpus: timing.cpus,
            memory_bytes: timing.memory_bytes,
        };
        let executor_span = timing.image_finished_at_ms - timing.executor_started_at_ms;
        let plan = first.planned_at_ms - first.planning_started_at_ms;
        let dispatch = timing.executor_started_at_ms - timing.plan_ready_at_ms;
        let post_image = timing.finished_at_ms - timing.image_finished_at_ms;
        let initial_queue = first.planning_started_at_ms - timing.change_at_ms;
        let between = executor_span - sample.executor_ms;
        println!(
            "yocto_timing scenario={} release={} backend={} mode={mode} cpus={} memory_bytes={} wall_ms={} executor_through_image_ms={} dispatch_ms={dispatch} plan_ms={plan} post_image_ms={post_image} executor_span_ms={executor_span} executor_active_ms={active} replan_ms={replan} image_check_ms={image_check} preplan_ms={initial_queue} between_ms={between}",
            self.scenario.as_str(),
            self.release.as_str(),
            self.backend.as_str(),
            sample.cpus,
            sample.memory_bytes,
            sample.wall_ms,
            sample.executor_ms
        );
        if self.scenario == Scenario::E2
            && matches!(self.release, Release::Scarthgap)
            && matches!(self.backend, Backend::Podman)
            && mode == "precise"
        {
            if (timing.cpus, timing.memory_bytes) != (TARGET_CPUS, TARGET_MEMORY_BYTES) {
                println!("Yocto E2 precise target=not_comparable (requires 32 CPUs and 64 GiB)");
            } else if sample.executor_ms > TARGET_MS {
                let (stage, stage_ms) = [
                    ("executor_active", active),
                    ("replan", replan),
                    ("image_check", image_check),
                ]
                .into_iter()
                .max_by_key(|&(_, duration)| duration)
                .context("missing measured timing stages")?;
                println!(
                    "Yocto E2 precise target=exceeded target_ms={TARGET_MS} excess_ms={} largest_included_stage={stage} stage_ms={stage_ms}",
                    sample.executor_ms - TARGET_MS
                );
            } else {
                println!("Yocto E2 precise target=met target_ms={TARGET_MS}");
            }
        }
        Ok(sample)
    }
}

fn union_ms(mut intervals: Vec<(u64, u64)>) -> u64 {
    intervals.sort_unstable();
    let mut end = 0;
    let mut total = 0;
    for (start, next_end) in intervals {
        if next_end > end {
            total += next_end - start.max(end);
            end = next_end;
        }
    }
    total
}

fn identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b'+' | b':')
        })
}

fn valid_task((package, task): Key<'_>) -> bool {
    identifier(package)
        && identifier(task)
        && task
            .strip_prefix("do_")
            .is_some_and(|name| !name.is_empty())
        && !task.ends_with("_setscene")
}

fn zlib_task(&(package, _): &Key<'_>) -> bool {
    package == ROOT
        || package
            .split_once(':')
            .is_some_and(|(recipe, _)| recipe == ROOT)
}

fn digest(value: &str) -> bool {
    value.len() == 64 && lowercase_hex(value)
}

fn git_commit(value: &str) -> bool {
    matches!(value.len(), 40 | 64) && lowercase_hex(value)
}

fn lowercase_hex(value: &str) -> bool {
    value
        .bytes()
        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}
