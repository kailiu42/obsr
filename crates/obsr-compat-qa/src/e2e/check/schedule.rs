//! Independent replay of target scheduling and mixed-version worker observations.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use serde_json::Value;

use super::{BuildCell, Matrix, read_json};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Report {
    cells: BTreeMap<String, Cell>,
    malformed: Vec<Malformed>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Cell {
    target: Target,
    zero: Vec<Zero>,
    held: Vec<Held>,
    triggers: Vec<Triggered>,
    upgrade: Upgrade,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Target {
    project: String,
    repository: String,
    package: String,
    dependency_project: String,
    consumer_layer: Option<String>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd)]
#[serde(rename_all = "snake_case")]
enum Scope {
    Project,
    Package,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Write {
    scope: Scope,
    enabled: bool,
    begin: u64,
    committed: u64,
    write_tx_id: u64,
    rules_before: String,
    rules_after: String,
    event: Event,
    quick: Pass,
    full: Pass,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Event {
    cursor: (u64, u64),
    version: u16,
    kind: String,
    payload: Value,
    observed: u64,
    consumer: String,
    cursor_before: (u64, u64),
    cursor_after: (u64, u64),
    consumed: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pass {
    started: u64,
    completed: u64,
    repository_id: u64,
    epoch: u64,
    branch: PassBranch,
    trace: String,
}

#[derive(Clone, Copy, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
enum PassBranch {
    Quick,
    Full,
    RetainedPlan,
    FullReconcile,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Zero {
    write: Write,
    before: Snapshot,
    after: Snapshot,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    observed: u64,
    state: StableState,
}

#[derive(Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
struct StableState {
    repository_id: u64,
    status: String,
    jobs: Vec<u64>,
    history: BTreeMap<u64, String>,
    cancellations: Vec<u64>,
    output_events: Vec<(u64, u64)>,
    artifacts: BTreeMap<String, String>,
    build_meta_sha256: String,
    scheduling_sha256: String,
    publication: Publication,
    yocto: Option<YoctoStable>,
}

#[derive(Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
struct Publication {
    generation: u64,
    records_sha256: String,
    served_sha256: String,
}

#[derive(Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
struct YoctoStable {
    plan_id: u64,
    generation: u64,
    plan_sha256: String,
    successful_signatures: BTreeMap<String, String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Held {
    write: Write,
    state: HeldState,
    before: JobSample,
    after: JobSample,
    first_attempt: Option<JobSample>,
    execution: JobSample,
}

#[derive(Clone, Copy, Deserialize, Eq, Ord, PartialEq, PartialOrd)]
#[serde(rename_all = "snake_case")]
enum HeldState {
    Queued,
    Running,
    Retry,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct JobSample {
    observed: u64,
    row: Job,
    assignment: Option<Assignment>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Assignment {
    job_id: u64,
    attempt: u32,
    lease_id: u64,
    policy: AssignedPolicy,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum AssignedPolicy {
    Ordinary { buildinfo: String },
    Yocto { schema: u32, disabled: Vec<String> },
}

#[derive(Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
struct Job {
    id: u64,
    attempt: u32,
    state: JobState,
    lease_id: Option<u64>,
    worker: Option<String>,
    cancel_requested: bool,
    frozen: Frozen,
}

#[derive(Clone, Copy, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
enum JobState {
    Scheduled,
    Building,
}

#[derive(Deserialize, Eq, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Frozen {
    Ordinary {
        buildinfo: String,
    },
    Yocto {
        task_spec: Value,
        schema: u32,
        disabled: Vec<String>,
        closure: Vec<String>,
    },
}

#[derive(Clone, Copy, Deserialize, Eq, Ord, PartialEq, PartialOrd)]
#[serde(rename_all = "snake_case")]
enum Trigger {
    Source,
    Dependency,
    Mixed,
    Manual,
    CommitBeforeSnapshot,
    CommitAfterSnapshot,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Triggered {
    write: Write,
    trigger: Trigger,
    events: Vec<Event>,
    baseline: Snapshot,
    after: Snapshot,
    inputs_before: Inputs,
    inputs_after: Inputs,
    enqueue: Enqueue,
    execution: JobSample,
    write_lock_wait: Option<LockWait>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Enqueue {
    tx_id: u64,
    began: u64,
    policy_read: u64,
    committed: u64,
    row: Job,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LockWait {
    observed: u64,
    blocked_write_tx_id: u64,
    blocking_enqueue_tx_id: u64,
    database_record: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Inputs {
    source_sha256: String,
    dependency_sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Upgrade {
    stages: Vec<Stage>,
    legacy_reader_revision: String,
    legacy_worker_revision: String,
    old_job: JobSample,
    old_meta: String,
    old_test_log: String,
    legacy: Candidate,
    first_capable: Candidate,
    capability_lost: Candidate,
    capability_restored: Candidate,
    initially_queued: JobSample,
    initially_running: JobSample,
    waiting: JobSample,
    resumed: JobSample,
    before_rollback: PreserveSample,
    after_rollback: PreserveSample,
    blocked_writes: Vec<BlockedWrite>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Stage {
    step: UpgradeStep,
    observed: u64,
    record: String,
}

#[derive(Clone, Copy, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
enum UpgradeStep {
    Migrated,
    ReadersAndCapabilityReady,
    ConsumersAndClientsReady,
    WritesOpened,
    WritesStopped,
    CompatibleWorkersOnly,
    Preserved,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Candidate {
    worker: String,
    session: String,
    revision: u32,
    capabilities: Vec<String>,
    ready: u64,
    decision: u64,
    job_id: u64,
    offered_lease: Option<u64>,
    dispatch_receipt: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PreserveSample {
    observed: u64,
    state: Preserve,
}

#[derive(Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
struct Preserve {
    migration_head: String,
    compatible_readers: BTreeMap<String, String>,
    project_xml: String,
    package_xml: String,
    job_id: u64,
    frozen: Frozen,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BlockedWrite {
    scope: Scope,
    observed: u64,
    status: u16,
    error: String,
    requested_xml: String,
}

#[derive(Clone, Copy, Deserialize, Eq, Ord, PartialEq, PartialOrd)]
#[serde(rename_all = "snake_case")]
enum Malformation {
    Budget,
    Unordered,
    OutsideClosure,
    UnknownSchema,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Malformed {
    case: Malformation,
    bad: WirePolicy,
    control: WirePolicy,
    closure: Vec<String>,
    response: String,
    receipt: String,
    jobs_created: u64,
    executor_starts: u64,
    accepted_control_starts: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WirePolicy {
    schema: u32,
    disabled: Vec<String>,
    task_bytes: usize,
}

struct Evidence<'a> {
    cell: &'a BuildCell,
    target: &'a Target,
    repository_id: u64,
    events: BTreeSet<(u64, u64)>,
    traces: BTreeSet<&'a str>,
    jobs: BTreeSet<u64>,
}

pub(super) fn verify(root: &Path, matrix: &Matrix) -> Result<()> {
    let report: Report = read_json(root, "schedule.json")?;
    let expected: BTreeSet<_> = matrix
        .builds
        .iter()
        .filter(|c| c.mode == "server")
        .map(BuildCell::id)
        .collect();
    ensure!(
        !expected.is_empty()
            && expected
                .iter()
                .map(String::as_str)
                .eq(report.cells.keys().map(String::as_str)),
        "schedule cells must match the server build matrix exactly"
    );
    for cell in matrix.builds.iter().filter(|c| c.mode == "server") {
        let id = cell.id();
        verify_cell(cell, &report.cells[&id], &matrix.upgraded_from)
            .with_context(|| format!("schedule cell {id}"))?;
    }
    verify_malformed(&report.malformed)
}

fn verify_cell(cell: &BuildCell, record: &Cell, upgraded_from: &str) -> Result<()> {
    let target = &record.target;
    let repository_id = record
        .zero
        .first()
        .context("missing zero-rebuild evidence")?
        .before
        .state
        .repository_id;
    ensure!(
        [
            &target.project,
            &target.package,
            &target.repository,
            &target.dependency_project
        ]
        .into_iter()
        .all(|s| !s.is_empty())
            && target.project != target.dependency_project
            && target.consumer_layer.is_some() == (cell.format == "yocto")
            && target
                .consumer_layer
                .as_ref()
                .is_none_or(|layer| !layer.is_empty()
                    && layer != &target.dependency_project
                    && layer != &target.project),
        "missing or overlapping consumer and dependency fixture identities"
    );
    let mut evidence = Evidence {
        cell,
        target,
        repository_id,
        events: BTreeSet::new(),
        traces: BTreeSet::new(),
        jobs: BTreeSet::new(),
    };
    verify_zero(&mut evidence, &record.zero)?;

    let mut held = BTreeSet::new();
    for case in &record.held {
        let write = &case.write;
        ensure!(
            held.insert((write.scope, write.enabled, case.state)),
            "duplicate held-job case"
        );
        evidence.write(write)?;
        verify_held(&mut evidence, case)?;
    }
    ensure!(
        held.len() == 2 * 2 * 3,
        "missing held queued/running/retry cases"
    );
    let mut triggers = BTreeSet::new();
    for case in &record.triggers {
        let write = &case.write;
        ensure!(
            triggers.insert((write.scope, write.enabled, case.trigger)),
            "duplicate rebuild case"
        );
        evidence.write(write)?;
        verify_trigger(&mut evidence, case)?;
    }
    ensure!(
        triggers.len() == 2 * 2 * 6,
        "missing source/dependency/mixed/manual or enqueue-order cases"
    );
    verify_upgrade(&evidence, &record.upgrade, upgraded_from)
}

fn verify_zero<'a>(evidence: &mut Evidence<'a>, steps: &'a [Zero]) -> Result<()> {
    let scopes = [
        (Scope::Project, false),
        (Scope::Project, true),
        (Scope::Package, false),
        (Scope::Package, true),
    ];
    ensure!(
        steps.len() == scopes.len(),
        "expected four zero-rebuild steps"
    );
    let baseline = &steps[0].before.state;
    valid_snapshot(
        baseline,
        evidence.cell.format == "yocto",
        evidence.repository_id,
    )?;
    let mut previous = 0;
    for (entry, expected) in steps.iter().zip(scopes) {
        evidence.write(&entry.write)?;
        ensure!(
            (entry.write.scope, entry.write.enabled) == expected,
            "zero-rebuild sequence must toggle each scope off then on"
        );
        ensure!(
            entry.before.observed > previous
                && entry.before.observed < entry.write.begin
                && entry.after.observed > entry.write.full.completed,
            "zero-rebuild snapshots do not bracket the complete write"
        );
        ensure!(
            entry.before.state == *baseline && entry.after.state == *baseline,
            "write changed jobs, cancellation, history, artifacts, build metadata, scheduling, plan or publication"
        );
        previous = entry.after.observed;
    }
    Ok(())
}

impl<'a> Evidence<'a> {
    fn event(&mut self, event: &Event) -> Result<()> {
        ensure!(
            event.version == 1
                && event.cursor.0 > 0
                && event.cursor.1 > 0
                && self.events.insert(event.cursor),
            "missing or reused outbox event"
        );
        let group = if event.kind == "layer.synced" {
            ":yocto:v2"
        } else {
            ":v1"
        };
        ensure!(
            event.consumer == format!("scheduler:{}{group}", self.cell.arch)
                && event.cursor_before < event.cursor
                && event.cursor_after >= event.cursor
                && event.observed > 0
                && event.consumed >= event.observed,
            "outbox event {} not consumed by the target scheduler",
            event.cursor.1
        );
        Ok(())
    }

    fn write(&mut self, write: &'a Write) -> Result<()> {
        let yocto = self.cell.format == "yocto";
        let global = |xml: &str| global_rule(xml, write.scope, yocto);
        ensure!(
            global(&write.rules_after)? == Some(write.enabled)
                && global(&write.rules_before)?.unwrap_or(true) != write.enabled,
            "rule GETs do not demonstrate the requested policy change"
        );
        ensure!(
            write.begin > 0 && write.begin < write.committed && write.write_tx_id > 0,
            "missing successful write/commit interval"
        );
        self.event(&write.event)?;
        let (kind, package) = match (write.scope, yocto) {
            (Scope::Project, _) => ("project.changed", None),
            (Scope::Package, false) => ("source.changed", Some(self.target.package.as_str())),
            (Scope::Package, true) => ("repo.scan", None),
        };
        let event = &write.event;
        ensure!(
            event.kind == kind
                && event.observed >= write.committed
                && event.payload["project"].as_str() == Some(&self.target.project)
                && package.is_none_or(|name| event.payload["package"].as_str() == Some(name))
                && if kind == "repo.scan" {
                    self.target_event(event)
                        && event.observed > write.committed
                        && event.cursor.0 != write.write_tx_id
                } else {
                    event.payload["change"] == "meta" && event.cursor.0 == write.write_tx_id
                },
            "wrong outbox evidence for {kind} policy write"
        );
        let branches = if yocto {
            (PassBranch::RetainedPlan, PassBranch::FullReconcile)
        } else {
            (PassBranch::Quick, PassBranch::Full)
        };
        ensure!(
            write.quick.started > event.consumed
                && write.full.started > write.quick.completed
                && write.quick.branch == branches.0
                && write.full.branch == branches.1
                && write.quick.epoch == write.full.epoch,
            "missing ordered quick and full evaluations after consumption"
        );
        for pass in [&write.quick, &write.full] {
            ensure!(
                pass.repository_id == self.repository_id
                    && pass.epoch > 0
                    && pass.completed > pass.started
                    && !pass.trace.is_empty()
                    && self.traces.insert(&pass.trace),
                "invalid or reused pass completion evidence"
            );
        }
        Ok(())
    }

    fn target_event(&self, event: &Event) -> bool {
        event.payload["project"].as_str() == Some(&self.target.project)
            && event.payload["repository"].as_str() == Some(&self.target.repository)
            && event.payload["arch"].as_str() == Some(&self.cell.arch)
    }

    fn job(&self, job: &Job, scope: Scope, enabled: bool, legacy: bool) -> Result<()> {
        valid_job(job)?;
        match (&job.frozen, self.cell.format.as_str()) {
            (Frozen::Ordinary { buildinfo }, "rpm" | "arch" | "alpine" | "debian") => {
                self.buildinfo(buildinfo, enabled, legacy)?;
            }
            (
                Frozen::Yocto {
                    task_spec,
                    schema,
                    disabled,
                    closure,
                },
                "yocto",
            ) => {
                if legacy {
                    ensure!(
                        task_spec.get("check_disabled_units").is_none() && enabled,
                        "old Yocto task_spec must omit check policy"
                    );
                } else if let Some(persisted) = task_spec.get("check_disabled_units") {
                    ensure!(
                        persisted.as_array().is_some_and(|list| list
                            .iter()
                            .map(Value::as_str)
                            .eq(disabled.iter().map(|name| Some(name.as_str())))),
                        "wire Yocto exclusions differ from the durable task_spec"
                    );
                } else {
                    ensure!(
                        disabled.is_empty(),
                        "absent task_spec policy cannot disable checks"
                    );
                }
                ensure!(
                    task_spec["version"] == 1
                        && task_spec["plan_id"].as_u64().is_some_and(|id| id > 0)
                        && ordered(closure)
                        && closure.iter().all(|name| !name.is_empty())
                        && closure
                            .iter()
                            .any(|name| mother(name) == self.target.package)
                        && closure
                            .iter()
                            .any(|name| mother(name) != self.target.package),
                    "missing Yocto task identity or execution closure"
                );
                let expected = closure.iter().filter(|unit| {
                    !enabled && (scope == Scope::Project || mother(unit) == self.target.package)
                });
                ensure!(
                    *schema == if enabled { 1 } else { 2 } && disabled.iter().eq(expected),
                    "Yocto job did not freeze the expected complete exclusions and wire schema"
                );
            }
            _ => anyhow::bail!("wrong frozen payload for build format"),
        }
        Ok(())
    }

    fn sample(&self, sample: &JobSample, scope: Scope, enabled: bool, legacy: bool) -> Result<()> {
        let row = &sample.row;
        self.job(row, scope, enabled, legacy)?;
        match (&sample.assignment, row.state) {
            (None, JobState::Scheduled) => {}
            (Some(assignment), JobState::Building) => {
                ensure!(
                    assignment.job_id == row.id
                        && assignment.attempt == row.attempt
                        && Some(assignment.lease_id) == row.lease_id,
                    "assignment does not match the durable job ID, attempt, and lease"
                );
                match (&row.frozen, &assignment.policy) {
                    (Frozen::Ordinary { .. }, AssignedPolicy::Ordinary { buildinfo }) => {
                        self.buildinfo(buildinfo, enabled, legacy)?;
                    }
                    (
                        Frozen::Yocto {
                            schema, disabled, ..
                        },
                        AssignedPolicy::Yocto {
                            schema: wire_schema,
                            disabled: wire_disabled,
                        },
                    ) => {
                        ensure!(
                            schema == wire_schema && disabled == wire_disabled,
                            "wire Yocto policy differs from the frozen policy"
                        );
                    }
                    _ => anyhow::bail!("assignment format does not match durable job"),
                }
            }
            _ => anyhow::bail!(
                "missing wire assignment for building job or unexpected assignment on queued job"
            ),
        }
        Ok(())
    }

    fn buildinfo(&self, buildinfo: &str, enabled: bool, legacy: bool) -> Result<()> {
        let xml = roxmltree::Document::parse(buildinfo).context("buildinfo XML")?;
        let root = xml.root_element();
        ensure!(
            root.has_tag_name("buildinfo")
                && root.attribute("project") == Some(self.target.project.as_str())
                && root.attribute("repository") == Some(self.target.repository.as_str())
                && root.attribute("package") == Some(self.target.package.as_str())
                && single_child(root, "arch")?
                    .and_then(|arch| arch.text())
                    .or_else(|| root.attribute("arch"))
                    == Some(self.cell.arch.as_str()),
            "buildinfo identifies a different fixture"
        );
        let check = single_child(root, "check")?;
        if legacy {
            ensure!(
                check.is_none() && enabled,
                "legacy check must be absent and enabled"
            );
        } else {
            ensure!(
                check.is_some_and(|node| node.text() == Some(if enabled { "1" } else { "0" })
                    && node.attributes().len() == 0
                    && !node.children().any(|child| child.is_element())),
                "ordinary job did not freeze an explicit check bit"
            );
        }
        Ok(())
    }
}

fn single_child<'a, 'input>(
    root: roxmltree::Node<'a, 'input>,
    name: &str,
) -> Result<Option<roxmltree::Node<'a, 'input>>> {
    let mut elements = root.children().filter(|node| node.has_tag_name(name));
    let first = elements.next();
    ensure!(elements.next().is_none(), "duplicate {name} XML element");
    Ok(first)
}

fn global_rule(xml: &str, scope: Scope, yocto: bool) -> Result<Option<bool>> {
    let document = roxmltree::Document::parse(xml).context("check rules XML")?;
    let root = document.root_element();
    let expected = match (scope, yocto) {
        (Scope::Project, _) => "project",
        (Scope::Package, false) => "package",
        (Scope::Package, true) => "check",
    };
    ensure!(root.has_tag_name(expected), "expected {expected} rules XML");
    let check = if expected == "check" {
        Some(root)
    } else {
        single_child(root, "check")?
    };
    let Some(check) = check else { return Ok(None) };
    let mut flags = check.children().filter(roxmltree::Node::is_element);
    let Some(flag) = flags.next() else {
        return Ok(None);
    };
    ensure!(
        flag.attributes().len() == 0
            && flags.next().is_none()
            && !flag
                .children()
                .any(|child| child.is_element() || child.is_text()),
        "use a single global rule for scheduling fixtures"
    );
    match flag.tag_name().name() {
        "enable" => Ok(Some(true)),
        "disable" => Ok(Some(false)),
        _ => anyhow::bail!("invalid check rules XML"),
    }
}

fn ordered<T: Ord>(values: &[T]) -> bool {
    values.windows(2).all(|pair| pair[0] < pair[1])
}

fn mother(unit: &str) -> &str {
    unit.split(':').next().unwrap_or_default()
}

fn sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|ch| ch.is_ascii_digit() || (b'a'..=b'f').contains(&ch))
}

fn valid_snapshot(state: &StableState, yocto: bool, repository_id: u64) -> Result<()> {
    ensure!(
        repository_id > 0
            && state.repository_id == repository_id
            && state.status == "succeeded"
            && state.jobs.first().is_some_and(|id| *id > 0)
            && ordered(&state.jobs)
            && ordered(&state.cancellations)
            && ordered(&state.output_events)
            && !state.history.is_empty()
            && state.history.values().all(|hash| sha256(hash))
            && !state.artifacts.is_empty()
            && state.artifacts.values().all(|hash| sha256(hash))
            && state.publication.generation > 0
            && [
                &state.build_meta_sha256,
                &state.scheduling_sha256,
                &state.publication.records_sha256,
                &state.publication.served_sha256
            ]
            .into_iter()
            .all(|hash| sha256(hash)),
        "incomplete successful baseline snapshot"
    );
    ensure!(
        state.yocto.is_some() == yocto,
        "Yocto snapshot required only for Yocto"
    );
    if let Some(plan) = &state.yocto {
        ensure!(
            plan.plan_id > 0
                && plan.generation > 0
                && sha256(&plan.plan_sha256)
                && !plan.successful_signatures.is_empty()
                && plan.successful_signatures.values().all(|hash| sha256(hash)),
            "missing installed Yocto plan or actual historical success signatures"
        );
    }
    Ok(())
}

fn valid_job(job: &Job) -> Result<()> {
    ensure!(
        job.id > 0
            && !job.cancel_requested
            && match job.state {
                JobState::Scheduled => job.lease_id.is_none() && job.worker.is_none(),
                JobState::Building =>
                    job.attempt > 0
                        && job.lease_id.is_some_and(|id| id > 0)
                        && job.worker.as_ref().is_some_and(|id| !id.is_empty()),
            },
        "invalid job identity, state or lease"
    );
    Ok(())
}

fn verify_held(evidence: &mut Evidence<'_>, case: &Held) -> Result<()> {
    let write = &case.write;
    let before = &case.before.row;
    let execution = &case.execution.row;
    ensure!(
        evidence.jobs.insert(before.id)
            && case.before.observed > 0
            && case.before.observed < write.begin
            && case.after.observed > write.full.completed
            && case.execution.observed >= case.after.observed
            && *before == case.after.row
            && execution.state == JobState::Building
            && execution.id == before.id,
        "held job changed during write or execution does not belong to it"
    );
    for sample in [&case.before, &case.after, &case.execution] {
        evidence.sample(sample, write.scope, !write.enabled, false)?;
    }
    match (case.state, &case.first_attempt) {
        (HeldState::Queued, None) => ensure!(
            before.state == JobState::Scheduled && before.attempt == 0 && execution.attempt == 1,
            "queued case did not reach first attempt"
        ),
        (HeldState::Running, None) => ensure!(
            *before == *execution,
            "running case changed the in-flight attempt"
        ),
        (HeldState::Retry, Some(first)) => {
            evidence.sample(first, write.scope, !write.enabled, false)?;
            ensure!(
                first.observed > 0
                    && first.observed < case.before.observed
                    && first.row.id == before.id
                    && first.row.state == JobState::Building
                    && before.state == JobState::Scheduled
                    && first.row.attempt == before.attempt
                    && before.attempt.checked_add(1) == Some(execution.attempt)
                    && execution.lease_id > first.row.lease_id
                    && first.row.frozen == before.frozen,
                "retry must be a new lease on the same previously running job"
            );
        }
        _ => anyhow::bail!("inappropriate prior attempt observation for held state"),
    }
    ensure!(
        before.frozen == execution.frozen,
        "same job changed frozen payload on attempt"
    );
    Ok(())
}

fn verify_trigger(evidence: &mut Evidence<'_>, case: &Triggered) -> Result<()> {
    let write = &case.write;
    let enqueue = &case.enqueue;
    let yocto = evidence.cell.format == "yocto";
    let baseline = &case.baseline.state;
    let after = &case.after.state;
    valid_snapshot(baseline, yocto, evidence.repository_id)?;
    valid_snapshot(after, yocto, evidence.repository_id)?;
    ensure!(
        enqueue.tx_id > 0
            && enqueue.tx_id != write.write_tx_id
            && case.baseline.observed > 0
            && case.baseline.observed < write.begin.min(enqueue.began)
            && enqueue.began < enqueue.policy_read
            && enqueue.policy_read < enqueue.committed
            && case.after.observed > enqueue.committed.max(write.full.completed),
        "missing enqueue and snapshot ordering"
    );
    let src_changed = case.inputs_before.source_sha256 != case.inputs_after.source_sha256;
    let dep_changed = case.inputs_before.dependency_sha256 != case.inputs_after.dependency_sha256;
    let (src, dep) = match case.trigger {
        Trigger::Source => (true, false),
        Trigger::Dependency => (false, true),
        Trigger::Mixed => (true, true),
        _ => (false, false),
    };
    ensure!(
        [&case.inputs_before, &case.inputs_after]
            .into_iter()
            .all(|inputs| sha256(&inputs.source_sha256) && sha256(&inputs.dependency_sha256))
            && (src_changed, dep_changed) == (src, dep),
        "rebuild trigger did not have the required input changes"
    );
    let mut seen_source = false;
    let mut seen_dep = false;
    let mut seen_manual = false;
    for event in &case.events {
        evidence.event(event)?;
        ensure!(
            case.baseline.observed < event.observed && event.consumed < enqueue.policy_read,
            "rebuild event not consumed before enqueue reads policy"
        );
        match event.kind.as_str() {
            "repo.rebuild" if !src && !dep && !seen_manual => {
                ensure!(
                    evidence.target_event(event)
                        && event.payload["package"].as_str() == Some(&evidence.target.package),
                    "manual rebuild event identifies a different fixture"
                );
                seen_manual = true;
            }
            "source.changed" | "layer.synced" if (event.kind == "layer.synced") == yocto => {
                let project = event.payload["project"].as_str();
                let own = if yocto {
                    ensure!(
                        event.payload["commit_sha"]
                            .as_str()
                            .is_some_and(|sha| !sha.is_empty())
                            && event.payload["snapshot_id"]
                                .as_u64()
                                .is_some_and(|id| id > 0),
                        "layer event lacks committed snapshot"
                    );
                    project == evidence.target.consumer_layer.as_deref()
                } else {
                    ensure!(
                        event.payload["change"] == "commit",
                        "ordinary input event must be a source commit"
                    );
                    project == Some(evidence.target.project.as_str())
                        && event.payload["package"].as_str() == Some(&evidence.target.package)
                };
                if own {
                    ensure!(src && !seen_source, "unexpected duplicate or source change");
                    seen_source = true;
                } else {
                    ensure!(
                        dep && !seen_dep && project == Some(&evidence.target.dependency_project),
                        "dependency change must be attributed to the fixture dependency project"
                    );
                    seen_dep = true;
                }
            }
            _ => anyhow::bail!("unexpected trigger event {}", event.kind),
        }
    }
    ensure!(
        (seen_source, seen_dep, seen_manual) == (src, dep, !src && !dep),
        "missing causal rebuild event"
    );
    let expected = match case.trigger {
        Trigger::CommitBeforeSnapshot => {
            ensure!(
                case.write_lock_wait.is_none()
                    && enqueue.began < write.committed
                    && write.committed < enqueue.policy_read,
                "write did not commit on the pre-snapshot side of an open enqueue"
            );
            write.enabled
        }
        Trigger::CommitAfterSnapshot => {
            ensure!(
                write.begin < enqueue.policy_read && enqueue.policy_read < write.committed,
                "write was not in flight across the enqueue policy snapshot"
            );
            if let Some(wait) = &case.write_lock_wait {
                ensure!(
                    wait.blocked_write_tx_id == write.write_tx_id
                        && wait.blocking_enqueue_tx_id == enqueue.tx_id
                        && !wait.database_record.is_empty()
                        && write.begin < wait.observed
                        && wait.observed < enqueue.committed
                        && enqueue.committed < write.committed,
                    "metadata write did not demonstrably wait for the enqueue lock"
                );
            } else {
                ensure!(
                    write.committed < enqueue.committed,
                    "late write committed only after enqueue, without an observed serialization lock"
                );
            }
            !write.enabled
        }
        _ => {
            ensure!(
                case.write_lock_wait.is_none() && write.committed < enqueue.policy_read,
                "new job read policy before commit"
            );
            write.enabled
        }
    };
    let job = &enqueue.row;
    evidence.job(job, write.scope, expected, false)?;
    let execution = &case.execution;
    evidence.sample(execution, write.scope, expected, false)?;
    ensure!(
        execution.observed > enqueue.committed
            && execution.observed < case.after.observed
            && execution.row.id == job.id
            && execution.row.frozen == job.frozen
            && execution.row.state == JobState::Building
            && execution.row.attempt == 1,
        "wrong job execution after rebuild"
    );
    ensure!(
        job.state == JobState::Scheduled
            && job.attempt == 0
            && evidence.jobs.insert(job.id)
            && !baseline.jobs.contains(&job.id)
            && after.jobs.contains(&job.id)
            && after.history.contains_key(&job.id)
            && (yocto || after.jobs.len() == baseline.jobs.len() + 1)
            && baseline
                .jobs
                .iter()
                .all(|id| after.jobs.binary_search(id).is_ok())
            && before_history_preserved(baseline, after)
            && baseline.cancellations == after.cancellations,
        "rebuild did not add a new job to retained history without cancellation"
    );
    Ok(())
}

fn before_history_preserved(before: &StableState, after: &StableState) -> bool {
    before
        .history
        .iter()
        .all(|(job, hash)| after.history.get(job) == Some(hash))
}

fn verify_upgrade(evidence: &Evidence<'_>, upgrade: &Upgrade, upgraded_from: &str) -> Result<()> {
    ensure!(
        upgrade.legacy_reader_revision == upgraded_from
            && upgrade.legacy_worker_revision == upgraded_from,
        "legacy reader and worker must run the pinned previous revision"
    );
    let stages = &upgrade.stages;
    use UpgradeStep::{
        CompatibleWorkersOnly, ConsumersAndClientsReady, Migrated, Preserved,
        ReadersAndCapabilityReady, WritesOpened, WritesStopped,
    };
    ensure!(
        stages.iter().map(|stage| stage.step).eq([
            Migrated,
            ReadersAndCapabilityReady,
            ConsumersAndClientsReady,
            WritesOpened,
            WritesStopped,
            CompatibleWorkersOnly,
            Preserved,
        ]) && stages[0].observed > 0
            && stages
                .windows(2)
                .all(|pair| pair[0].observed < pair[1].observed)
            && stages.iter().all(|stage| !stage.record.is_empty()),
        "invalid deployment, gate, or forward-only rollback ordering"
    );
    let yocto = evidence.cell.format == "yocto";
    let capability = format!("recipe-check-v1:{}", evidence.cell.format);
    let [legacy, first, lost, restored] = [
        &upgrade.legacy,
        &upgrade.first_capable,
        &upgrade.capability_lost,
        &upgrade.capability_restored,
    ];
    let sessions: BTreeSet<_> = [legacy, first, lost, restored]
        .into_iter()
        .map(|candidate| &candidate.session)
        .collect();
    ensure!(
        sessions.len() == 4
            && sessions.iter().all(|session| !session.is_empty())
            && [legacy, first, lost, restored]
                .into_iter()
                .all(|c| !c.worker.is_empty()
                    && !c.dispatch_receipt.is_empty()
                    && c.ready > 0
                    && c.ready < c.decision
                    && c.revision > 0
                    && (!yocto
                        || c.revision >= 3 && c.capabilities.iter().any(|cap| cap == "yocto"))),
        "incomplete independent worker sessions or dispatcher decisions"
    );
    ensure!(
        !legacy.capabilities.contains(&capability)
            && !lost.capabilities.contains(&capability)
            && first.capabilities.contains(&capability)
            && restored.capabilities.contains(&capability)
            && legacy.worker != first.worker
            && first.worker == lost.worker
            && lost.worker == restored.worker,
        "legacy or capability-loss/restore session advertised the wrong capability"
    );
    let old = &upgrade.old_job;
    let old_xml = roxmltree::Document::parse(&upgrade.old_meta)?;
    ensure!(
        old_xml.root_element().has_tag_name("project")
            && single_child(old_xml.root_element(), "check")?.is_none()
            && upgrade
                .old_test_log
                .lines()
                .any(|line| line.trim() == "OBSR_QA_CHECK_LEGACY_EXECUTED")
            && old.observed > stages[0].observed
            && old.observed < stages[3].observed
            && old.row.state == JobState::Building
            && old.row.worker.as_deref() == Some(&legacy.worker),
        "old default-on job did not run on the legacy worker with absent metadata policy"
    );
    evidence.sample(old, Scope::Project, true, true)?;
    let [queued, running, waiting, resumed] = [
        &upgrade.initially_queued,
        &upgrade.initially_running,
        &upgrade.waiting,
        &upgrade.resumed,
    ];
    ensure!(
        stages[3].observed < legacy.ready
            && legacy.ready < queued.observed
            && legacy.decision < queued.observed
            && queued.observed < first.ready
            && first.decision < running.observed
            && running.observed < lost.ready
            && lost.decision < waiting.observed
            && waiting.observed < restored.ready
            && restored.decision < resumed.observed
            && resumed.observed < stages[4].observed,
        "missing completed dispatch opportunity before an unclaimed or resumed job observation"
    );
    for sample in [queued, running, waiting, resumed] {
        evidence.sample(sample, Scope::Project, false, false)?;
        ensure!(
            sample.row.id == queued.row.id
                && sample.row.id != old.row.id
                && sample.row.frozen == queued.row.frozen,
            "worker reconnect changed job identity or policy"
        );
    }
    ensure!(
        [legacy, first, lost, restored]
            .into_iter()
            .all(|candidate| candidate.job_id == queued.row.id),
        "dispatcher evaluated a different job than the retained rollback job"
    );
    ensure!(
        legacy.offered_lease.is_none()
            && lost.offered_lease.is_none()
            && first.offered_lease == running.row.lease_id
            && restored.offered_lease == resumed.row.lease_id
            && queued.row.state == JobState::Scheduled
            && queued.row.attempt == 0
            && running.row.state == JobState::Building
            && running.row.attempt == 1
            && running.row.worker.as_deref() == Some(&first.worker)
            && waiting.row.state == JobState::Scheduled
            && waiting.row.attempt == running.row.attempt
            && resumed.row.state == JobState::Building
            && resumed.row.attempt == 2
            && resumed.row.worker.as_deref() == Some(&restored.worker)
            && resumed.row.lease_id > running.row.lease_id,
        "unsupported session claimed the job or restore did not lease the original job"
    );

    let mut blocked = BTreeSet::new();
    for write in &upgrade.blocked_writes {
        ensure!(
            blocked.insert(write.scope)
                && write.observed > stages[4].observed
                && write.observed < stages[5].observed
                && write.status == 409
                && write.error == "check_writes_disabled"
                && global_rule(&write.requested_xml, write.scope, yocto)? == Some(true),
            "rollback did not stop a real check write at both scopes"
        );
    }
    let before = &upgrade.before_rollback.state;
    ensure!(
        blocked.len() == 2
            && !before.migration_head.is_empty()
            && !before.compatible_readers.is_empty()
            && resumed.observed < upgrade.before_rollback.observed
            && upgrade.before_rollback.observed < stages[4].observed
            && stages[5].observed < upgrade.after_rollback.observed
            && upgrade.after_rollback.observed <= stages[6].observed
            && before
                .compatible_readers
                .values()
                .all(|pin| !pin.is_empty())
            && *before == upgrade.after_rollback.state
            && before.job_id == resumed.row.id
            && before.frozen == resumed.row.frozen
            && global_rule(&before.project_xml, Scope::Project, yocto)? == Some(false)
            && global_rule(&before.package_xml, Scope::Package, yocto)? == Some(false),
        "rollback changed the migration, reader versions, stored rules or frozen job"
    );
    Ok(())
}

fn verify_malformed(cases: &[Malformed]) -> Result<()> {
    // RFC worker envelope: 16 MiB minus 16 KiB for lease and framing overhead.
    const TASK_BUDGET: usize = (16 * 1024 - 16) * 1024;
    let mut seen = BTreeSet::new();
    let mut receipts = BTreeSet::new();
    for entry in cases {
        ensure!(
            seen.insert(entry.case)
                && !entry.receipt.is_empty()
                && receipts.insert(&entry.receipt)
                && entry.executor_starts == 0
                && entry.jobs_created == 0
                && entry.accepted_control_starts == 1,
            "malformed task lacks a real refusal and an accepted control"
        );
        let (bad, good) = (&entry.bad, &entry.control);
        let within = |units: &[String]| {
            units
                .iter()
                .all(|unit| entry.closure.binary_search(unit).is_ok())
        };
        ensure!(
            ordered(&entry.closure)
                && ordered(&good.disabled)
                && within(&good.disabled)
                && good.schema == 2
                && !good.disabled.is_empty()
                && (1..=TASK_BUDGET).contains(&good.task_bytes)
                && bad.task_bytes > 0,
            "malformed-task positive control is not a valid schema-2 task"
        );
        let same_list = bad.disabled == good.disabled;
        let expected = match entry.case {
            Malformation::Budget
                if bad.schema == good.schema && same_list && bad.task_bytes > TASK_BUDGET =>
            {
                "budget"
            }
            Malformation::Unordered
                if bad.schema == good.schema
                    && !ordered(&bad.disabled)
                    && within(&bad.disabled)
                    && bad.disabled.len() == good.disabled.len()
                    && bad.disabled.iter().collect::<BTreeSet<_>>()
                        == good.disabled.iter().collect()
                    && bad.task_bytes == good.task_bytes =>
            {
                "order"
            }
            Malformation::OutsideClosure
                if bad.schema == good.schema
                    && !within(&bad.disabled)
                    && ordered(&bad.disabled)
                    && bad.disabled.len() == good.disabled.len()
                    && bad.task_bytes <= TASK_BUDGET =>
            {
                "closure"
            }
            Malformation::UnknownSchema
                if bad.schema > 2 && same_list && bad.task_bytes <= TASK_BUDGET =>
            {
                "schema"
            }
            _ => anyhow::bail!("negative probe does not send the declared malformed task"),
        };
        ensure!(
            entry.response == expected,
            "malformed task rejected for the wrong reason"
        );
    }
    ensure!(
        seen.len() == 4,
        "missing Yocto budget, order, closure or unknown-schema refusal"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const PREVIOUS: &str = "0123456789012345678901234567890123456789";

    fn schedule_fixture(yocto: bool) -> (BuildCell, Value) {
        let format = if yocto { "yocto" } else { "rpm" };
        let cell = BuildCell {
            format: format.into(),
            version: "fixture".into(),
            arch: "x86_64".into(),
            backend: "kvm".into(),
            mode: "server".into(),
            wave: if yocto { "batch" } else { "none" }.into(),
            cache: "none".into(),
        };
        let target = json!({
            "project": "QA:Consumer", "repository": "standard", "package": "consumer",
            "dependency_project": "QA:Dependency", "consumer_layer": yocto.then_some("QA:Layer")
        });
        let hash = "a".repeat(64);
        let snapshot = |observed, job: Option<u64>| {
            let mut state = json!({
                "repository_id": 42, "status": "succeeded", "jobs": [1],
                "history": {"1": hash}, "cancellations": [], "output_events": [[1, 1]],
                "artifacts": {"consumer-output": hash}, "build_meta_sha256": hash,
                "scheduling_sha256": hash,
                "publication": {"generation": 1, "records_sha256": hash, "served_sha256": hash},
                "yocto": yocto.then(|| json!({
                    "plan_id": 13, "generation": 1, "plan_sha256": hash,
                    "successful_signatures": {"consumer": hash, "dependency": hash}
                }))
            });
            if let Some(id) = job {
                state["jobs"] = json!([1, id]);
                state["history"][id.to_string().as_str()] = json!(hash);
                state["output_events"] = json!([[1, 1], [id, 1]]);
                state["publication"]["generation"] = json!(2);
            }
            json!({"observed": observed, "state": state})
        };
        let rules = |scope, enabled| {
            let flag = if enabled { "enable" } else { "disable" };
            if yocto && scope == "package" {
                format!("<check><{flag}/></check>")
            } else {
                format!("<{scope}><title>Fixture</title><check><{flag}/></check></{scope}>")
            }
        };
        let event = |kind, tx: u64, observed: u64, payload: Value| {
            let group = if kind == "layer.synced" {
                "yocto:v2"
            } else {
                "v1"
            };
            json!({
                "kind": kind, "version": 1, "cursor": [tx, 1], "observed": observed,
                "consumed": observed + 1, "consumer": format!("scheduler:x86_64:{group}"),
                "cursor_before": [tx - 1, 1], "cursor_after": [tx, 1], "payload": payload
            })
        };
        let write = |scope, enabled: bool, base: u64| {
            let (kind, payload) = match (scope, yocto) {
                ("project", _) => (
                    "project.changed",
                    json!({
                        "project": "QA:Consumer", "change": "meta"
                    }),
                ),
                (_, false) => (
                    "source.changed",
                    json!({
                        "project": "QA:Consumer", "package": "consumer", "change": "meta"
                    }),
                ),
                (_, true) => (
                    "repo.scan",
                    json!({
                        "project": "QA:Consumer", "repository": "standard", "arch": "x86_64"
                    }),
                ),
            };
            let pass = |branch, started| {
                json!({
                    "branch": branch, "started": started, "completed": started + 1,
                    "repository_id": 42, "epoch": 6, "trace": format!("{base}/{branch}")
                })
            };
            json!({
                "scope": scope, "enabled": enabled, "begin": base + 2,
                "committed": base + 10, "write_tx_id": base + 10,
                "rules_before": rules(scope, !enabled), "rules_after": rules(scope, enabled),
                "event": event(kind, base + if kind == "repo.scan" { 11 } else { 10 },
                               base + 11, payload),
                "quick": pass(if yocto { "retained_plan" } else { "quick" }, base + 13),
                "full": pass(if yocto { "full_reconcile" } else { "full" }, base + 15)
            })
        };
        let sample = |id: u64,
                      observed: u64,
                      scope: &str,
                      enabled: bool,
                      legacy: bool,
                      attempt: u64,
                      lease: Option<u64>,
                      worker: Option<&str>| {
            let (frozen, policy) = if yocto {
                let mut task_spec = json!({"version": 1, "plan_id": 13});
                let disabled = if enabled {
                    vec![]
                } else if scope == "project" {
                    vec!["consumer", "dependency"]
                } else {
                    vec!["consumer"]
                };
                let schema = if disabled.is_empty() { 1 } else { 2 };
                if schema == 2 {
                    task_spec["check_disabled_units"] = json!(disabled);
                }
                (
                    json!({"kind": "yocto", "schema": schema, "disabled": disabled,
                        "task_spec": task_spec, "closure": ["consumer", "dependency"]}),
                    json!({"kind": "yocto", "schema": schema, "disabled": disabled}),
                )
            } else {
                let check = if legacy {
                    ""
                } else if enabled {
                    "<check>1</check>"
                } else {
                    "<check>0</check>"
                };
                let policy = json!({
                    "kind": "ordinary",
                    "buildinfo": format!(
                        "<buildinfo project=\"QA:Consumer\" repository=\"standard\" \
                         package=\"consumer\"><arch>x86_64</arch>{check}</buildinfo>"
                    )
                });
                (policy.clone(), policy)
            };
            let building = worker.is_some();
            json!({
                "observed": observed, "row": {
                    "id": id, "attempt": attempt, "state": if building { "building" } else { "scheduled" },
                    "worker": worker, "lease_id": lease, "cancel_requested": false, "frozen": frozen
                },
                "assignment": building.then(|| json!({
                    "job_id": id, "attempt": attempt, "lease_id": lease, "policy": policy
                }))
            })
        };
        let mut zero = Vec::new();
        let mut held = Vec::new();
        let mut triggers = Vec::new();
        let mut base = 100;
        for (scope, enabled) in [
            ("project", false),
            ("project", true),
            ("package", false),
            ("package", true),
        ] {
            zero.push(json!({
                "before": snapshot(base + 1, None), "after": snapshot(base + 30, None),
                "write": write(scope, enabled, base)
            }));
            for state in ["queued", "running", "retry"] {
                base += 100;
                let observed = |stamp, attempt, lease, worker| {
                    sample(
                        base,
                        base + stamp,
                        scope,
                        !enabled,
                        false,
                        attempt,
                        lease,
                        worker,
                    )
                };
                let current = match state {
                    "running" => (1, Some(base + 1), Some("candidate")),
                    "retry" => (1, None, None),
                    _ => (0, None, None),
                };
                let attempt = if state == "retry" { 2 } else { 1 };
                let first = (state == "retry").then(|| {
                    sample(
                        base,
                        base - 1,
                        scope,
                        !enabled,
                        false,
                        1,
                        Some(base + 1),
                        Some("candidate"),
                    )
                });
                held.push(json!({
                    "state": state, "write": write(scope, enabled, base),
                    "before": observed(1, current.0, current.1, current.2),
                    "after": observed(18, current.0, current.1, current.2),
                    "first_attempt": first,
                    "execution": observed(19, attempt, Some(base + attempt), Some("candidate"))
                }));
            }
            for trigger in [
                "source",
                "dependency",
                "mixed",
                "manual",
                "commit_before_snapshot",
                "commit_after_snapshot",
            ] {
                base += 100;
                let src = matches!(trigger, "source" | "mixed");
                let dep = matches!(trigger, "dependency" | "mixed");
                let mut events = Vec::new();
                for (offset, changed, project) in [
                    (18, src, if yocto { "QA:Layer" } else { "QA:Consumer" }),
                    (20, dep, "QA:Dependency"),
                ] {
                    if changed {
                        let (kind, payload) = if yocto {
                            (
                                "layer.synced",
                                json!({"project": project, "commit_sha": PREVIOUS,
                                                    "snapshot_id": base + offset}),
                            )
                        } else {
                            (
                                "source.changed",
                                json!({"project": project, "change": "commit",
                                                      "package": "consumer"}),
                            )
                        };
                        events.push(event(kind, base + offset, base + offset, payload));
                    }
                }
                let early = trigger == "commit_before_snapshot";
                let late = trigger == "commit_after_snapshot";
                if !src && !dep {
                    let offset = if early || late { 3 } else { 18 };
                    events.push(event("repo.rebuild", base + offset, base + offset, json!({
                        "project": "QA:Consumer", "package": "consumer", "repository": "standard",
                        "arch": "x86_64"
                    })));
                }
                let policy = enabled != late;
                let locked = late && scope == "project";
                let scheduled = sample(base, base + 24, scope, policy, false, 0, None, None);
                triggers.push(json!({
                    "trigger": trigger, "write": write(scope, enabled, base), "events": events,
                    "baseline": snapshot(base + 1, None), "after": snapshot(base + 30, Some(base)),
                    "inputs_before": {"source_sha256": hash, "dependency_sha256": hash},
                    "inputs_after": {
                        "source_sha256": if src { "b".repeat(64) } else { hash.clone() },
                        "dependency_sha256": if dep { "c".repeat(64) } else { hash.clone() }
                    },
                    "enqueue": {
                        "tx_id": base + 2,
                        "began": base + if early || late { 5 } else { 21 },
                        "policy_read": base + if late { 6 } else { 22 },
                        "committed": base + if locked { 9 } else { 24 }, "row": scheduled["row"]
                    },
                    "execution": sample(base, base + 27, scope, policy, false, 1, Some(base + 1),
                                        Some("candidate")),
                    "write_lock_wait": locked.then(|| json!({
                        "observed": base + 7, "blocked_write_tx_id": base + 10,
                        "blocking_enqueue_tx_id": base + 2, "database_record": "lock/record"
                    }))
                }));
            }
            base += 100;
        }
        let job = base;
        let candidate = |worker, ready: u64, capable, lease| {
            let mut capabilities = if yocto {
                vec!["yocto".into()]
            } else {
                Vec::new()
            };
            if capable {
                capabilities.push(format!("recipe-check-v1:{format}"));
            }
            json!({
                "worker": worker, "session": format!("session/{ready}"), "revision": 3,
                "capabilities": capabilities, "ready": base + ready, "decision": base + ready + 1,
                "job_id": job, "offered_lease": lease, "dispatch_receipt": format!("dispatch/{ready}")
            })
        };
        let rollout_sample = |stamp, attempt, lease, worker| {
            sample(
                job,
                base + stamp,
                "project",
                false,
                false,
                attempt,
                lease,
                worker,
            )
        };
        let resumed = rollout_sample(24, 2, Some(21), Some("candidate"));
        let preserved = |observed| {
            json!({
                "observed": observed, "state": {
                    "migration_head": "20261229000300", "compatible_readers": {"api": "candidate"},
                    "project_xml": rules("project", false), "package_xml": rules("package", false),
                    "job_id": job, "frozen": resumed["row"]["frozen"]
                }
            })
        };
        let stages: Vec<_> = [
            ("migrated", 1), ("readers_and_capability_ready", 3),
            ("consumers_and_clients_ready", 4), ("writes_opened", 5),
            ("writes_stopped", base + 26), ("compatible_workers_only", base + 30),
            ("preserved", base + 32),
        ].into_iter().map(|(step, observed)| {
            json!({"step": step, "observed": observed, "record": format!("deployment/{step}")})
        }).collect();
        let blocked: Vec<_> = ["project", "package"]
            .into_iter()
            .enumerate()
            .map(|(i, scope)| {
                json!({"scope": scope, "observed": base + 27 + i as u64, "status": 409,
                   "error": "check_writes_disabled", "requested_xml": rules(scope, true)})
            })
            .collect();
        (
            cell,
            json!({
                "target": target, "zero": zero, "held": held, "triggers": triggers,
                "upgrade": {
                    "stages": stages, "legacy_reader_revision": PREVIOUS, "legacy_worker_revision": PREVIOUS,
                    "old_job": sample(1, 2, "project", true, true, 1, Some(1), Some("legacy")),
                    "old_meta": "<project><title>Fixture</title></project>",
                    "old_test_log": "OBSR_QA_CHECK_LEGACY_EXECUTED",
                    "legacy": candidate("legacy", 7, false, None),
                    "first_capable": candidate("candidate", 11, true, Some(20)),
                    "capability_lost": candidate("candidate", 16, false, None),
                    "capability_restored": candidate("candidate", 21, true, Some(21)),
                    "initially_queued": rollout_sample(9, 0, None, None),
                    "initially_running": rollout_sample(13, 1, Some(20), Some("candidate")),
                    "waiting": rollout_sample(18, 1, None, None), "resumed": resumed,
                    "before_rollback": preserved(base + 25), "after_rollback": preserved(base + 31),
                    "blocked_writes": blocked
                }
            }),
        )
    }

    #[test]
    fn ordinary_and_yocto_schedule_cells_replay_through_rollback() {
        for yocto in [false, true] {
            let (cell, fixture) = schedule_fixture(yocto);
            let record = serde_json::from_value(fixture).expect("schedule collector JSON");
            verify_cell(&cell, &record, PREVIOUS).expect("complete schedule evidence");
        }
    }

    #[test]
    fn dispatcher_receipt_for_a_different_job_does_not_prove_capability_loss() {
        let (cell, mut fixture) = schedule_fixture(true);
        let old_id = fixture["upgrade"]["old_job"]["row"]["id"].clone();
        fixture["upgrade"]["capability_lost"]["job_id"] = old_id;
        let record = serde_json::from_value(fixture).expect("schedule collector JSON");
        let error =
            verify_cell(&cell, &record, PREVIOUS).expect_err("decision was for the old job");
        assert!(
            error
                .to_string()
                .contains("dispatcher evaluated a different job")
        );
    }

    fn zero_fixture() -> (BuildCell, Target, Vec<Zero>) {
        let cell = BuildCell {
            format: "rpm".into(),
            version: "fixture".into(),
            arch: "x86_64".into(),
            backend: "kvm".into(),
            mode: "server".into(),
            wave: "none".into(),
            cache: "none".into(),
        };
        let target = Target {
            project: "QA:Consumer".into(),
            repository: "standard".into(),
            package: "consumer".into(),
            dependency_project: "QA:Dependency".into(),
            consumer_layer: None,
        };
        let hash = "a".repeat(64);
        let state = json!({
            "repository_id": 42,
            "status": "succeeded",
            "jobs": [5],
            "history": {"5": hash},
            "cancellations": [],
            "output_events": [[30, 1]],
            "artifacts": {"consumer.rpm": hash},
            "build_meta_sha256": hash,
            "scheduling_sha256": hash,
            "publication": {"generation": 3, "records_sha256": hash, "served_sha256": hash},
            "yocto": null
        });
        let steps = (0..4)
            .map(|index| {
                let scope = if index < 2 { "project" } else { "package" };
                let enabled = index % 2 == 1;
                let (before, after) = if enabled { ("disable", "enable") } else { ("enable", "disable") };
                let xml = |flag| format!("<{scope}><check><{flag}/></check></{scope}>");
                let pass = |branch, started, completed| json!({
                    "started": started, "completed": completed, "repository_id": 42,
                    "epoch": 6, "branch": branch, "trace": format!("{index}/{branch}")
                });
                let start = 1 + index * 20;
                let tx = 40 + index;
                serde_json::from_value(json!({
                    "write": {
                        "scope": scope, "enabled": enabled, "begin": start + 1,
                        "committed": start + 2, "write_tx_id": tx,
                        "rules_before": xml(before), "rules_after": xml(after),
                        "event": {
                            "cursor": [tx, 10], "version": 1, "consumer": "scheduler:x86_64:v1",
                            "cursor_before": [tx - 1, 10], "cursor_after": [tx, 10],
                            "kind": if scope == "project" { "project.changed" } else { "source.changed" },
                            "payload": {"project": "QA:Consumer", "package": "consumer", "change": "meta"},
                            "observed": start + 3, "consumed": start + 4
                        },
                        "quick": pass("quick", start + 5, start + 6),
                        "full": pass("full", start + 7, start + 8)
                    },
                    "before": {"state": state, "observed": start},
                    "after": {"state": state, "observed": start + 9}
                })).expect("test evidence")
            })
            .collect();
        (cell, target, steps)
    }

    fn zero_result<'a>(cell: &'a BuildCell, target: &'a Target, steps: &'a [Zero]) -> Result<()> {
        verify_zero(
            &mut Evidence {
                cell,
                target,
                repository_id: 42,
                events: BTreeSet::new(),
                traces: BTreeSet::new(),
                jobs: BTreeSet::new(),
            },
            steps,
        )
    }

    #[test]
    fn a_fast_pass_and_unchanged_outputs_do_not_replace_the_scheduler_ack_or_full_pass() {
        let (cell, target, mut steps) = zero_fixture();
        zero_result(&cell, &target, &steps).expect("both scopes and barriers captured");
        steps[2].write.event.cursor_after = steps[2].write.event.cursor_before;
        let error = zero_result(&cell, &target, &steps).expect_err("consumer is behind the write");
        assert!(error.to_string().contains("not consumed"));
        steps[2].write.event.cursor_after = steps[2].write.event.cursor;
        steps[2].write.full.completed = steps[2].write.full.started;
        let error = zero_result(&cell, &target, &steps).expect_err("full pass never finished");
        assert!(error.to_string().contains("pass completion"));
    }

    #[test]
    fn one_extra_history_entry_fails_even_if_current_artifacts_and_status_match() {
        let (cell, target, mut steps) = zero_fixture();
        steps[3].after.state.history.insert(6, "b".repeat(64));
        let error = zero_result(&cell, &target, &steps)
            .expect_err("a hidden job finished during the write");
        assert!(error.to_string().contains("write changed"));
    }

    #[test]
    fn durable_and_wire_policy_must_agree_on_reacquisition() {
        let (cell, target, _) = zero_fixture();
        let evidence = Evidence {
            cell: &cell,
            target: &target,
            repository_id: 42,
            events: BTreeSet::new(),
            traces: BTreeSet::new(),
            jobs: BTreeSet::new(),
        };
        let buildinfo = |bit| {
            format!(
                "<buildinfo project=\"QA:Consumer\" repository=\"standard\" package=\"consumer\"><arch>x86_64</arch><check>{bit}</check></buildinfo>"
            )
        };
        let sample = |bit| JobSample {
            observed: 10,
            row: Job {
                id: 9,
                attempt: 2,
                state: JobState::Building,
                lease_id: Some(22),
                worker: Some("worker".into()),
                cancel_requested: false,
                frozen: Frozen::Ordinary {
                    buildinfo: buildinfo(0),
                },
            },
            assignment: Some(Assignment {
                job_id: 9,
                attempt: 2,
                lease_id: 22,
                policy: AssignedPolicy::Ordinary {
                    buildinfo: buildinfo(bit),
                },
            }),
        };
        evidence
            .sample(&sample(0), Scope::Package, false, false)
            .expect("disabled policy retained");
        let error = evidence
            .sample(&sample(1), Scope::Package, false, false)
            .expect_err("dispatcher flipped the frozen bit");
        assert!(error.to_string().contains("freeze an explicit check bit"));
    }

    #[test]
    fn refusal_label_is_not_enough_without_the_malformed_payload() {
        let case = |kind, schema, disabled, size, response| Malformed {
            case: kind,
            bad: WirePolicy {
                schema,
                disabled,
                task_bytes: size,
            },
            control: WirePolicy {
                schema: 2,
                disabled: vec!["consumer".into(), "dependency".into()],
                task_bytes: 600,
            },
            closure: vec!["consumer".into(), "dependency".into()],
            receipt: format!("capture/{response}"),
            response,
            jobs_created: 0,
            executor_starts: 0,
            accepted_control_starts: 1,
        };
        let mut probes = [
            case(
                Malformation::Budget,
                2,
                vec!["consumer".into(), "dependency".into()],
                16 * 1024 * 1024,
                "budget".to_owned(),
            ),
            case(
                Malformation::Unordered,
                2,
                vec!["dependency".into(), "consumer".into()],
                600,
                "order".to_owned(),
            ),
            case(
                Malformation::OutsideClosure,
                2,
                vec!["consumer".into(), "unrelated".into()],
                600,
                "closure".to_owned(),
            ),
            case(
                Malformation::UnknownSchema,
                99,
                vec!["consumer".into(), "dependency".into()],
                600,
                "schema".to_owned(),
            ),
        ];
        verify_malformed(&probes).expect("actual malformed probes with valid controls");
        probes[2].bad.disabled[1] = "dependency".into();
        let error =
            verify_malformed(&probes).expect_err("a valid task cannot prove closure rejection");
        assert!(
            error
                .to_string()
                .contains("does not send the declared malformed task")
        );
    }
}
