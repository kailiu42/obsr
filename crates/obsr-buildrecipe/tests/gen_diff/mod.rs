//! Generative differential testing against the `Build.pm` oracle
//! (RFC-0002 §4.3), shared by the `recipe-gen-diff` example and its tests.
//!
//! Inputs come from `tests/strategies/`. Each one is evaluated by one
//! long-running oracle process and by the Rust implementation; the canonical
//! JSON documents are compared field by field. Unexplained differences are
//! grouped by signature, and the first input of each group is minimized with
//! proptest's shrinking while it keeps the same signature.
//!
//! The parent module must declare `common`, `strategies` and `oracle_diff`.
#![allow(dead_code, reason = "the example and the tests use different parts")]

pub(crate) mod classify;
pub(crate) mod generate;
pub(crate) mod inject;
pub(crate) mod oracle;
pub(crate) mod report;
pub(crate) mod shrink;

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::Value;

use crate::common::{self, Kind};
use crate::oracle_diff::{Registry, RuleStatus};
use classify::{Difference, Verdict};
use generate::{Generated, Target};
use inject::Injection;
use oracle::{Answer, Factory, Oracle, Record};

/// What to run.
#[derive(Clone, Debug)]
pub(crate) struct Options {
    pub(crate) seed: u64,
    /// Inputs per kind.
    pub(crate) cases: u64,
    pub(crate) kinds: Vec<Target>,
    /// Wall-clock limit for generating and comparing; shrinking comes after.
    pub(crate) time_budget: Duration,
    pub(crate) max_shrink_iters: u32,
    pub(crate) injection: Option<Injection>,
    /// Evaluate only this input.
    pub(crate) replay: Option<(Target, u64)>,
    /// Check the oracle on `tests/golden` first.
    pub(crate) golden: Option<PathBuf>,
    /// New groups minimized per kind.
    pub(crate) max_minimized: usize,
    /// New groups reported per kind.
    pub(crate) max_reported: usize,
}

impl Options {
    pub(crate) fn new(seed: u64) -> Self {
        Self {
            seed,
            cases: 2000,
            kinds: generate::TARGETS.to_vec(),
            time_budget: Duration::from_secs(900),
            max_shrink_iters: 512,
            injection: None,
            replay: None,
            golden: None,
            max_minimized: 10,
            max_reported: 50,
        }
    }

    /// The command that regenerates and minimizes one input.
    pub(crate) fn replay_command(&self, kind: Target, index: u64) -> String {
        let mut command = format!(
            "crates/obsr-buildrecipe/oracle/gen-diff.sh --seed {} --replay {}:{index}",
            self.seed,
            kind.name()
        );
        if let Some(injection) = self.injection {
            command.push_str(" --inject-difference ");
            command.push_str(&serde_json::to_value(injection).map_or_else(
                |_| String::new(),
                |value| value.as_str().unwrap_or_default().to_owned(),
            ));
        }
        command
    }
}

/// Per-kind counters.
#[derive(Clone, Debug, Serialize)]
pub(crate) struct KindSummary {
    pub(crate) kind: Target,
    pub(crate) requested: u64,
    pub(crate) completed: u64,
    pub(crate) same: u64,
    pub(crate) known: u64,
    pub(crate) tracked: u64,
    pub(crate) new: u64,
    pub(crate) oracle_failures: u64,
}

/// One input with its outputs.
#[derive(Clone, Debug, Serialize)]
pub(crate) struct Example {
    pub(crate) index: u64,
    #[serde(skip)]
    pub(crate) generated: Generated,
    #[serde(skip)]
    pub(crate) perl: Value,
    #[serde(skip)]
    pub(crate) rust: Value,
    pub(crate) differences: Vec<FieldReport>,
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct FieldReport {
    pub(crate) pointer: String,
    pub(crate) signature: String,
    pub(crate) perl: Option<Value>,
    pub(crate) rust: Option<Value>,
    pub(crate) rule: Option<String>,
}

/// Unexplained differences with one signature.
#[derive(Clone, Debug, Serialize)]
pub(crate) struct Group {
    pub(crate) kind: Target,
    pub(crate) signature: String,
    pub(crate) count: u64,
    pub(crate) replay: String,
    pub(crate) original: Example,
    pub(crate) minimized: Option<Minimized>,
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct Minimized {
    pub(crate) example: Example,
    pub(crate) iterations: u32,
    /// Whether a new oracle process gives the same result.
    pub(crate) fresh_process_agrees: bool,
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct FailureSample {
    pub(crate) kind: Target,
    pub(crate) index: u64,
    pub(crate) reason: String,
}

/// The outcome of a run; see `report` for its files.
#[derive(Clone, Debug, Serialize)]
pub(crate) struct Summary {
    pub(crate) seed: u64,
    pub(crate) obs_build: String,
    pub(crate) injection: Option<Injection>,
    pub(crate) replay: Option<String>,
    pub(crate) kinds: Vec<KindSummary>,
    pub(crate) groups: Vec<Group>,
    /// New groups beyond the report limit.
    pub(crate) unreported_groups: u64,
    /// Matches per `[[generated]]` rule.
    pub(crate) rules: BTreeMap<String, u64>,
    pub(crate) oracle_failure_samples: Vec<FailureSample>,
    /// Problems that make the run unreliable.
    pub(crate) infrastructure: Vec<String>,
    /// Generation stopped before all requested inputs ran.
    pub(crate) time_budget_exhausted: bool,
    pub(crate) seconds: BTreeMap<String, f64>,
}

impl Summary {
    /// 0: no unexplained difference; 1: new differences; 2: unreliable run.
    pub(crate) fn exit_code(&self) -> u8 {
        if !self.infrastructure.is_empty() {
            2
        } else if self.kinds.iter().any(|kind| kind.new > 0) {
            1
        } else {
            0
        }
    }
}

enum Checked {
    Failure(String),
    Compared {
        perl: Value,
        rust: Value,
        differences: Vec<Difference>,
    },
}

struct Checker<'a> {
    registry: &'a Registry,
    injection: Option<Injection>,
}

impl Checker<'_> {
    fn check(
        &self,
        oracle: &mut dyn Oracle,
        target: Target,
        index: u64,
        generated: &Generated,
    ) -> Result<Checked> {
        let kind = target.kind();
        let record = Record::new(
            generate::record_id(target, index),
            kind,
            &generated.case,
            &generated.input,
            &generated.layers,
        );
        let perl = match oracle.ask(&record)? {
            Answer::Result(value) => value,
            Answer::Failure(reason) => return Ok(Checked::Failure(reason)),
        };
        let mut rust = common::evaluate(kind, &generated.case, &generated.input, &generated.layers)
            .with_context(|| format!("Rust evaluation of {}:{index}", target.name()))?;
        if let Some(injection) = self.injection {
            inject::apply(injection, target, &generated.input, &mut rust);
        }
        let differences =
            classify::differences(self.registry, target, &perl, &rust, &generated.input)?;
        Ok(Checked::Compared {
            perl,
            rust,
            differences,
        })
    }
}

fn example(
    index: u64,
    generated: Generated,
    perl: Value,
    rust: Value,
    differences: &[Difference],
) -> Example {
    Example {
        index,
        generated,
        perl,
        rust,
        differences: differences
            .iter()
            .map(|d| FieldReport {
                pointer: d.pointer.clone(),
                signature: d.signature.clone(),
                perl: d.perl.clone(),
                rust: d.rust.clone(),
                rule: d.rule.as_ref().map(|(id, _)| id.clone()),
            })
            .collect(),
    }
}

/// Unused time rolls forward to the remaining targets, including this one.
pub(crate) fn target_budget(budget: Duration, elapsed: Duration, remaining: usize) -> Duration {
    budget.saturating_sub(elapsed) / u32::try_from(remaining).expect("bounded target count")
}

/// Runs the comparison; `factory` starts an oracle process.
pub(crate) fn run(
    options: &Options,
    registry: &Registry,
    factory: &mut Factory<'_>,
) -> Result<Summary> {
    let checker = Checker {
        registry,
        injection: options.injection,
    };
    let mut summary = Summary {
        seed: options.seed,
        obs_build: include_str!("../../oracle/OBS_BUILD_REF").trim().to_owned(),
        injection: options.injection,
        replay: options
            .replay
            .map(|(kind, index)| format!("{}:{index}", kind.name())),
        kinds: Vec::new(),
        groups: Vec::new(),
        unreported_groups: 0,
        rules: BTreeMap::new(),
        oracle_failure_samples: Vec::new(),
        infrastructure: Vec::new(),
        time_budget_exhausted: false,
        seconds: BTreeMap::new(),
    };
    let mut phase = Instant::now();
    let mut oracle = factory()?;
    summary
        .seconds
        .insert("oracle_start".to_owned(), phase.elapsed().as_secs_f64());

    if let Some(golden) = &options.golden {
        phase = Instant::now();
        self_check(golden, oracle.as_mut(), &mut summary)?;
        summary
            .seconds
            .insert("self_check".to_owned(), phase.elapsed().as_secs_f64());
    }

    phase = Instant::now();
    let mut groups: Vec<Group> = Vec::new();
    let mut out_of_time = false;
    for (position, &kind) in options.kinds.iter().enumerate() {
        let indices = match options.replay {
            Some((replay, index)) if replay == kind => index..index + 1,
            Some(_) => continue,
            None => 0..options.cases,
        };
        let mut counts = KindSummary {
            kind,
            requested: indices.end - indices.start,
            completed: 0,
            same: 0,
            known: 0,
            tracked: 0,
            new: 0,
            oracle_failures: 0,
        };
        let start = Instant::now();
        let allowance = target_budget(
            options.time_budget,
            start - phase,
            options.kinds.len() - position,
        );
        for index in indices {
            if options.replay.is_none() && start.elapsed() >= allowance {
                out_of_time = true;
                break;
            }
            let generated = generate::tree(kind, options.seed, index)?.current();
            counts.completed += 1;
            let (perl, rust, differences) =
                match checker.check(oracle.as_mut(), kind, index, &generated)? {
                    Checked::Failure(reason) => {
                        counts.oracle_failures += 1;
                        if summary.oracle_failure_samples.len() < 20 {
                            summary.oracle_failure_samples.push(FailureSample {
                                kind,
                                index,
                                reason,
                            });
                        }
                        continue;
                    }
                    Checked::Compared {
                        perl,
                        rust,
                        differences,
                    } => (perl, rust, differences),
                };
            for difference in &differences {
                if let Some((id, _)) = &difference.rule {
                    *summary.rules.entry(id.clone()).or_default() += 1;
                }
            }
            match classify::verdict(&differences) {
                Verdict::Same => counts.same += 1,
                Verdict::Known(_, RuleStatus::Intended) => counts.known += 1,
                Verdict::Known(_, RuleStatus::Tracked) => counts.tracked += 1,
                Verdict::New(signature) => {
                    counts.new += 1;
                    if let Some(group) = groups
                        .iter_mut()
                        .find(|group| group.kind == kind && group.signature == signature)
                    {
                        group.count += 1;
                    } else if groups.iter().filter(|group| group.kind == kind).count()
                        < options.max_reported
                    {
                        groups.push(Group {
                            kind,
                            signature,
                            count: 1,
                            replay: options.replay_command(kind, index),
                            original: example(index, generated, perl, rust, &differences),
                            minimized: None,
                        });
                    } else {
                        summary.unreported_groups += 1;
                    }
                }
            }
        }
        summary.seconds.insert(
            format!("compare:{}", kind.name()),
            start.elapsed().as_secs_f64(),
        );
        if counts.completed * 4 < counts.requested {
            summary.infrastructure.push(format!(
                "{}: only {} of {} inputs ran within the time budget (minimum 25%)",
                kind.name(),
                counts.completed,
                counts.requested
            ));
        }
        summary.kinds.push(counts);
    }
    summary
        .seconds
        .insert("generate_compare".to_owned(), phase.elapsed().as_secs_f64());

    phase = Instant::now();
    let mut minimized_per_kind: BTreeMap<Target, usize> = BTreeMap::new();
    for group in &mut groups {
        let minimized = minimized_per_kind.entry(group.kind).or_default();
        if *minimized >= options.max_minimized {
            continue;
        }
        *minimized += 1;
        let (kind, index) = (group.kind, group.original.index);
        let mut tree = generate::tree(kind, options.seed, index)?;
        let (smallest, iterations) =
            shrink::minimize(&mut tree, options.max_shrink_iters, |candidate| {
                Ok(
                    match checker.check(oracle.as_mut(), kind, index, candidate)? {
                        Checked::Compared { differences, .. } => differences
                            .iter()
                            .any(|d| d.rule.is_none() && d.signature == group.signature),
                        Checked::Failure(_) => false,
                    },
                )
            })?;
        let Checked::Compared {
            perl,
            rust,
            differences,
        } = checker.check(oracle.as_mut(), kind, index, &smallest)?
        else {
            summary.infrastructure.push(format!(
                "oracle failed on the minimized {}:{index}",
                kind.name()
            ));
            continue;
        };
        let mut fresh = factory()?;
        let fresh_process_agrees = matches!(
            checker.check(fresh.as_mut(), kind, index, &smallest)?,
            Checked::Compared { perl: ref again, .. } if *again == perl
        );
        if !fresh_process_agrees {
            summary.infrastructure.push(format!(
                "a new oracle process disagrees with the batch process on the minimized {}:{index}",
                kind.name()
            ));
        }
        group.minimized = Some(Minimized {
            example: example(index, smallest, perl, rust, &differences),
            iterations,
            fresh_process_agrees,
        });
    }
    summary
        .seconds
        .insert("shrink_recheck".to_owned(), phase.elapsed().as_secs_f64());
    summary.groups = groups;

    let completed: u64 = summary.kinds.iter().map(|kind| kind.completed).sum();
    let failures: u64 = summary.kinds.iter().map(|kind| kind.oracle_failures).sum();
    if failures * 100 > completed {
        summary.infrastructure.push(format!(
            "{failures} of {completed} oracle evaluations failed (limit 1%)"
        ));
    }
    summary.time_budget_exhausted = out_of_time;
    Ok(summary)
}

/// Each golden case for a generic batch kind must give its `expected.json`
/// result through the batch protocol.
fn self_check(
    golden: &std::path::Path,
    oracle: &mut dyn Oracle,
    summary: &mut Summary,
) -> Result<()> {
    let mut id = 1 << 62;
    for kind in Kind::BATCH {
        let root = golden.join(kind.name());
        let entries = fs::read_dir(&root).with_context(|| root.display().to_string())?;
        let mut paths = entries
            .map(|entry| entry.map(|entry| entry.path()))
            .collect::<Result<Vec<_>, _>>()?;
        paths.sort_unstable();
        for path in paths {
            let loaded = common::load(kind, &path)?;
            let expected: Value = serde_json::from_slice(&fs::read(path.join("expected.json"))?)
                .with_context(|| path.display().to_string())?;
            id += 1;
            let record = Record::new(id, kind, &loaded.case, &loaded.input, &loaded.layers);
            match oracle.ask(&record)? {
                Answer::Result(value) if value == expected["result"] => {}
                Answer::Result(_) => summary.infrastructure.push(format!(
                    "oracle self-check: {} differs from expected.json",
                    path.display()
                )),
                Answer::Failure(reason) => summary.infrastructure.push(format!(
                    "oracle self-check: {} failed: {reason}",
                    path.display()
                )),
            }
        }
    }
    Ok(())
}
