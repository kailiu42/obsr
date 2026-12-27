use std::collections::{BTreeMap, BTreeSet};

use obsr_model::types::{MultibuildName, Sha256};
use obsr_model::yocto::{
    YoctoBuildArtifact, YoctoBuildOutput, YoctoJobMode, YoctoModeReason, YoctoSchemaVersion,
    YoctoUnitResult, YoctoUnitStatus,
};
use obsr_yocto::batch;
use obsr_yocto::impact::{History, analyze};
use obsr_yocto::plan::{LayerSnapshot, PlanContext, ValidatedPlan, parse_plan};
use obsr_yocto::result::{
    Activity, AttemptKey, Code, Current, Delivery, Error, PinnedJob, Settlement, Status, classify,
    confirm_successes, settle, settle_lost,
};
use obsr_yocto::wave::{Baseline, Decision, Phase, PreciseLimits, decide};
use proptest::prelude::*;
use serde_json::json;

const FIRST: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const NEXT: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const REVISION: &str = "1111111111111111111111111111111111111111";
const KEY: AttemptKey = AttemptKey {
    job_id: 9,
    attempt: 2,
};

fn name(s: &str) -> MultibuildName {
    s.parse().expect("fixture unit")
}

fn sha(s: &str) -> Sha256 {
    s.parse().expect("fixture signature")
}

fn plan(app_signature: &str) -> ValidatedPlan {
    plan_with_dependencies(app_signature, &["lib"])
}

fn plan_with_dependencies(app_signature: &str, dependencies: &[&str]) -> ValidatedPlan {
    let units: Vec<_> = [
        ("lib", "lib", "recipe", FIRST, &[][..]),
        ("app", "app", "image", app_signature, dependencies),
        ("other:native", "other-native", "recipe", FIRST, &[][..]),
    ]
    .into_iter()
    .map(|(unit, pn, kind, signature, deps)| {
        json!({
            "unit": unit, "pn": pn, "kind": kind, "layer": "meta",
            "recipe_path": format!("{pn}.bb"), "signature": signature, "dependencies": deps,
            "missing_sstate": ["do_compile"]
        })
    })
    .collect();
    let context = PlanContext {
        layers: BTreeMap::from([(
            "meta".parse().expect("layer"),
            LayerSnapshot {
                commit: "a".repeat(40).parse().expect("commit"),
                regular_files: ["app.bb", "lib.bb", "other-native.bb"]
                    .map(|p| p.parse().expect("file"))
                    .into(),
            },
        )]),
        targets: ["app", "other-native"].map(str::to_owned).into(),
        ..PlanContext::default()
    };
    let bytes = serde_json::to_vec(&json!({"schema_version": 1, "units": units}))
        .expect("fixture serialization");
    parse_plan(&bytes, &context).expect("valid plan")
}

fn expected(plan: &ValidatedPlan) -> BTreeMap<MultibuildName, Sha256> {
    plan.topological()
        .map(|unit| (unit.unit.clone(), unit.signature.clone()))
        .collect()
}

fn report(unit: &str, status: YoctoUnitStatus) -> YoctoUnitResult {
    YoctoUnitResult {
        unit: name(unit),
        status,
    }
}

fn success(unit: &str, signature: &str) -> YoctoUnitResult {
    report(
        unit,
        YoctoUnitStatus::Succeeded {
            actual_signature: sha(signature),
        },
    )
}

fn output() -> YoctoBuildOutput {
    YoctoBuildOutput {
        schema_version: YoctoSchemaVersion::V1,
        units: vec![
            report(
                "app",
                YoctoUnitStatus::Blocked {
                    dependency: name("lib"),
                },
            ),
            report(
                "lib",
                YoctoUnitStatus::Failed {
                    actual_signature: None,
                    details: Some("compile failed".into()),
                },
            ),
            success("other:native", FIRST),
        ],
        artifacts: vec![YoctoBuildArtifact {
            unit: name("other:native"),
            path: "deploy/other.rpm".parse().expect("path"),
            sha256: sha(NEXT),
            size: 123,
        }],
    }
}

fn pinned<'a>(
    plan: &'a ValidatedPlan,
    expected: &'a BTreeMap<MultibuildName, Sha256>,
) -> PinnedJob<'a> {
    PinnedJob {
        key: KEY,
        plan_id: 1,
        plan: plan.graph(),
        expected,
    }
}

#[test]
fn batch_uses_all_targets_but_only_actionable_members_and_forces_rebuild() {
    let first = plan(FIRST);
    let history: BTreeMap<_, _> = expected(&first)
        .into_iter()
        .map(|(unit, last)| {
            (
                unit,
                History {
                    last_success: Some(last),
                    ..History::default()
                },
            )
        })
        .collect();
    let none = BTreeSet::new();
    assert!(batch::schedule(1, &analyze(&first, &history, &none)).is_none());

    let changed = plan(NEXT);
    let impact = analyze(&changed, &history, &none);
    let job = batch::schedule(2, &impact).expect("image changed");
    assert_eq!(job.spec.plan_id, 2);
    assert_eq!(job.spec.mode, YoctoJobMode::Batch);
    assert_eq!(
        job.arguments().collect::<Vec<_>>(),
        ["-k", "--", "app", "other-native"]
    );
    assert_eq!(job.expected, BTreeMap::from([(name("app"), sha(NEXT))]));

    let mut history = history;
    history.get_mut(&name("lib")).expect("lib").failed = Some(sha(FIRST));
    let held = analyze(&first, &history, &none);
    assert!(batch::schedule(3, &held).is_none());
    let force = BTreeSet::from([name("lib")]);
    let impact = analyze(&first, &history, &force);
    let job = batch::schedule(3, &impact).expect("explicit rebuild");
    assert_eq!(job.ignore_sstate, force);
    assert_eq!(job.expected.get(&name("lib")), Some(&sha(FIRST)));
}

proptest! {
    #[test]
    fn a_partial_failure_is_order_independent(order in any::<[u8; 3]>()) {
        let plan = plan(FIRST);
        let pinned_members = expected(&plan);
        let job = pinned(&plan, &pinned_members);
        let current = Current { plan_id: 1, plan: Some(plan.graph()), latest_jobs: &BTreeMap::new(), history: &BTreeMap::new() };
        let output = output();
        let mut indices = [0, 1, 2];
        indices.sort_unstable_by_key(|&i| (order[i], i));
        let permuted = YoctoBuildOutput {
            units: indices.map(|i| output.units[i].clone()).into(),
            ..output.clone()
        };
        let actual = settle(job, current, KEY, Delivery::Unsettled, &permuted).expect("valid report");
        prop_assert_eq!(&actual, &settle(job, current, KEY, Delivery::Unsettled, &output).expect("valid report"));
        let Settlement::Apply { units, artifacts } = actual else {
            return Err(TestCaseError::fail("first delivery must apply"));
        };
        prop_assert_eq!(units[&name("lib")].failure_signature, Some(&sha(FIRST)));
        prop_assert_eq!(units[&name("app")].status.code, Code::Blocked);
        prop_assert_eq!(units[&name("other:native")].confirmed_success, Some(&sha(FIRST)));
        prop_assert_eq!(artifacts.values().map(|a| &a.unit).collect::<Vec<_>>(), [&name("other:native")]);
    }
}

#[test]
fn drift_is_confirmed_on_replan_and_old_attempts_cannot_overwrite() {
    let first = plan(FIRST);
    let second = plan(NEXT);
    let members = expected(&first);
    let job = pinned(&first, &members);
    let mut output = output();
    output.units[0] = success("app", NEXT);
    let empty = BTreeMap::new();
    let current = Current {
        plan_id: 1,
        plan: Some(first.graph()),
        latest_jobs: &BTreeMap::new(),
        history: &empty,
    };
    let Settlement::Apply { units, .. } =
        settle(job, current, KEY, Delivery::Unsettled, &output).expect("valid report")
    else {
        panic!("first delivery must apply");
    };
    let app = &units[&name("app")];
    assert_eq!(app.status.code, Code::Finished);
    assert_eq!(app.actual_signature, Some(&sha(NEXT)));
    assert!(app.confirmed_success.is_none());

    let newer = BTreeMap::from([(name("other:native"), KEY.job_id + 1)]);
    let current = Current {
        plan_id: 2,
        plan: Some(second.graph()),
        latest_jobs: &newer,
        history: &empty,
    };
    let Settlement::Apply { units, artifacts } =
        settle(job, current, KEY, Delivery::Unsettled, &output).expect("partially applicable")
    else {
        panic!("first delivery must apply");
    };
    assert_eq!(units.keys().copied().collect::<Vec<_>>(), [&name("app")]);
    assert_eq!(units[&name("app")].confirmed_success, Some(&sha(NEXT)));
    assert!(artifacts.is_empty());

    let stale = AttemptKey {
        attempt: KEY.attempt - 1,
        ..KEY
    };
    assert_eq!(
        settle(job, current, stale, Delivery::Replay, &output),
        Err(Error::WrongAttempt)
    );
    assert_eq!(
        settle(job, current, KEY, Delivery::Replay, &output),
        Ok(Settlement::Replay)
    );
    assert_eq!(
        settle(job, current, KEY, Delivery::Conflict, &output),
        Err(Error::ConflictingReplay)
    );

    let history = BTreeMap::from([
        (
            name("lib"),
            History {
                last_success: Some(sha(FIRST)),
                ..History::default()
            },
        ),
        (
            name("app"),
            History {
                actual_success: Some(sha(NEXT)),
                ..History::default()
            },
        ),
    ]);
    let statuses = classify(&second, &history, &BTreeMap::new());
    assert_eq!(statuses[&name("app")].code, Code::Succeeded);
    assert!(
        !analyze(&second, &history, &BTreeSet::new())
            .changed_targets()
            .contains(&&name("app"))
    );
    assert_eq!(
        confirm_successes(&second, &history).collect::<Vec<_>>(),
        [(&name("app"), &sha(NEXT))]
    );
    assert_eq!(confirm_successes(&first, &history).count(), 0);
}

#[test]
fn blocker_recovery_or_orphaning_and_terminal_failure() {
    let plan = plan(FIRST);
    let members = expected(&plan);
    let job = pinned(&plan, &members);
    let mut output = output();
    let current = Current {
        plan_id: 1,
        plan: Some(plan.graph()),
        latest_jobs: &BTreeMap::new(),
        history: &BTreeMap::new(),
    };
    output.units[1] = success("lib", FIRST);
    let Settlement::Apply { units, .. } =
        settle(job, current, KEY, Delivery::Unsettled, &output).expect("orphaned blocker")
    else {
        panic!("first delivery must apply");
    };
    assert_eq!(units[&name("app")].status.code, Code::Failed);
    assert_eq!(units[&name("app")].failure_signature, Some(&sha(FIRST)));
    assert_eq!(units[&name("lib")].confirmed_success, Some(&sha(FIRST)));
    let Settlement::Apply { units, artifacts } =
        settle_lost(job, current, KEY, Delivery::Unsettled, "attempts exhausted")
            .expect("terminal failure")
    else {
        panic!("first delivery must apply");
    };
    assert_eq!(units.len(), 3);
    assert!(artifacts.is_empty());
    assert!(units.values().all(|u| u.status.code == Code::Failed
        && u.status.details.as_deref() == Some("attempts exhausted")
        && u.failure_signature == Some(&sha(FIRST))));

    let mut history = BTreeMap::from([(
        name("lib"),
        History {
            failed: Some(sha(FIRST)),
            ..History::default()
        },
    )]);
    assert_eq!(
        classify(&plan, &history, &BTreeMap::new())[&name("app")].code,
        Code::Blocked
    );
    history.insert(
        name("lib"),
        History {
            last_success: Some(sha(FIRST)),
            ..History::default()
        },
    );
    assert_eq!(
        classify(&plan, &history, &BTreeMap::new())[&name("app")].code,
        Code::Scheduled
    );
}

#[test]
fn another_current_failure_keeps_a_reported_block_transient() {
    let plan = plan_with_dependencies(FIRST, &["other:native", "lib"]);
    let members = expected(&plan);
    let job = pinned(&plan, &members);
    let mut output = output();
    output.units[1].status = YoctoUnitStatus::Failed {
        actual_signature: Some(sha(NEXT)),
        details: None,
    };
    output.units[2].status = YoctoUnitStatus::Failed {
        actual_signature: None,
        details: None,
    };
    output.artifacts.clear();
    let history = BTreeMap::from([(
        name("lib"),
        History {
            failed: Some(sha(FIRST)),
            ..History::default()
        },
    )]);
    let current = Current {
        plan_id: 1,
        plan: Some(plan.graph()),
        latest_jobs: &BTreeMap::new(),
        history: &history,
    };
    let Settlement::Apply { units, .. } =
        settle(job, current, KEY, Delivery::Unsettled, &output).expect("valid batch")
    else {
        panic!("first delivery must apply");
    };
    let app = &units[&name("app")];
    assert_eq!(app.status.code, Code::Blocked);
    assert_eq!(
        app.status.details.as_deref(),
        Some("dependency other:native failed")
    );
    assert!(app.failure_signature.is_none());

    let recovered = ["lib", "other:native"]
        .into_iter()
        .map(|unit| {
            (
                name(unit),
                History {
                    last_success: Some(sha(FIRST)),
                    ..History::default()
                },
            )
        })
        .chain([(
            name("app"),
            History {
                failed: app.failure_signature.cloned(),
                ..History::default()
            },
        )])
        .collect();
    let impact = analyze(&plan, &recovered, &BTreeSet::new());
    assert_eq!(impact.changed_targets(), [&name("app")]);

    output.units[2] = success("other:native", FIRST);
    let Settlement::Apply { units, .. } =
        settle(job, current, KEY, Delivery::Unsettled, &output).expect("valid batch")
    else {
        panic!("first delivery must apply");
    };
    // The adopted lib result supersedes its old failure at the planned signature.
    assert_eq!(units[&name("app")].failure_signature, Some(&sha(FIRST)));

    let newer_jobs = BTreeMap::from([(name("other:native"), KEY.job_id + 1)]);
    let history = BTreeMap::from([(
        name("other:native"),
        History {
            failed: Some(sha(FIRST)),
            ..History::default()
        },
    )]);
    let current = Current {
        latest_jobs: &newer_jobs,
        history: &history,
        ..current
    };
    let Settlement::Apply { units, .. } =
        settle(job, current, KEY, Delivery::Unsettled, &output).expect("valid batch")
    else {
        panic!("first delivery must apply");
    };
    assert!(!units.contains_key(&name("other:native")));
    assert_eq!(units[&name("app")].status.code, Code::Blocked);
}

#[test]
fn missing_current_graph_still_requires_a_valid_pinned_report() {
    let plan = plan(FIRST);
    let members = expected(&plan);
    let job = pinned(&plan, &members);
    let current = Current {
        plan_id: 2,
        plan: None,
        latest_jobs: &BTreeMap::new(),
        history: &BTreeMap::new(),
    };
    let mut report = output();
    let Settlement::Apply { units, artifacts } =
        settle(job, current, KEY, Delivery::Unsettled, &report).expect("valid pinned report")
    else {
        panic!("first delivery must apply");
    };
    assert!(units.is_empty());
    assert!(artifacts.is_empty());
    report.units.pop();
    assert_eq!(
        settle(job, current, KEY, Delivery::Unsettled, &report),
        Err(Error::InvalidMembership)
    );
}

#[test]
fn rejects_invalid_report_before_applying_any_member() {
    let plan = plan(FIRST);
    let members = expected(&plan);
    let job = pinned(&plan, &members);
    let current = Current {
        plan_id: 1,
        plan: Some(plan.graph()),
        latest_jobs: &BTreeMap::new(),
        history: &BTreeMap::new(),
    };
    let run = |report: &YoctoBuildOutput| {
        settle(job, current, KEY, Delivery::Unsettled, report).map(|_| ())
    };
    let original = output();
    let mut invalid = original.clone();
    invalid.units.pop();
    assert_eq!(run(&invalid), Err(Error::InvalidMembership));
    invalid.units.push(invalid.units[0].clone());
    assert_eq!(run(&invalid), Err(Error::InvalidMembership));
    invalid.units[2] = success("stranger", FIRST);
    assert_eq!(run(&invalid), Err(Error::InvalidMembership));

    invalid = original.clone();
    invalid.units[0] = report(
        "app",
        YoctoUnitStatus::Blocked {
            dependency: name("other:native"),
        },
    );
    assert_eq!(run(&invalid), Err(Error::InvalidBlockingDependency));
    invalid = original.clone();
    invalid.artifacts.push(invalid.artifacts[0].clone());
    assert_eq!(run(&invalid), Err(Error::InvalidArtifact));
    invalid.artifacts.pop();
    invalid.artifacts[0].unit = name("lib");
    assert_eq!(run(&invalid), Err(Error::InvalidArtifact));
}

#[test]
fn visible_progress_codes_and_skips_follow_obs_contract() {
    use obsr_model::yocto::YoctoSkipReason;

    let plan = plan(FIRST);
    let name = name("app");
    for (activity, code) in [
        (Activity::Disabled, "disabled"),
        (Activity::Broken("invalid _yocto"), "broken"),
        (Activity::Fetching, "blocked"),
        (Activity::Queued, "scheduled"),
        (Activity::Running, "building"),
        (Activity::Importing, "finished"),
        (Activity::AwaitingPlan, "finished"),
    ] {
        let status = classify(
            &plan,
            &BTreeMap::new(),
            &BTreeMap::from([(name.clone(), activity)]),
        );
        assert_eq!(status[&name].code.as_str(), code);
    }
    assert_eq!(
        Status::skipped(&YoctoSkipReason::Excluded {
            details: "wrong machine".into()
        }),
        Status {
            code: Code::Excluded,
            details: Some("wrong machine".into()),
        }
    );
    assert_eq!(
        Status::skipped(&YoctoSkipReason::MissingProvider {
            provider: "virtual/kernel".into()
        })
        .code
        .as_str(),
        "unresolvable"
    );
    assert_eq!(
        Status::skipped(&YoctoSkipReason::MissingTarget).code,
        Code::Unresolvable
    );
}

#[derive(Clone, Copy)]
struct Recipe {
    deps: u16,
    root: bool,
    changed: bool,
    fails: bool,
}

fn wave_plan(recipes: &[Recipe], autorev: bool) -> ValidatedPlan {
    let names: Vec<_> = (0..recipes.len()).map(|i| format!("recipe-{i}")).collect();
    let mut units: Vec<_> = recipes
        .iter()
        .zip(&names)
        .enumerate()
        .map(|(i, (recipe, pn))| {
            let dependencies: Vec<_> = names[..i]
                .iter()
                .enumerate()
                .filter_map(|(j, name)| (recipe.deps & (1 << j) != 0).then_some(name))
                .collect();
            let mut unit = json!({
                "pn": pn, "unit": pn, "kind": "recipe", "layer": "meta",
                "recipe_path": "input.bb", "dependencies": dependencies,
                "signature": if recipe.changed { NEXT } else { FIRST },
            });
            if autorev && i == 0 {
                unit["reason"] = json!({
                    "direct": [],
                    "origin": { "kind": "autorev", "pn": pn, "revision": REVISION },
                });
            } else if recipe.root {
                unit["reason"] = json!({
                    "direct": [{ "kind": "file", "layer": "meta", "path": "input.bb" }],
                });
            }
            unit
        })
        .collect();
    for (pn, kind) in [("image", "image"), ("sdk", "sdk")] {
        units.push(json!({
            "pn": pn, "unit": pn, "kind": kind, "layer": "meta",
            "recipe_path": "input.bb", "dependencies": names, "signature": NEXT,
        }));
    }
    let context = PlanContext {
        layers: BTreeMap::from([(
            "meta".parse().expect("layer"),
            LayerSnapshot {
                commit: REVISION.parse().expect("layer revision"),
                regular_files: BTreeSet::from(["input.bb".parse().expect("file")]),
            },
        )]),
        targets: ["image", "sdk:do_populate_sdk"].map(str::to_owned).into(),
        resolved_autorev: if autorev {
            BTreeMap::from([(
                "recipe-0".to_owned(),
                REVISION.parse().expect("AUTOREV revision"),
            )])
        } else {
            BTreeMap::new()
        },
        ..PlanContext::default()
    };
    let bytes = serde_json::to_vec(&json!({"schema_version": 1, "units": units}))
        .expect("fixture serialization");
    parse_plan(&bytes, &context).expect("valid wave plan")
}

fn successful_baseline(plan: &ValidatedPlan) -> BTreeMap<MultibuildName, History> {
    plan.topological()
        .map(|unit| {
            (
                unit.unit.clone(),
                History {
                    last_success: Some(sha(FIRST)),
                    ..History::default()
                },
            )
        })
        .collect()
}

fn changed_recipe(root: bool, deps: u16) -> Recipe {
    Recipe {
        deps,
        root,
        changed: true,
        fails: false,
    }
}

#[test]
fn root_threshold_does_not_count_transitive_impact_or_targets() {
    let none = BTreeSet::new();
    for roots in [0, 1, 8, 9] {
        let mut recipes = vec![changed_recipe(true, 0); roots];
        if roots != 0 {
            recipes.extend([changed_recipe(false, 1); 6]);
        }
        let plan = wave_plan(&recipes, false);
        let history = successful_baseline(&plan);
        let impact = analyze(&plan, &history, &none);
        let expected = if roots == 0 {
            Decision::Precise(impact.changed_targets().to_vec())
        } else if roots <= 8 {
            Decision::Precise(impact.roots().to_vec())
        } else {
            Decision::Batch(YoctoModeReason::RootsOverThreshold)
        };
        assert_eq!(
            decide(
                &impact,
                Some(PreciseLimits::default()),
                Baseline::Compatible,
                Phase::Initial,
                2,
            ),
            expected
        );
    }
}

#[test]
fn autorev_runs_one_root_then_only_image_and_sdk_after_hash_cut() {
    let mut recipes = vec![changed_recipe(false, 0)];
    recipes.extend([changed_recipe(false, 1); 9]);
    let first = wave_plan(&recipes, true);
    let mut history = successful_baseline(&first);
    let none = BTreeSet::new();
    let limits = Some(PreciseLimits::default());
    let impact = analyze(&first, &history, &none);
    assert_eq!(
        decide(&impact, limits, Baseline::Compatible, Phase::Initial, 2),
        Decision::Precise(vec![&name("recipe-0")])
    );
    history
        .get_mut(&name("recipe-0"))
        .expect("root")
        .last_success = Some(sha(NEXT));
    let phase = Phase::Precise {
        waves: 1,
        progressed: true,
    };
    let impact = analyze(&first, &history, &none);
    assert_eq!(
        decide(&impact, limits, Baseline::Compatible, phase, 2),
        Decision::Batch(YoctoModeReason::PreciseNotConverged)
    );
    for recipe in &mut recipes[1..] {
        recipe.changed = false;
    }
    let second = wave_plan(&recipes, true);
    let impact = analyze(&second, &history, &none);
    assert_eq!(
        decide(&impact, limits, Baseline::Compatible, phase, 2),
        Decision::Precise(vec![&name("image"), &name("sdk")])
    );
}

#[test]
fn waves_respect_transitive_dependencies_and_sticky_batch_budget() {
    // Two independent roots feed a diamond. The left branch is already
    // successful but still connects the changed top to a pending root.
    let plan = wave_plan(
        &[
            changed_recipe(true, 0),
            changed_recipe(true, 0),
            Recipe {
                changed: false,
                ..changed_recipe(false, 0b01)
            },
            changed_recipe(false, 0b10),
            changed_recipe(true, 0b1100),
        ],
        false,
    );
    let history = successful_baseline(&plan);
    let impact = analyze(&plan, &history, &BTreeSet::new());
    let limits = Some(PreciseLimits::default());
    let select = |phase| decide(&impact, limits, Baseline::Compatible, phase, 1);
    assert_eq!(
        select(Phase::Initial),
        Decision::Precise(vec![&name("recipe-0"), &name("recipe-1")])
    );
    let fallback = YoctoModeReason::PreciseNotConverged;
    for (waves, progressed) in [(1, false), (3, true)] {
        assert_eq!(
            select(Phase::Precise { waves, progressed }),
            Decision::Batch(fallback)
        );
    }
    assert_eq!(
        select(Phase::Batch {
            rounds: 1,
            reason: fallback
        }),
        Decision::BatchExhausted
    );

    // An unchanged intermediate cannot make its dependent root independent.
    let forced = BTreeSet::from([name("recipe-0")]);
    let mut history = history;
    history
        .get_mut(&name("recipe-1"))
        .expect("recipe")
        .last_success = Some(sha(NEXT));
    history
        .get_mut(&name("recipe-3"))
        .expect("recipe")
        .last_success = Some(sha(NEXT));
    history
        .get_mut(&name("recipe-0"))
        .expect("recipe")
        .last_success = Some(sha(NEXT));
    let impact = analyze(&plan, &history, &forced);
    let phase = Phase::Precise {
        waves: 1,
        progressed: true,
    };
    assert_eq!(
        decide(&impact, limits, Baseline::Compatible, phase, 1),
        Decision::Precise(vec![&name("recipe-0")])
    );
    assert_eq!(
        decide(&impact, limits, Baseline::Compatible, Phase::Initial, 1),
        Decision::Batch(fallback)
    );
}

#[test]
fn disabled_cold_and_global_config_changes_choose_batch() {
    let plan = wave_plan(&[changed_recipe(true, 0)], false);
    let history = successful_baseline(&plan);
    let impact = analyze(&plan, &history, &BTreeSet::new());
    let limits = Some(PreciseLimits::default());
    for (limits, baseline, reason) in [
        (None, Baseline::Compatible, YoctoModeReason::PreciseDisabled),
        (limits, Baseline::Missing, YoctoModeReason::ColdStart),
        (
            limits,
            Baseline::GlobalConfigChanged,
            YoctoModeReason::GlobalConfigChanged,
        ),
    ] {
        assert_eq!(
            decide(&impact, limits, baseline, Phase::Initial, 1),
            Decision::Batch(reason)
        );
    }
}

// Model identical native outcomes in either mode. In a batch, keep-going
// reevaluates blocked dependencies as each preceding member completes.
fn execute_wave(
    plan: &ValidatedPlan,
    history: &mut BTreeMap<MultibuildName, History>,
    units: &[&MultibuildName],
    failures: &BTreeSet<MultibuildName>,
) {
    let none = BTreeSet::new();
    for &unit in units {
        if analyze(plan, history, &none).changed().contains(&unit) {
            let signature = plan.unit(unit).expect("wave unit").signature.clone();
            let record = history.get_mut(unit).expect("baseline");
            if failures.contains(unit) {
                record.failed = Some(signature);
            } else {
                record.last_success = Some(signature);
            }
        }
    }
}

proptest! {
    #[test]
    fn precise_and_batch_converge_to_the_same_unit_states_and_signatures(
        graph in prop::collection::vec((any::<u16>(), any::<bool>(), any::<bool>(), any::<bool>()), 0..12),
        root_limit in 0..10usize,
        remaining_limit in 0..10usize,
        wave_limit in 0..5u32,
    ) {
        let recipes: Vec<_> = graph.into_iter().map(|(deps, root, changed, fails)| {
            Recipe { deps, root, changed, fails }
        }).collect();
        let failures = recipes.iter().enumerate()
            .filter(|(_, recipe)| recipe.fails)
            .map(|(i, _)| name(&format!("recipe-{i}")))
            .collect();
        let plan = wave_plan(&recipes, false);
        let mut batch = successful_baseline(&plan);
        let mut precise = batch.clone();
        let none = BTreeSet::new();
        let impact = analyze(&plan, &batch, &none);
        execute_wave(&plan, &mut batch, impact.changed(), &failures);

        let limits = Some(PreciseLimits {
            max_roots: root_limit,
            max_remaining: remaining_limit,
            max_waves: wave_limit,
        });
        let mut phase = Phase::Initial;
        let mut converged = false;
        for _ in 0..=wave_limit + 1 {
            let impact = analyze(&plan, &precise, &none);
            phase = match decide(&impact, limits, Baseline::Compatible, phase, 1) {
                Decision::Converged => {
                    converged = true;
                    break;
                }
                Decision::Precise(units) => {
                    execute_wave(&plan, &mut precise, &units, &failures);
                    let remaining = analyze(&plan, &precise, &none);
                    let progressed = units.iter().any(|unit| !remaining.changed().contains(unit));
                    let waves = match phase {
                        Phase::Initial => 1,
                        Phase::Precise { waves, .. } => waves + 1,
                        Phase::Batch { .. } => return Err(TestCaseError::fail("batch must be sticky")),
                    };
                    Phase::Precise { waves, progressed }
                }
                Decision::Batch(reason) => {
                    execute_wave(&plan, &mut precise, impact.changed(), &failures);
                    Phase::Batch { rounds: 1, reason }
                }
                Decision::BatchExhausted => return Err(TestCaseError::fail("fixed outcomes converge")),
            };
        }
        prop_assert!(converged);
        prop_assert!(analyze(&plan, &batch, &none).changed().is_empty());
        prop_assert_eq!(
            classify(&plan, &precise, &BTreeMap::new()),
            classify(&plan, &batch, &BTreeMap::new())
        );
        prop_assert_eq!(precise, batch);
    }
}
