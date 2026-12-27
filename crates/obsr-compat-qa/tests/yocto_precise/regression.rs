use std::io::Write as _;

use anyhow::{Context, Result};
use serde_json::{Value, json};

use super::oracle;

const LEAF: &str = "obsr-precise-leaf";
const IMAGE: &str = "obsr-precise-image";
const PREP: &str = "qemu-helper:native";
const PREP_TASK: &str = "do_addto_recipe_sysroot";
const ROOT: &str = "zlib";
const DOWNSTREAM: &str = "busybox";
const UNRELATED: &str = "base-files";
const COMPILE: &str = "do_compile";
const ROOT_TASK: &str = "do_populate_sysroot";

fn digest(ch: char) -> String {
    ch.to_string().repeat(64)
}

fn commit(changed: bool) -> String {
    if changed { "b" } else { "a" }.repeat(40)
}

fn task(package: &str, name: &str, input: char, output: Option<char>, deps: &[Value]) -> Value {
    let mut task = json!({
        "package": package, "task": name, "input": digest(input), "dependencies": deps
    });
    if let Some(output) = output {
        task["output"] = json!(digest(output));
    }
    task
}

fn start(task: &Value) -> Value {
    json!({
        "package": task["package"], "task": task["task"], "input": task["input"],
        "purpose": if task["task"] == PREP_TASK { "prepare" } else { "build" }
    })
}

fn unit(package: &str) -> Value {
    json!({
        "project": "qa:yocto", "repository": "standard", "arch": "x86_64", "package": package
    })
}

fn units(packages: &[&str]) -> Vec<Value> {
    packages.iter().map(|package| unit(package)).collect()
}

fn wave(generation: u64, changed: bool, tasks: &[Value], starts: &[Value], replan: bool) -> Value {
    let offset = (generation - 1) * 1_000;
    let mut wave = json!({
        "generation": generation, "commit": commit(changed),
        "plan_input": digest(if changed { 'b' } else { 'a' }),
        "planning_started_at_ms": offset + 50,
        "planned_at_ms": offset + 100, "settled_at_ms": offset + 900,
        "expected_attempt_count": 1,
        "tasks": tasks, "attempts": [{
            "job": generation, "attempt": 1,
            "started_at_ms": offset + 200, "ended_at_ms": offset + 800,
            "exit_code": 0, "start_count": starts.len(), "starts": starts
        }]
    });
    if replan {
        wave["replan_requested_at_ms"] = json!(offset + 900);
    }
    wave
}

fn run(
    changed: bool,
    mode: &str,
    warm_tasks: &[Value],
    mut waves: Vec<Value>,
    units: &[Value],
) -> Value {
    for wave in &mut waves {
        if wave["expected_attempt_count"] != 0 {
            wave["mode"] = json!(mode);
            if mode == "batch" {
                wave["mode_reason"] = json!("precise_disabled");
            }
        }
    }
    let results: Vec<_> = units
        .iter()
        .map(|unit| json!({"target":unit, "status":"succeeded"}))
        .collect();
    json!({
        "commit": commit(changed), "warm_input": digest('a'), "warm_tasks": warm_tasks,
        "environment": digest('e'),
        "waves": waves, "units": results, "timing": {
            "cpus": 32, "memory_bytes": 64_u64 * 1024 * 1024 * 1024,
            "change_at_ms": 0, "finished_at_ms": 2500, "plan_ready_at_ms": 100,
            "executor_started_at_ms": 200, "image_check_started_at_ms": 2300,
            "image_finished_at_ms": 2400
        }
    })
}

fn leaf() -> Value {
    let leaf_before = task(LEAF, COMPILE, '1', None, &[]);
    let leaf_after = task(LEAF, COMPILE, '2', None, &[]);
    let prep = task(PREP, PREP_TASK, '3', None, &[]);
    let dep = json!({"package": LEAF, "task": COMPILE});
    let image_before = task(IMAGE, "do_rootfs", '4', None, std::slice::from_ref(&dep));
    let image_after = task(IMAGE, "do_rootfs", '5', None, &[dep]);
    let warm = [leaf_before, prep.clone(), image_before];
    let changed = [leaf_after.clone(), prep.clone(), image_after.clone()];
    let units = units(&[LEAF, IMAGE, PREP]);
    let mut precise = run(
        true,
        "precise",
        &warm,
        vec![
            wave(1, true, &changed, &[start(&leaf_after)], true),
            wave(
                2,
                true,
                &changed,
                &[start(&prep), start(&image_after)],
                false,
            ),
        ],
        &units,
    );
    let mut batch = run(
        true,
        "batch",
        &warm,
        vec![wave(
            1,
            true,
            &changed,
            &[start(&leaf_after), start(&prep), start(&image_after)],
            false,
        )],
        &units,
    );
    let mut unchanged = run(
        false,
        "precise",
        &warm,
        vec![wave(1, false, &warm, &[start(&prep)], false)],
        &units,
    );
    precise["image_payload"] = json!("leaf=changed\n");
    batch["image_payload"] = json!("leaf=changed\n");
    unchanged["image_payload"] = json!("leaf=baseline\n");
    let mut unchanged_batch = unchanged.clone();
    unchanged_batch["waves"][0]["mode"] = json!("batch");
    unchanged_batch["waves"][0]["mode_reason"] = json!("precise_disabled");
    json!({
        "schema_version": 1, "scenario": "e2", "release": "scarthgap", "backend": "podman",
        "before_commit": commit(false), "after_commit": commit(true),
        "after_parents": [commit(false)], "expected_units": units,
        "precise": precise, "batch": batch, "unchanged_precise": unchanged,
        "unchanged_batch": unchanged_batch
    })
}

fn zlib(changed_output: bool) -> Value {
    let root_before = task(ROOT, ROOT_TASK, '1', Some('0'), &[]);
    let root_after = task(
        ROOT,
        ROOT_TASK,
        '2',
        Some(if changed_output { '9' } else { '0' }),
        &[],
    );
    let dep = json!({"package": ROOT, "task": ROOT_TASK});
    let down_before = task(DOWNSTREAM, COMPILE, '3', None, std::slice::from_ref(&dep));
    let down_after = task(
        DOWNSTREAM,
        COMPILE,
        if changed_output { '4' } else { '3' },
        None,
        &[dep],
    );
    let unrelated = task(UNRELATED, COMPILE, '5', None, &[]);
    let warm = [root_before, down_before, unrelated.clone()];
    let changed = [root_after.clone(), down_after.clone(), unrelated];
    let units = units(&[ROOT, DOWNSTREAM, UNRELATED]);
    let downstream_starts: Vec<_> = changed_output
        .then(|| start(&down_after))
        .into_iter()
        .collect();
    let mut followup = wave(2, true, &changed, &downstream_starts, false);
    if !changed_output {
        followup["attempts"] = json!([]);
        followup["expected_attempt_count"] = json!(0);
    }
    let precise = run(
        true,
        "precise",
        &warm,
        vec![
            wave(1, true, &changed, &[start(&root_after)], true),
            followup,
        ],
        &units,
    );
    let mut batch_starts = vec![start(&root_after)];
    batch_starts.extend(downstream_starts);
    let batch = run(
        true,
        "batch",
        &warm,
        vec![wave(1, true, &changed, &batch_starts, false)],
        &units,
    );
    json!({
        "schema_version": 1, "scenario": if changed_output {"e4"} else {"e3"},
        "release": "scarthgap", "backend": "kvm",
        "before_commit": commit(false), "after_commit": commit(true),
        "after_parents": [commit(false)], "expected_units": units,
        "precise": precise, "batch": batch
    })
}

fn check(evidence: &Value) -> Result<Vec<oracle::TimingSample>> {
    let mut file = tempfile::NamedTempFile::new()?;
    serde_json::to_writer(file.as_file_mut(), evidence)?;
    file.flush()?;
    oracle::verify(
        file.path(),
        evidence["scenario"].as_str().context("fixture scenario")?,
        "scarthgap",
        evidence["backend"].as_str().context("fixture backend")?,
    )
}

fn rejected(evidence: &Value, message: &str) {
    let error = match check(evidence) {
        Ok(_) => panic!("accepted invalid evidence"),
        Err(error) => format!("{error:#}"),
    };
    assert!(error.contains(message), "{error}");
}

#[test]
fn leaf_and_both_zlib_outcomes() -> Result<()> {
    for cell in [leaf(), zlib(false), zlib(true)] {
        check(&cell)?;
    }
    Ok(())
}

fn append_start(attempt: &mut Value, event: Value) {
    let starts = attempt["starts"].as_array_mut().expect("fixture starts");
    starts.push(event);
    attempt["start_count"] = json!(starts.len());
}

#[test]
fn precise_leaf_rejects_image_execution_in_root_wave() {
    let mut cell = leaf();
    let mut single_wave = cell["batch"]["waves"][0].clone();
    single_wave["mode"] = json!("precise");
    single_wave
        .as_object_mut()
        .expect("fixture wave")
        .remove("mode_reason");
    let image = single_wave["attempts"][0]["starts"][2].clone();

    let mut also_in_followup = cell.clone();
    append_start(
        &mut also_in_followup["precise"]["waves"][0]["attempts"][0],
        image,
    );
    rejected(&also_in_followup, "built the image before replanning");

    cell["precise"]["waves"] = json!([single_wave]);
    rejected(&cell, "built the image before replanning");
}

#[test]
fn leaf_rejects_extra_preparation_even_if_the_input_matches() {
    let mut cell = leaf();
    let attempt = &mut cell["precise"]["waves"][1]["attempts"][0];
    let duplicate = attempt["starts"][0].clone();
    append_start(attempt, duplicate);
    rejected(&cell, "unrelated ordinary tasks");
}

#[test]
fn setscene_starts_never_satisfy_or_poison_ordinary_counts() -> Result<()> {
    let mut cell = leaf();
    let image_attempt = &mut cell["precise"]["waves"][1]["attempts"][0];
    let mut setscene = image_attempt["starts"][0].clone();
    setscene["task"] = json!(format!("{PREP_TASK}_setscene"));
    append_start(image_attempt, setscene);
    check(&cell)?;

    let leaf_attempt = &mut cell["precise"]["waves"][0]["attempts"][0];
    leaf_attempt["starts"][0]["task"] = json!(format!("{COMPILE}_setscene"));
    rejected(&cell, "leaf");
    Ok(())
}

#[test]
fn leaf_rejects_stale_image_and_truncated_start_stream() {
    let mut stale = leaf();
    stale["precise"]["image_payload"] = json!("leaf=baseline\n");
    rejected(&stale, "image");

    let mut truncated = leaf();
    truncated["precise"]["waves"][0]["attempts"][0]["start_count"] = json!(2);
    rejected(&truncated, "start");
}

#[test]
fn terminal_status_comparison_does_not_ignore_variants_or_common_failures() {
    let mut cell = leaf();
    cell["precise"]["units"][2]["target"]["package"] = json!("qemu-helper");
    rejected(&cell, "unit");

    let mut cell = leaf();
    for mode in ["precise", "batch"] {
        cell[mode]["units"][2]["status"] = json!("failed");
    }
    rejected(&cell, "invalid Yocto evidence schema");

    let mut cell = leaf();
    cell["batch"]["units"][2]["status"] = json!("finished");
    rejected(&cell, "terminal");
}

#[test]
fn zlib_equivalence_requires_real_root_execution_and_replan() {
    let mut empty = zlib(false);
    let attempt = &mut empty["precise"]["waves"][0]["attempts"][0];
    attempt["starts"] = json!([]);
    attempt["start_count"] = json!(0);
    rejected(&empty, "no ordinary zlib build");

    let mut missing = zlib(false);
    missing["precise"]["waves"]
        .as_array_mut()
        .expect("fixture waves")
        .pop();
    rejected(&missing, "replan");

    let mut still_changed = zlib(false);
    still_changed["precise"]["waves"][1]["tasks"][1]["input"] = json!(digest('4'));
    rejected(&still_changed, "downstream reuse inputs");
}

#[test]
fn equivalent_zlib_rejects_unrelated_rebuilds_across_waves() {
    let mut root_wave = zlib(false);
    let unrelated = start(&root_wave["precise"]["waves"][0]["tasks"][2]);
    append_start(
        &mut root_wave["precise"]["waves"][0]["attempts"][0],
        unrelated.clone(),
    );
    rejected(&root_wave, "rebuilt an unrelated package");

    let mut followup = zlib(false);
    let wave = &mut followup["precise"]["waves"][1];
    wave["mode"] = json!("precise");
    wave["expected_attempt_count"] = json!(1);
    wave["attempts"] = json!([{
        "job": 2, "attempt": 1, "started_at_ms": 1200, "ended_at_ms": 1800,
        "exit_code": 0, "start_count": 1, "starts": [unrelated]
    }]);
    rejected(&followup, "rebuilt an unrelated package");
    followup["precise"]["waves"][1]["attempts"][0]["starts"][0]["purpose"] = json!("prepare");
    rejected(&followup, "rebuilt an unrelated package");
}

#[test]
fn requested_precise_mode_is_not_proof_and_attempts_cannot_disappear() {
    let mut wrong_mode = leaf();
    wrong_mode["precise"]["waves"][0]["mode"] = json!("batch");
    wrong_mode["precise"]["waves"][0]["mode_reason"] = json!("precise_disabled");
    rejected(&wrong_mode, "precise");

    let mut missing_attempt = leaf();
    missing_attempt["precise"]["waves"][0]["expected_attempt_count"] = json!(2);
    rejected(&missing_attempt, "attempt");
}

#[test]
fn changed_zlib_requires_downstream_work_and_disallows_unrelated_work() {
    let mut no_rebuild = zlib(true);
    let attempt = &mut no_rebuild["precise"]["waves"][1]["attempts"][0];
    attempt["starts"] = json!([]);
    attempt["start_count"] = json!(0);
    rejected(&no_rebuild, "downstream");

    let mut extra = zlib(true);
    let wave = &mut extra["precise"]["waves"][1];
    let unrelated = start(&wave["tasks"][2]);
    append_start(&mut wave["attempts"][0], unrelated);
    rejected(&extra, "downstream");
}

#[test]
fn timing_counts_replan_and_image_check_but_not_queue_or_transfer() -> Result<()> {
    let samples = check(&leaf())?;
    let precise = samples
        .iter()
        .find(|sample| sample.mode == "precise")
        .context("missing precise timing")?;
    let batch = samples
        .iter()
        .find(|sample| sample.mode == "batch")
        .context("missing batch timing")?;
    assert_eq!(precise.wall_ms, 2500);
    assert_eq!(precise.executor_ms, 1350); // 2×600ms executor + 50ms replan + 100ms image check.
    assert_eq!(batch.executor_ms, 700);

    let mut slow = leaf();
    slow["precise"]["timing"]["image_finished_at_ms"] = json!(182400);
    slow["precise"]["timing"]["finished_at_ms"] = json!(182500);
    let samples = check(&slow)?;
    assert_eq!(samples[0].executor_ms, 181350);
    Ok(())
}
