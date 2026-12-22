use obsr_model::types::{
    BuildOutcome, ExecutionClass, FailureClass, ProfileSample, ResourceGrant, ResourceVector,
};
use obsr_sizing::{MODEL_VERSION, fit};

const GIB: u64 = 1 << 30;

fn grant(jobs: u32, memory_bytes: u64) -> ResourceGrant {
    let cpu_limit_millis = u64::from(jobs) * 1_000;
    ResourceGrant {
        charged: ResourceVector {
            cpu_millis: cpu_limit_millis,
            memory_bytes,
            disk_bytes: 20 * GIB,
        },
        jobs,
        cpu_limit_millis,
    }
}

fn success(job_id: i64, jobs: u32) -> ProfileSample {
    ProfileSample {
        job_id,
        attempt: 1,
        recipe_type: "spec".into(),
        execution_class: ExecutionClass::Container,
        versrel: None,
        outcome: BuildOutcome::Succeeded,
        failure_class: None,
        grant: Some(grant(jobs, 8 * GIB)),
        main_wall_ms: None,
        main_cpu_ms: None,
        setup_ms: None,
        post_ms: None,
        working_set_peak: None,
        memory_peak: None,
        disk_peak: None,
        oom_kills: None,
        quality: None,
    }
}

fn near(actual: Option<f64>, expected: f64) {
    let actual = actual.expect("observations identify this dimension");
    assert!(
        (actual - expected).abs() <= expected.abs().max(1.0) * 1e-9,
        "expected {expected}, got {actual}",
    );
}

#[test]
fn one_parallel_setting_uses_cpu_and_wall_to_invert_amdahl() {
    let mut sample = success(1, 8);
    sample.main_wall_ms = Some(600_000);
    sample.main_cpu_ms = Some(3_300_000);
    sample.working_set_peak = Some(6 * GIB);
    sample.memory_peak = Some(30 * GIB);
    let profile = fit(&[sample]);

    near(profile.serial_ms, 214_285.714_285_714_3);
    near(profile.parallel_ms, 3_085_714.285_714_286);
    let base = profile.mem_base.expect("working-set observation sets base");
    let slope = profile
        .mem_per_job
        .expect("working-set observation sets slope");
    assert!(base >= 0.0 && slope >= 0.0);
    near(Some(base + 8.0 * slope), 6.0 * GIB as f64);
}

#[test]
fn multi_job_fit_recovers_wall_and_working_set_curves() {
    let samples = [2, 4, 8].map(|jobs| {
        let mut sample = success(i64::from(jobs), jobs);
        sample.main_wall_ms = Some(100 + 600 / u64::from(jobs));
        sample.main_cpu_ms = Some(700);
        sample.working_set_peak = Some(GIB + u64::from(jobs) * (GIB / 2));
        sample
    });
    let profile = fit(&samples);
    near(profile.serial_ms, 100.0);
    near(profile.parallel_ms, 600.0);
    near(profile.mem_base, GIB as f64);
    near(profile.mem_per_job, GIB as f64 / 2.0);
}

#[test]
fn forcing_intercept_to_zero_refits_rather_than_clips_the_line() {
    let mut first = success(1, 1);
    first.working_set_peak = Some(10);
    let mut second = success(2, 2);
    second.working_set_peak = Some(30);

    let profile = fit(&[first, second]);
    assert_eq!(profile.mem_base, Some(0.0));
    near(profile.mem_per_job, 14.106_311_953_871_819);
}

#[test]
fn missing_grants_do_not_invent_job_evidence_and_disk_censoring_is_independent() {
    let mut static_sample = success(1, 4);
    static_sample.grant = None;
    static_sample.main_wall_ms = Some(100);
    static_sample.main_cpu_ms = Some(200);
    static_sample.working_set_peak = Some(GIB);
    static_sample.disk_peak = Some(5 * GIB);
    let mut disk_failure = success(2, 4);
    disk_failure.outcome = BuildOutcome::Failed;
    disk_failure.failure_class = Some(FailureClass::DiskStrong);
    disk_failure.disk_peak = Some(30 * GIB);
    let mut bad_host = success(3, 4);
    bad_host.outcome = BuildOutcome::BadHost;
    bad_host.disk_peak = Some(40 * GIB);
    let mut zero_jobs = success(4, 0);
    zero_jobs.main_wall_ms = Some(100);
    zero_jobs.working_set_peak = Some(20 * GIB);

    let profile = fit(&[static_sample, disk_failure, bad_host, zero_jobs]);
    assert_eq!(profile.model_version, MODEL_VERSION);
    assert_eq!(profile.serial_ms, None);
    assert_eq!(profile.parallel_ms, None);
    assert_eq!(profile.mem_base, None);
    assert_eq!(profile.mem_per_job, None);
    near(profile.disk_bound, 40.0 * GIB as f64);

    let empty = fit(&[]);
    assert_eq!(empty.disk_bound, None);
    assert_eq!(empty.mem_floor, None);
    assert_eq!(empty.race_cap, None);
}

#[test]
fn oom_is_censored_and_floor_decays_only_after_consecutive_higher_grants() {
    let mut oom = success(1, 4);
    oom.outcome = BuildOutcome::Failed;
    oom.failure_class = Some(FailureClass::MemoryStrong);
    oom.grant = Some(grant(4, 1_000));
    oom.working_set_peak = Some(900);
    oom.main_wall_ms = Some(100);
    let profile = fit(std::slice::from_ref(&oom));
    assert_eq!(profile.mem_floor, Some(1_001));
    assert_eq!(profile.mem_base, None);
    assert_eq!(profile.serial_ms, None);
    oom.memory_peak = Some(1_200);

    let mut samples = vec![oom];
    samples.extend((2..=5).map(|id| success(id, 4)));
    assert_eq!(fit(&samples).mem_floor, Some(1_001));
    let mut low_grant = success(6, 4);
    low_grant.grant = Some(grant(4, 999));
    samples.push(low_grant);
    samples.extend((7..=10).map(|id| success(id, 4)));
    assert_eq!(fit(&samples).mem_floor, Some(1_001));
    samples.push(success(11, 4));
    assert_eq!(fit(&samples).mem_floor, Some(851));
    samples.extend((12..=21).map(|id| success(id, 4)));
    assert_eq!(fit(&samples).mem_floor, None);
}

#[test]
fn race_requires_two_distinct_failed_then_lower_successful_retries() {
    let race = |id| {
        let mut sample = success(id, 8);
        sample.outcome = BuildOutcome::Failed;
        sample.failure_class = Some(FailureClass::SuspectedRace);
        sample
    };
    let lower_retry = |id| {
        let mut sample = success(id, 4);
        sample.attempt = 2;
        sample
    };
    let mut samples = vec![race(1), lower_retry(9), race(2), lower_retry(2)];
    assert_eq!(fit(&samples).race_cap, None);
    samples.push(lower_retry(1));
    assert_eq!(fit(&samples).race_cap, Some(4));
    samples.extend((10..=25).map(|id| success(id, 8)));
    assert_eq!(fit(&samples).race_cap, None);
}

#[test]
fn sustained_cpu_drift_rebases_other_dimensions_but_retains_failure_history() {
    let mut censored = success(1, 8);
    censored.outcome = BuildOutcome::Failed;
    censored.failure_class = Some(FailureClass::MemoryWeak);
    let mut old = success(2, 8);
    old.main_wall_ms = Some(200);
    old.main_cpu_ms = Some(1_000);
    old.working_set_peak = Some(4 * GIB);
    old.disk_peak = Some(15 * GIB);
    let mut new = success(3, 4);
    new.main_wall_ms = Some(100);
    new.main_cpu_ms = Some(400);
    new.working_set_peak = Some(2 * GIB);
    new.disk_peak = Some(5 * GIB);
    let mut repeated = new.clone();
    repeated.job_id = 4;

    let mut samples = vec![censored, old, new];
    near(fit(&samples).disk_bound, 21.5 * GIB as f64);
    samples.push(repeated);
    let profile = fit(&samples);
    near(profile.serial_ms, 0.0);
    near(profile.parallel_ms, 400.0);
    near(profile.disk_bound, 8.5 * GIB as f64);
    assert_eq!(profile.mem_floor, Some(8 * GIB + 1));
    assert_eq!(profile.samples, samples);
}

#[test]
fn memory_outliers_can_rebase_a_profile_without_cpu_measurements() {
    let observed = |id, memory| {
        let mut sample = success(id, 4);
        sample.working_set_peak = Some(memory * GIB);
        sample
    };
    let samples = [
        observed(1, 2),
        observed(2, 4),
        observed(3, 2),
        observed(4, 6),
        observed(5, 6),
    ];
    let profile = fit(&samples);
    let base = profile.mem_base.expect("memory base was fitted");
    let slope = profile.mem_per_job.expect("memory slope was fitted");
    near(Some(base + 4.0 * slope), 6.0 * GIB as f64);
}
