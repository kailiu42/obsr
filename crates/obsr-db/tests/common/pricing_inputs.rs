use std::num::NonZeroU32;

use obsr_db::build::BuildError;
use obsr_db::build::jobs::{
    BuildJobRepository, MatchCursor, NewBuildJob, PgBuildJobs, PricedCandidate,
};
use obsr_model::types::{ExecutionClass, GrantRecord, ResourceGrant, ResourceVector, SizingMode};
use serde_json::{Value, json};

use super::{Fixture, JOB_META_MD5, LEASE, SRCMD5, selector};

#[tokio::test]
async fn job_queue_does_not_require_the_legacy_constraints_column() {
    let fixture = Fixture::start().await;
    sqlx::query("ALTER TABLE build_jobs DROP COLUMN constraints")
        .execute(fixture.test.db().pool())
        .await
        .expect("drop the legacy column in the isolated fixture");

    let matching = fixture.schedule("matching", false).await;
    let priced = fixture.schedule("priced", false).await;
    let selector = selector("session");
    let claims = fixture
        .queue
        .claim_matching(
            &selector,
            1,
            LEASE,
            "worker",
            &mut MatchCursor::default(),
            |candidate| candidate.id == matching,
        )
        .await
        .expect("match a job without the legacy column");
    let [claim] = claims.as_slice() else {
        panic!("expected one matching claim, got {claims:?}");
    };
    assert_eq!(claim.item.lease.job.id, matching);

    let claim = fixture
        .queue
        .claim_priced(
            &selector,
            LEASE,
            "worker",
            &mut MatchCursor::default(),
            |page| {
                let [candidate] = page else {
                    panic!("expected one remaining candidate, got {page:?}");
                };
                assert_eq!(candidate.id, priced);
                Some((candidate.id, grant()))
            },
        )
        .await
        .expect("price a job without the legacy column")
        .expect("claim the priced job");
    assert_eq!(claim.item.lease.job.id, priced);
    fixture.close().await;
}

#[tokio::test]
async fn priced_candidate_contains_the_scheduled_recipe_metadata() {
    let fixture = Fixture::start().await;
    let package = "pkg:flavor".parse().expect("valid package name");
    let srcmd5 = SRCMD5.parse().expect("valid source checksum");
    let meta_md5 = JOB_META_MD5.parse().expect("valid job meta checksum");
    let mut tx = fixture.begin().await;
    let id = PgBuildJobs
        .create(
            &mut tx,
            &fixture.epoch,
            NewBuildJob {
                versrel: "3.5-9",
                recipe_type: Some("spec"),
                recipe_max_jobs: NonZeroU32::new(7),
                ..fixture.new_job(&package, &srcmd5, &meta_md5)
            },
        )
        .await
        .expect("schedule a job with pricing metadata");
    tx.commit().await.expect("commit scheduled job");

    inspect_candidates(&fixture, |page| {
        let [candidate] = page else {
            panic!("expected one candidate, got {page:?}");
        };
        assert_eq!(candidate.id, id);
        assert_eq!(candidate.package_name, package);
        assert_eq!(candidate.versrel, "3.5-9");
        assert_eq!(candidate.recipe_type.as_deref(), Some("spec"));
        assert_eq!(candidate.recipe_max_jobs, Some(7));
    })
    .await;
    fixture.close().await;
}

#[tokio::test]
async fn damaged_exact_profiles_fall_back_without_blocking_dispatch() {
    let fixture = Fixture::start().await;
    let pool = fixture.test.db().pool();
    let repo = fixture.target.repository_id;
    sqlx::query(
        "INSERT INTO repository_architectures (repository_id, arch, position)
         VALUES ($1, 'x86_64', 0), ($1, 'aarch64', 1)",
    )
    .bind(repo)
    .execute(pool)
    .await
    .expect("configure a second architecture for fallback");

    let preferred = samples(1);
    let mut malformed = samples(1);
    malformed
        .as_array_mut()
        .expect("sample array")
        .push(json!({"job_id": "not a number"}));
    for (package, damaged, race_cap, fallback) in [
        ("malformed:leaf", malformed, None, true),
        ("non-array:leaf", json!({"samples": []}), None, true),
        ("negative-cap:leaf", samples(1), Some(-1), false),
    ] {
        let id = fixture.schedule(package, false).await;
        sqlx::query(
            "INSERT INTO package_resource_profiles
                 (repository_id, arch, package_name, model_version, samples, race_cap)
             VALUES ($1, 'x86_64', $2, 1, $3, $4)",
        )
        .bind(repo)
        .bind(package)
        .bind(damaged)
        .bind(race_cap)
        .execute(pool)
        .await
        .expect("seed a damaged exact profile");
        if fallback {
            sqlx::query(
                "INSERT INTO package_resource_profiles
                     (repository_id, arch, package_name, model_version, samples)
                 VALUES ($1, 'aarch64', $2, 2, $3)",
            )
            .bind(repo)
            .bind(package)
            .bind(&preferred)
            .execute(pool)
            .await
            .expect("seed a valid sibling profile");
        }

        let assignment = fixture
            .queue
            .claim_priced(
                &selector("priced"),
                LEASE,
                "worker",
                &mut MatchCursor::default(),
                |page| {
                    let [candidate] = page else {
                        panic!("expected one candidate, got {page:?}");
                    };
                    assert_eq!(candidate.id, id);
                    assert!(candidate.profile.is_none(), "{package}");
                    assert_eq!(
                        candidate
                            .sibling_profile
                            .as_ref()
                            .map(|profile| profile.model_version),
                        fallback.then_some(2),
                        "{package}",
                    );
                    Some((id, grant()))
                },
            )
            .await
            .expect("damaged profile must not stop a claim")
            .expect("claim the candidate despite its damaged profile");
        assert_eq!(assignment.item.lease.job.id, id);
    }
    fixture.close().await;
}

#[tokio::test]
async fn sibling_profiles_use_current_targets_and_rank_samples_date_repository_then_arch() {
    let fixture = Fixture::start().await;
    let pool = fixture.test.db().pool();
    let target = fixture.target.repository_id;
    let package = "pkg:flavor";
    fixture.schedule(package, false).await;
    let repos: Vec<i64> = sqlx::query_scalar(
        "WITH inserted AS (
             INSERT INTO repositories (project_id, name)
             SELECT project.id, candidate.name FROM projects project
             CROSS JOIN (VALUES ('first'), ('second')) candidate(name) WHERE project.name = 'Test'
             RETURNING id
         ) SELECT id FROM inserted ORDER BY id",
    )
    .fetch_all(pool)
    .await
    .expect("create same-project sibling repositories");
    let [first, second]: [i64; 2] = repos.try_into().expect("two ordered repositories");
    let foreign: i64 = sqlx::query_scalar(
        "WITH project AS (
             INSERT INTO projects (name, src_shard_id, repo_shard_id)
             SELECT 'Foreign', src_shard_id, repo_shard_id FROM projects WHERE name = 'Test'
             RETURNING id
         ) INSERT INTO repositories (project_id, name)
           SELECT id, 'foreign' FROM project RETURNING id",
    )
    .fetch_one(pool)
    .await
    .expect("create a repository in a different project");
    sqlx::query(
        "INSERT INTO repository_architectures (repository_id, arch, position) VALUES
             ($1, 'aarch64', 0), ($1, 'i586', 1), ($1, 'i686', 2),
             ($1, 'armv7l', 3),
             ($2, 'aarch64', 0), ($2, 'i586', 1), ($2, 'x86_64', 2),
             ($3, 'aarch64', 0)",
    )
    .bind(first)
    .bind(second)
    .bind(foreign)
    .execute(pool)
    .await
    .expect("configure current repository architectures");

    for (repository, arch, name, version, count, age) in [
        (first, "aarch64", package, 1, 2, 2),
        (first, "i586", package, 2, 2, 2),
        (second, "aarch64", package, 9, 2, 2),
        (second, "i586", package, 3, 2, 1),
        (second, "x86_64", package, 4, 3, 3),
        (first, "i686", package, 5, 4, 0),
        (foreign, "aarch64", package, 6, 4, 0),
        (first, "aarch64", "pkg:other", 7, 4, 0),
    ] {
        sqlx::query(
            "INSERT INTO package_resource_profiles
                 (repository_id, arch, package_name, model_version, samples, updated_at)
             VALUES ($1, $2, $3, $4, $5,
                     '2000-01-01 00:00:00+00'::timestamptz - $6::integer * interval '1 day')",
        )
        .bind(repository)
        .bind(arch)
        .bind(name)
        .bind(version)
        .bind(samples(count))
        .bind(age)
        .execute(pool)
        .await
        .expect("seed ranked sibling candidate");
    }
    sqlx::query("DELETE FROM repository_architectures WHERE repository_id = $1 AND arch = 'i686'")
        .bind(first)
        .execute(pool)
        .await
        .expect("remove an architecture that still has a historical profile");
    sqlx::query(
        "INSERT INTO package_resource_profiles
             (repository_id, arch, package_name, model_version, samples)
         VALUES ($1, 'armv7l', $2, 10, '{}')",
    )
    .bind(first)
    .bind(package)
    .execute(pool)
    .await
    .expect("seed a non-array sibling that must not break ranking");

    for winner in [4, 3, 1, 2] {
        inspect_candidates(&fixture, |page| {
            let [candidate] = page else {
                panic!("expected one candidate, got {page:?}");
            };
            assert!(candidate.profile.is_none());
            assert_eq!(
                candidate
                    .sibling_profile
                    .as_ref()
                    .map(|profile| profile.model_version),
                Some(winner),
            );
        })
        .await;
        if winner != 2 {
            sqlx::query("DELETE FROM package_resource_profiles WHERE model_version = $1")
                .bind(winner)
                .execute(pool)
                .await
                .expect("expose the next ranking tie-break");
        }
    }
    sqlx::query(
        "INSERT INTO package_resource_profiles
             (repository_id, arch, package_name, model_version, samples)
         VALUES ($1, 'x86_64', $2, 8, $3)",
    )
    .bind(target)
    .bind(package)
    .bind(samples(1))
    .execute(pool)
    .await
    .expect("seed a valid exact profile for the same job");
    inspect_candidates(&fixture, |page| {
        let [candidate] = page else {
            panic!("expected one candidate, got {page:?}");
        };
        assert_eq!(
            candidate
                .profile
                .as_ref()
                .map(|profile| profile.model_version),
            Some(8),
        );
        assert!(
            candidate.sibling_profile.is_none(),
            "exact profile takes precedence"
        );
    })
    .await;
    fixture.close().await;
}

#[tokio::test]
async fn corrupt_resource_policy_aborts_pricing_without_assigning_the_job() {
    let fixture = Fixture::start().await;
    let id = fixture.schedule("corrupt-policy", false).await;
    let pool = fixture.test.db().pool();
    sqlx::query(
        "ALTER TABLE resource_policies DROP CONSTRAINT resource_policies_isolation_policy_check",
    )
    .execute(pool)
    .await
    .expect("allow corruption in this isolated database");
    sqlx::query(
        "WITH editor AS (INSERT INTO users (login) VALUES ('editor') RETURNING id)
         INSERT INTO resource_policies (project_id, isolation_policy, updated_by)
         SELECT repository.project_id, 'invalid', editor.id
         FROM repositories repository CROSS JOIN editor WHERE repository.id = $1",
    )
    .bind(fixture.target.repository_id)
    .execute(pool)
    .await
    .expect("seed an invalid project isolation policy");

    let result = fixture
        .queue
        .claim_priced(
            &selector("corrupt-policy"),
            LEASE,
            "worker",
            &mut MatchCursor::default(),
            |_| panic!("corrupt policy cannot be ignored or replaced by a default"),
        )
        .await;
    assert!(
        matches!(result, Err(BuildError::InvalidInput)),
        "{result:?}"
    );
    let persisted: (String, i32, Option<i64>) =
        sqlx::query_as("SELECT state, attempt, lease_id FROM build_jobs WHERE id = $1")
            .bind(id.get())
            .fetch_one(pool)
            .await
            .expect("read the job after failed pricing");
    assert_eq!(persisted, ("scheduled".into(), 0, None));
    fixture.close().await;
}

#[tokio::test]
async fn queue_stats_count_only_claimable_scheduled_jobs_and_take_the_largest_known_tail() {
    let fixture = Fixture::start().await;
    assert_stats(&fixture, 0, None).await;

    let active = fixture.schedule("active", false).await;
    assert_eq!(fixture.claim_one().await.item.lease.job.id, active);
    let null = fixture.schedule("unknown-tail", false).await;
    assert_stats(&fixture, 1, None).await;
    let exhausted = fixture.schedule("exhausted", false).await;
    let known = fixture.schedule("known-tail", false).await;
    let pool = fixture.test.db().pool();
    sqlx::query(
        "UPDATE build_jobs
         SET tail_seconds = CASE id WHEN $1 THEN 1000 WHEN $2 THEN 900 WHEN $3 THEN 30 ELSE 10 END,
             attempt = CASE WHEN id = $2 THEN max_attempts ELSE attempt END,
             arch = CASE WHEN id = $3 THEN 'aarch64' ELSE arch END",
    )
    .bind(active.get())
    .bind(exhausted.get())
    .bind(known.get())
    .execute(pool)
    .await
    .expect("set tails for active, exhausted, and claimable jobs across architectures");
    assert_stats(&fixture, 2, Some(30)).await;
    sqlx::query("UPDATE build_jobs SET tail_seconds = NULL WHERE id = $1")
        .bind(null.get())
        .execute(pool)
        .await
        .expect("clear one eligible job's estimate");
    assert_stats(&fixture, 2, Some(30)).await;
    fixture.close().await;
}

async fn inspect_candidates(fixture: &Fixture, mut inspect: impl FnMut(&[PricedCandidate]) + Send) {
    let mut visited = false;
    let claim = fixture
        .queue
        .claim_priced(
            &selector("inspect-pricing"),
            LEASE,
            "worker",
            &mut MatchCursor::default(),
            |page| {
                visited = true;
                inspect(page);
                None
            },
        )
        .await
        .expect("read candidate page for pricing");
    assert!(visited, "a scheduled job must reach the price callback");
    assert!(claim.is_none(), "inspection must not claim any jobs");
}

async fn assert_stats(fixture: &Fixture, scheduled: u64, max_tail: Option<u64>) {
    let mut conn = fixture.test.db().pool().acquire().await.expect("connect");
    let stats = PgBuildJobs
        .queue_stats(&mut conn)
        .await
        .expect("read queue stats");
    assert_eq!(
        (stats.scheduled_jobs, stats.max_tail_seconds),
        (scheduled, max_tail)
    );
}

fn samples(count: i64) -> Value {
    Value::Array(
        (1..=count)
            .map(|id| {
                json!({
                    "finished_at_micros": id,
                    "job_id": id,
                    "attempt": 1,
                    "recipe_type": "spec",
                    "execution_class": "kvm",
                    "outcome": "succeeded",
                })
            })
            .collect(),
    )
}

fn grant() -> GrantRecord {
    GrantRecord {
        attempt: 0,
        pool: "default".into(),
        mode: SizingMode::Enforce,
        actual: ResourceGrant {
            charged: ResourceVector {
                cpu_millis: 1_000,
                memory_bytes: 1 << 30,
                disk_bytes: 1 << 30,
            },
            jobs: 1,
            cpu_limit_millis: 1_000,
        },
        shadow: None,
        decision: None,
        recipe_type: "spec".into(),
        execution_class: ExecutionClass::Kvm,
    }
}
