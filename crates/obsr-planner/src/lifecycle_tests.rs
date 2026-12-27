use std::{io::Read as _, num::NonZeroU16};

use obsr_db::{
    build::{SchedulerEpoch, Target},
    testing::TestDb,
    yocto::{planning::TaskState, plans, projects},
};
use obsr_model::yocto::{LayerPath, YoctoRelease, YoctoRole, YoctoSchemaVersion};
use obsr_storage_client::cache::AttributionKind;
use obsr_yocto::{
    context::BitbakeInput,
    plan::{PlanLimits, parse_installed_graph},
};
use reqwest::{Method, StatusCode};
use ruzstd::{
    decoding::StreamingDecoder,
    encoding::{CompressionLevel, compress_to_vec},
};
use sqlx::{Connection as _, PgConnection};

use super::*;
use crate::{
    job::MountPlan,
    testing::{Api, POLL, Running, WAIT, executor_digest},
    transfer::EgressBootstrap,
};

async fn enqueue(pool: &PgPool) -> Result<i64> {
    let mut tx = pool.begin().await?;
    sqlx::query(
        "INSERT INTO storage_shards (kind, name, internal_url, external_url) VALUES
         ('src', 'src', 'https://src.invalid', 'https://src.invalid'),
         ('repo', 'repo', 'https://repo.invalid', 'https://repo.invalid')",
    )
    .execute(&mut *tx)
    .await?;
    let project: i64 = sqlx::query_scalar(
        "INSERT INTO projects (name, src_shard_id, repo_shard_id)
         SELECT 'Composition', s.id, r.id FROM storage_shards s, storage_shards r
         WHERE s.kind = 'src' AND r.kind = 'repo' RETURNING projects.id",
    )
    .fetch_one(&mut *tx)
    .await?;
    projects::install_role(&mut tx, project, YoctoRole::Composition).await?;
    let repository_id = sqlx::query_scalar(
        "INSERT INTO repositories (project_id, name) VALUES ($1, 'machine') RETURNING id",
    )
    .bind(project)
    .fetch_one(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO repository_architectures (repository_id, arch, position) VALUES ($1, 'x86_64', 0)",
    ).bind(repository_id).execute(&mut *tx).await?;
    let target = Target {
        repository_id,
        arch: "x86_64".parse()?,
    };
    let epoch = SchedulerEpoch {
        arch: target.arch.clone(),
        epoch: 1,
    };
    sqlx::query(
        "INSERT INTO leader_epochs (name, epoch, holder, acquired_at) VALUES ($1, 1, 'fixture', clock_timestamp())",
    ).bind(SchedulerEpoch::election_name(&target.arch)).execute(&mut *tx).await?;
    let context = tasks::store_context(
        &mut tx,
        &target,
        &"ab".repeat(32).parse()?,
        &json!({"fixture": true}),
    )
    .await?;
    let generation = plans::request(&mut tx, &target).await?;
    let task = plans::start_plan(
        &mut tx,
        &epoch,
        &target,
        generation,
        context,
        NonZeroU16::MIN.saturating_add(1),
    )
    .await?
    .context("expected new plan task")?;
    tx.commit().await?;
    Ok(task)
}

async fn claim(pool: &PgPool) -> Result<LeasedTask> {
    let mut tx = pool.begin().await?;
    let claim = tasks::claim(&mut tx, TaskKind::Plan, 1, Duration::from_secs(60))
        .await?
        .into_iter()
        .next()
        .context("expected a pending plan")?;
    tx.commit().await?;
    Ok(claim)
}

async fn assert_unlocked(conn: &mut PgConnection, id: i64) -> Result<()> {
    let mut tx = conn.begin().await?;
    sqlx::query("SELECT id FROM yocto_tasks WHERE id = $1 FOR UPDATE NOWAIT")
        .bind(id)
        .fetch_one(&mut *tx)
        .await
        .context("lease probe must release the task row before returning")?;
    tx.rollback().await?;
    Ok(())
}

#[tokio::test]
async fn recovery_and_completion_use_the_exact_live_database_lease() -> Result<()> {
    let fixture = TestDb::start().await;
    let pool = fixture.db().pool();
    let id = enqueue(pool).await?;
    let first = claim(pool).await?;
    assert_eq!(first.lease.task_id, id);
    // Reserve a separate session so the assertion cannot reuse live()'s connection.
    let mut lock_check = pool.acquire().await?;
    assert_eq!(live(pool, first.lease).await?.as_ref(), Some(&first));
    assert_unlocked(&mut lock_check, id).await?;

    let mut tx = pool.begin().await?;
    let extended = tasks::renew(&mut tx, first.lease, Duration::from_secs(90)).await?;
    tx.commit().await?;
    assert!(extended > first.lease_expires_at);

    // Simulate the clock passing the end of the first claim without a sleep.
    sqlx::query("UPDATE yocto_tasks SET lease_expires_at = clock_timestamp() WHERE id = $1")
        .bind(id)
        .execute(pool)
        .await?;
    assert!(live(pool, first.lease).await?.is_none());
    assert_unlocked(&mut lock_check, id).await?;
    drop(lock_check);
    let mut tx = pool.begin().await?;
    assert_eq!(tasks::reap_expired(&mut tx, 1).await?, 1);
    tx.commit().await?;
    let second = claim(pool).await?;
    assert_eq!(second.lease.task_id, id);
    assert_ne!(second.lease.lease_id, first.lease.lease_id);

    let digest = "cd".repeat(32).parse()?;
    let sigdata = hex::encode(Hasher::digest(b"fixture sigdata archive")).parse()?;
    let diff = hex::encode(Hasher::digest(b"fixture diff archive")).parse()?;
    let stats = plan_stats(
        second.context_id,
        Some(first.context_id),
        BTreeMap::from([("virtual/kernel".into(), "kernel".into())]),
        &sigdata,
        Some(&diff),
    );
    let result = Completion::Planned {
        blob_sha256: &digest,
        stats: &stats,
    };
    let stale = commit(pool, first.lease, result)
        .await
        .expect_err("stale attempt must be rejected");
    assert!(matches!(
        stale.downcast_ref::<TaskError>(),
        Some(TaskError::LeaseLost)
    ));
    assert!(
        tasks::output(&mut *pool.acquire().await?, id)
            .await?
            .is_none()
    );
    commit(pool, second.lease, result).await?;
    assert!(live(pool, second.lease).await?.is_none());
    assert_eq!(
        tasks::output(&mut *pool.acquire().await?, id).await?,
        Some(json!({"blob_sha256": digest, "stats": {
            "context_id": second.context_id,
            "previous_context_id": first.context_id,
            "target_overrides": {"virtual/kernel": "kernel"},
            "attribution": {"sigdata_sha256": sigdata, "diff_sha256": diff},
        }}))
    );

    let mut tx = pool.begin().await?;
    let generation = plans::request(&mut tx, &second.target).await?;
    let epoch = SchedulerEpoch {
        arch: second.target.arch.clone(),
        epoch: 1,
    };
    let cancelled_id = plans::start_plan(
        &mut tx,
        &epoch,
        &second.target,
        generation,
        second.context_id,
        NonZeroU16::MIN,
    )
    .await?
    .context("expected a fresh planning generation")?;
    tx.commit().await?;
    let cancelled = claim(pool).await?;
    assert_eq!(cancelled.lease.task_id, cancelled_id);
    sqlx::query("UPDATE yocto_tasks SET state = 'cancelled', lease_id = NULL, lease_expires_at = NULL WHERE id = $1")
        .bind(cancelled_id).execute(pool).await?;
    assert!(live(pool, cancelled.lease).await?.is_none());
    assert!(matches!(
        commit(pool, cancelled.lease, result)
            .await
            .expect_err("cancelled attempt cannot complete")
            .downcast_ref::<TaskError>(),
        Some(TaskError::LeaseLost)
    ));
    assert!(
        tasks::output(&mut *pool.acquire().await?, cancelled_id)
            .await?
            .is_none()
    );
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn completion_commits_when_renewal_tick_falls_during_a_row_lock() -> Result<()> {
    let fixture = TestDb::start().await;
    let pool = fixture.db().pool();
    let id = enqueue(pool).await?;
    let task = claim(pool).await?;
    let mut lock = pool.begin().await?;
    tasks::lock_lease(&mut lock, task.lease).await?;
    let outcome = json!({"code": "oom", "message": "oom"});
    let contender = finish_with_renewal(
        pool,
        task.lease,
        Duration::from_secs(60),
        Duration::from_millis(20),
        async { Ok(Some(Outcome::Failed(outcome.clone()))) },
    );
    let unlock = async {
        // Wait until the completion query is blocked on the held row, then
        // hold it across a renewal deadline. A renewal still running would
        // submit a second lock query before we release this transaction.
        let waiters = || {
            sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database()
               AND wait_event_type = 'Lock' AND query LIKE 'WITH locked AS MATERIALIZED%'",
            )
            .fetch_one(pool)
        };
        loop {
            if waiters().await? > 0 {
                break;
            }
            tokio::task::yield_now().await;
        }
        time::sleep(Duration::from_millis(60)).await;
        assert_eq!(
            waiters().await?,
            1,
            "renewal overlapped the terminal transaction"
        );
        lock.commit().await?;
        Ok(())
    };
    time::timeout(Duration::from_secs(5), async {
        tokio::try_join!(contender, unlock)
    })
    .await??;
    assert_eq!(
        tasks::output(&mut *pool.acquire().await?, id).await?,
        Some(outcome)
    );
    fixture.close().await;
    Ok(())
}

async fn seed_catalog(pool: &PgPool, api: &Api) -> Result<()> {
    sqlx::query(
        "INSERT INTO storage_shards (kind, name, internal_url, external_url) VALUES
         ('src', 'src', $1, $1), ('repo', 'repo', $1, $1)",
    )
    .bind(api.source_url())
    .execute(pool)
    .await?;
    sqlx::query(
        "INSERT INTO leader_epochs (name, epoch, holder, acquired_at)
         VALUES ($1, 1, 'fixture', clock_timestamp())",
    )
    .bind(SchedulerEpoch::election_name(&"x86_64".parse()?))
    .execute(pool)
    .await?;
    Ok(())
}

async fn project(
    tx: &mut sqlx::PgTransaction<'_>,
    name: &str,
    role: YoctoRole,
    domain: i64,
) -> Result<i64> {
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO projects (name, src_shard_id, repo_shard_id)
         SELECT $1, s.id, r.id FROM storage_shards s, storage_shards r
         WHERE s.kind = 'src' AND r.kind = 'repo' RETURNING projects.id",
    )
    .bind(name)
    .fetch_one(&mut **tx)
    .await?;
    projects::install_role(tx, id, role).await?;
    projects::set_domain(tx, id, Some(domain)).await?;
    Ok(id)
}

async fn domain(pool: &PgPool, name: &str) -> Result<(i64, BitbakeInput)> {
    let mut tx = pool.begin().await?;
    let domain = domains::create_domain(&mut tx, name, None).await?.id;
    let tool = format!("{name}:BitBake");
    project(&mut tx, &tool, YoctoRole::Bitbake, domain).await?;
    tx.commit().await?;
    Ok((
        domain,
        BitbakeInput {
            project: tool.parse()?,
            snapshot_id: 1,
            commit: "ab".repeat(20).parse()?,
            subdir: None,
        },
    ))
}

async fn target(pool: &PgPool, name: &str, domain: i64) -> Result<Target> {
    let mut tx = pool.begin().await?;
    let project = project(&mut tx, name, YoctoRole::Composition, domain).await?;
    let repository_id = sqlx::query_scalar(
        "INSERT INTO repositories (project_id, name) VALUES ($1, 'machine') RETURNING id",
    )
    .bind(project)
    .fetch_one(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO repository_architectures (repository_id, arch, position) VALUES ($1, 'x86_64', 0)",
    )
    .bind(repository_id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Target {
        repository_id,
        arch: "x86_64".parse()?,
    })
}

fn inputs(domain_id: i64, tool: BitbakeInput) -> ContextInputs {
    ContextInputs {
        schema_version: YoctoSchemaVersion::V1,
        domain_id,
        release: YoctoRelease::Scarthgap,
        executor_image: executor_digest(),
        bitbake: tool.clone(),
        core_project: None,
        core_snapshot: tool,
        layers: Vec::new(),
        machine: "qemux86-64".into(),
        distro: "poky".into(),
        local_conf: String::new(),
        targets: vec!["kernel".into()],
        revisions: BTreeMap::new(),
        config_rev: 1,
    }
}

fn epoch(target: &Target) -> SchedulerEpoch {
    SchedulerEpoch {
        arch: target.arch.clone(),
        epoch: 1,
    }
}

async fn enqueue_plan(
    pool: &PgPool,
    target: &Target,
    inputs: &ContextInputs,
) -> Result<(i64, i64)> {
    let mut tx = pool.begin().await?;
    let context = tasks::store_context(
        &mut tx,
        target,
        &inputs.digest()?,
        &serde_json::to_value(inputs)?,
    )
    .await?;
    let generation = plans::request(&mut tx, target).await?;
    let id = plans::start_plan(
        &mut tx,
        &epoch(target),
        target,
        generation,
        context,
        NonZeroU16::MIN.saturating_add(1),
    )
    .await?
    .context("expected pending plan")?;
    tx.commit().await?;
    Ok((id, context))
}

async fn online_task(pool: &PgPool, api: &Api) -> Result<(i64, i64)> {
    seed_catalog(pool, api).await?;
    let (domain_id, tool) = domain(pool, "Build").await?;
    let target = target(pool, "Composition", domain_id).await?;
    let input = inputs(domain_id, tool);
    let mut tx = pool.begin().await?;
    let context = tasks::store_context(
        &mut tx,
        &target,
        &input.digest()?,
        &serde_json::to_value(input)?,
    )
    .await?;
    let id = tasks::enqueue(
        &mut tx,
        TaskKind::Resolve,
        context,
        NonZeroU16::MIN.saturating_add(1),
    )
    .await?;
    tx.commit().await?;
    Ok((id, context))
}

async fn task_state(pool: &PgPool, id: i64) -> Result<String> {
    Ok(
        sqlx::query_scalar("SELECT state FROM yocto_tasks WHERE id = $1")
            .bind(id)
            .fetch_one(pool)
            .await?,
    )
}

async fn output_for(pool: &PgPool, id: i64) -> Result<Value> {
    time::timeout(WAIT, async {
        loop {
            if let Some(output) = tasks::output(&mut *pool.acquire().await?, id).await? {
                return Ok(output);
            }
            time::sleep(POLL).await;
        }
    })
    .await
    .with_context(|| format!("no receipt for task {id}"))?
}

async fn bootstrap(running: &Running, proxy_ticket: &str) -> Result<EgressBootstrap> {
    Ok(running
        .transfer(Method::GET, "egress", proxy_ticket)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?)
}

async fn assert_no_receipt(pool: &PgPool, task: i64) -> Result<()> {
    assert_eq!(task_state(pool, task).await?, "running");
    assert!(
        tasks::output(&mut *pool.acquire().await?, task)
            .await?
            .is_none()
    );
    Ok(())
}

#[tokio::test]
async fn fatal_claim_error_revokes_live_egress_before_returning() -> Result<()> {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    let api = Api::start().await?;
    let (task, context) = online_task(pool, &api).await?;
    let running = api.run(api.online_services(db.db()).await?).await?;
    let name = format!("obsr-plan-{task}-1");
    api.activated(&name).await?;
    bootstrap(&running, &api.ticket(&name, "proxy")?).await?;

    let mut tx = pool.begin().await?;
    // Only a Fetch claim fails. Renewal for the running Resolve remains valid.
    sqlx::query(
        "ALTER TABLE yocto_tasks ADD CONSTRAINT reject_fixture_fetch_claim
         CHECK (kind <> 'fetch' OR state <> 'running')",
    )
    .execute(&mut *tx)
    .await?;
    let pending = tasks::enqueue(&mut tx, TaskKind::Fetch, context, NonZeroU16::MIN).await?;
    tx.commit().await?;
    let error = running.wait().await.expect_err("claim must fail");
    assert!(format!("{error:#}").contains("reject_fixture_fetch_claim"));
    assert_eq!(api.revoked_sessions(), [1]);
    assert!(!api.has_job(&name));
    assert_eq!(task_state(pool, pending).await?, "pending");
    assert_no_receipt(pool, task).await?;
    db.close().await;
    Ok(())
}

#[tokio::test]
async fn transfer_server_failure_revokes_live_egress_before_returning() -> Result<()> {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    let api = Api::start().await?;
    let (task, _) = online_task(pool, &api).await?;
    let running = api.run(api.online_services(db.db()).await?).await?;
    let name = format!("obsr-plan-{task}-1");
    api.activated(&name).await?;
    bootstrap(&running, &api.ticket(&name, "proxy")?).await?;

    let error = running
        .fail_transfer()
        .await
        .expect_err("transfer server must fail");
    assert_eq!(error.to_string(), "injected transfer server failure");
    assert_eq!(api.revoked_sessions(), [1]);
    assert!(!api.has_job(&name));
    assert_no_receipt(pool, task).await?;
    db.close().await;
    Ok(())
}

#[tokio::test]
async fn restarted_sidecar_retries_with_fresh_egress_after_lease_expiry() -> Result<()> {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    let api = Api::start().await?;
    let (task, _) = online_task(pool, &api).await?;
    let running = api.run(api.online_services(db.db()).await?).await?;
    let first = format!("obsr-plan-{task}-1");
    api.activated(&first).await?;
    let old_ticket = api.ticket(&first, "proxy")?;
    let original = bootstrap(&running, &old_ticket).await?;
    let lease: i64 = sqlx::query_scalar("SELECT lease_id FROM yocto_tasks WHERE id = $1")
        .bind(task)
        .fetch_one(pool)
        .await?;

    assert_eq!(
        running
            .transfer(Method::GET, "egress", &old_ticket)
            .send()
            .await?
            .status(),
        StatusCode::GONE
    );
    api.deleted("jobs", &first).await?;
    assert_eq!(api.revoked_sessions(), [1]);
    assert_no_receipt(pool, task).await?;
    assert_eq!(
        running
            .transfer(Method::GET, "egress", &old_ticket)
            .send()
            .await?
            .status(),
        StatusCode::UNAUTHORIZED
    );

    // Advance the exact database lease through the normal expiry path.
    let mut tx = pool.begin().await?;
    sqlx::query("UPDATE yocto_tasks SET lease_expires_at = clock_timestamp() WHERE id = $1")
        .bind(task)
        .execute(&mut *tx)
        .await?;
    assert_eq!(tasks::reap_expired(&mut tx, 1).await?, 1);
    tx.commit().await?;
    let second = format!("obsr-plan-{task}-2");
    api.activated(&second).await?;
    let new_ticket = api.ticket(&second, "proxy")?;
    assert_ne!(new_ticket, old_ticket);
    assert_ne!(
        bootstrap(&running, &new_ticket).await?.token,
        original.token
    );
    let new_lease: i64 = sqlx::query_scalar("SELECT lease_id FROM yocto_tasks WHERE id = $1")
        .bind(task)
        .fetch_one(pool)
        .await?;
    assert_ne!(new_lease, lease);
    let output = json!({"schema_version": 1, "revisions": {"kernel": "ab".repeat(20)}});
    running
        .transfer(Method::PUT, "output", &api.ticket(&second, "send")?)
        .json(&output)
        .send()
        .await?
        .error_for_status()?;
    api.complete(&second);
    assert_eq!(output_for(pool, task).await?, output);
    assert_eq!(api.revoked_sessions(), [1, 2]);
    running.stop().await?;
    db.close().await;
    Ok(())
}

#[tokio::test]
async fn cancelled_lease_stops_the_job_without_a_receipt() -> Result<()> {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    let api = Api::start().await?;
    seed_catalog(pool, &api).await?;
    let (domain, tool) = domain(pool, "Build").await?;
    let target = target(pool, "Composition", domain).await?;
    let (id, _) = enqueue_plan(pool, &target, &inputs(domain, tool)).await?;

    let running = api.run(api.services(db.db()).await?).await?;
    let name = format!("obsr-plan-{id}-1");
    api.activated(&name).await?;
    let ticket = api.ticket(&name, "send")?;
    assert_eq!(
        running
            .transfer(Method::GET, "health", &ticket)
            .send()
            .await?
            .status(),
        StatusCode::NO_CONTENT
    );
    sqlx::query(
        "UPDATE yocto_tasks SET state = 'cancelled', lease_id = NULL, lease_expires_at = NULL
         WHERE id = $1 AND state = 'running'",
    )
    .bind(id)
    .execute(pool)
    .await?;
    api.deleted("jobs", &name).await?;
    assert_eq!(task_state(pool, id).await?, "cancelled");
    assert!(
        tasks::output(&mut *pool.acquire().await?, id)
            .await?
            .is_none()
    );
    assert_eq!(
        running
            .transfer(Method::GET, "health", &ticket)
            .send()
            .await?
            .status(),
        StatusCode::UNAUTHORIZED
    );
    running.stop().await?;
    db.close().await;
    Ok(())
}

#[tokio::test]
async fn adopted_job_with_bitbake_exit_one_is_retried() -> Result<()> {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    let api = Api::start().await?;
    seed_catalog(pool, &api).await?;
    let (domain, tool) = domain(pool, "Build").await?;
    let inputs = inputs(domain, tool);
    let target = target(pool, "Composition", domain).await?;
    let (id, _) = enqueue_plan(pool, &target, &inputs).await?;
    let leased = claim(pool).await?;
    let services = api.services(db.db()).await?;
    let identity = JobIdentity {
        task_id: id,
        attempt: leased.lease.attempt,
        lease_id: leased.lease.lease_id,
        domain_id: domain,
    };
    let prepared = context::prepare(&services, &leased, &inputs).await?;
    let tickets = Tickets::generate()?;
    pvc::ensure(&services.jobs, domain).await?;
    services
        .jobs
        .create(
            &identity,
            &prepared.mounts,
            &prepared.config_map,
            &tickets,
            None,
        )
        .await?;
    let name = identity.name();
    let prepare_status = json!({"name": "prepare", "state": {"terminated": {"exitCode": 0}}});
    api.pod_status(
        &name,
        json!({
            "phase": "Pending",
            "initContainerStatuses": [prepare_status]
        }),
    );

    let running = api.run(services).await?;
    time::timeout(WAIT, async {
        loop {
            let proxy = running
                .transfer(Method::GET, "health", &tickets.proxy)
                .send()
                .await?
                .status();
            let prepare = running
                .transfer(Method::GET, "health", &tickets.prepare)
                .send()
                .await?
                .status();
            if proxy == StatusCode::NO_CONTENT && prepare == StatusCode::UNAUTHORIZED {
                return Ok::<(), reqwest::Error>(());
            }
            time::sleep(POLL).await;
        }
    })
    .await
    .context(
        "live Job was not adopted with the original proxy ticket and revoked prepare ticket",
    )??;
    api.pod_status(
        &name,
        json!({
            "phase": "Failed",
            "initContainerStatuses": [
                prepare_status,
                {"name": "bitbake", "state": {"terminated": {"exitCode": 1, "reason": "Error"}}}
            ]
        }),
    );
    api.deleted("jobs", &name).await?;
    assert_eq!(task_state(pool, id).await?, "running");
    assert!(
        tasks::output(&mut *pool.acquire().await?, id)
            .await?
            .is_none()
    );

    // Retry is lease-driven. Move the database deadline instead of waiting
    // for the real lease duration, then wake the ordinary claim path.
    let mut tx = pool.begin().await?;
    sqlx::query("UPDATE yocto_tasks SET lease_expires_at = clock_timestamp() WHERE id = $1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    assert_eq!(tasks::reap_expired(&mut tx, 1).await?, 1);
    tx.commit().await?;
    let retry = format!("obsr-plan-{id}-2");
    api.activated(&retry).await?;
    assert_eq!(api.created_jobs(), [name, retry]);
    let new_lease: i64 = sqlx::query_scalar("SELECT lease_id FROM yocto_tasks WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await?;
    assert_ne!(new_lease, leased.lease.lease_id);
    running.stop().await?;
    db.close().await;
    Ok(())
}

#[tokio::test]
async fn startup_and_sweep_remove_orphans_and_only_retired_domain_pvcs() -> Result<()> {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    let api = Api::start().await?;
    let (retired, active) = {
        let mut conn = pool.acquire().await?;
        (
            domains::create_domain(&mut conn, "Retired", None).await?.id,
            domains::create_domain(&mut conn, "Active", None).await?.id,
        )
    };
    let services = api.services(db.db()).await?;
    pvc::ensure(&services.jobs, retired).await?;
    pvc::ensure(&services.jobs, active).await?;
    domains::delete(&mut *pool.acquire().await?, retired).await?;

    let plan = MountPlan {
        kind: TaskKind::Plan,
        layers: Vec::new(),
        bitbake_tree: "a".repeat(64),
        bitbake_subdir: String::new(),
        executor_image: services.jobs.config().executors[0].clone(),
        parse_cache: true,
    };
    let orphan = |task_id| JobIdentity {
        task_id,
        attempt: 1,
        lease_id: task_id,
        domain_id: retired,
    };
    let startup = orphan(101);
    let during_sweep = orphan(102);
    api.seed_job(services.jobs.template(startup, &plan, false)?, false);
    api.seed_job(services.jobs.template(during_sweep, &plan, false)?, true);
    let running = api.run(Arc::clone(&services)).await?;
    assert_eq!(api.deleted("jobs", &startup.name()).await?, 1);
    assert_eq!(api.deleted("jobs", &during_sweep.name()).await?, 2);
    api.deleted("persistentvolumeclaims", &pvc::name(retired))
        .await?;
    let remaining = pvc::list(&services.jobs).await?;
    assert_eq!(
        remaining
            .iter()
            .map(|claim| claim.domain_id)
            .collect::<Vec<_>>(),
        [active]
    );
    running.stop().await?;
    db.close().await;
    Ok(())
}

#[tokio::test]
async fn invalid_domain_and_executor_fail_without_creating_jobs() -> Result<()> {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    let api = Api::start().await?;
    seed_catalog(pool, &api).await?;
    let (domain, tool) = domain(pool, "Build").await?;
    let mismatch = target(pool, "Mismatch", domain).await?;
    let unsupported = target(pool, "Unsupported", domain).await?;
    let mut inputs = inputs(domain, tool);
    inputs.domain_id += 1;
    let (mismatch, _) = enqueue_plan(pool, &mismatch, &inputs).await?;
    inputs.domain_id = domain;
    inputs.executor_image = format!("sha256:{}", "e".repeat(64));
    let (unsupported, _) = enqueue_plan(pool, &unsupported, &inputs).await?;

    let running = api.run(api.services(db.db()).await?).await?;
    for (id, code) in [
        (mismatch, "domain_mismatch"),
        (unsupported, "unsupported_executor"),
    ] {
        assert_eq!(
            output_for(pool, id).await?,
            json!({"code": code, "message": code})
        );
        assert_eq!(task_state(pool, id).await?, "failed");
    }
    assert!(api.created_jobs().is_empty());
    running.stop().await?;
    db.close().await;
    Ok(())
}

#[tokio::test]
async fn repeated_fetch_reports_cached_scm_mirrors_without_creating_jobs() -> Result<()> {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    let api = Api::start().await?;
    seed_catalog(pool, &api).await?;
    let (domain, tool) = domain(pool, "Build").await?;
    let target = target(pool, "Composition", domain).await?;
    let (plan_task, context) = enqueue_plan(pool, &target, &inputs(domain, tool)).await?;

    let mirror: LayerPath = "git2_git.example.project.tar.gz".parse()?;
    let scm = json!({
        "filename": mirror,
        "source_uri": "git://git.example/project;branch=main",
        "revisions": [{"revision": "a".repeat(40), "branch": "main"}],
    });
    let archive_bytes = b"ordinary archive".as_slice();
    let ordinary = json!({
        "filename": "archive.tar",
        "source_uri": "https://cdn.example/archive.tar",
        "sha256": hex::encode(Hasher::digest(archive_bytes)),
    });
    let unit = |name: &str, pn: &str, download: &Value| {
        json!({
            "unit": name, "pn": pn, "kind": "recipe", "layer": "obsr:oe-core",
            "recipe_path": format!("meta/{pn}.bb"), "signature": "c".repeat(64),
            "downloads": [download],
        })
    };
    let plan = serde_json::to_vec(&json!({
        "schema_version": 1,
        "units": [
            unit("kernel:main", "kernel", &scm),
            unit("kernel-tools", "kernel-tools", &scm),
            unit("archive", "archive", &ordinary),
        ],
    }))?;
    let graph = parse_installed_graph(&plan, &PlanLimits::default())?;
    let objects = graph.output().download_objects()?;
    api.seed_cache(
        &CacheKey::planned_download(domain, &objects[&mirror])?,
        b"existing mirror".as_slice(),
    );
    api.seed_cache(
        &CacheKey::new(domain, CacheClass::Download, "archive.tar")?,
        archive_bytes,
    );
    let compressed = compress_to_vec(plan.as_slice(), CompressionLevel::Fastest);
    let digest: Sha256 = hex::encode(Hasher::digest(&compressed)).parse()?;
    api.seed_cache(
        &CacheKey::new(domain, CacheClass::Plan, &format!("{digest}.json.zst"))?,
        compressed,
    );
    let lease = claim(pool).await?.lease;
    let mut tx = pool.begin().await?;
    tasks::complete(
        &mut tx,
        lease,
        Completion::Planned {
            blob_sha256: &digest,
            stats: &json!({}),
        },
    )
    .await?;
    plans::ingest(
        &mut tx,
        &epoch(&target),
        &target,
        plan_task,
        Some(plans::PlanIndex {
            blob_sha256: &digest,
            units: &graph.output().units,
        }),
    )
    .await?;
    tx.commit().await?;

    let running = api.run(api.online_services(db.db()).await?).await?;
    let diagnostic = "SCM mirror object already exists but is requested again for this plan; it may lack required revisions and cannot be replaced";
    let mut previous = plan_task;
    for expected in [
        json!({"downloads": 0}),
        json!({
            "downloads": 0,
            "failures": {"kernel": diagnostic, "kernel-tools": diagnostic},
        }),
    ] {
        let mut tx = pool.begin().await?;
        let id = tasks::enqueue(&mut tx, TaskKind::Fetch, context, NonZeroU16::MIN).await?;
        tx.commit().await?;
        assert_eq!(output_for(pool, id).await?, expected);
        assert_eq!(
            tasks::latest_fetch(&mut *pool.acquire().await?, &target, context, previous).await?,
            Some((id, TaskState::Succeeded))
        );
        assert!(api.created_jobs().is_empty());
        previous = id;
    }
    running.stop().await?;
    db.close().await;
    Ok(())
}

async fn complete_plan(
    api: &Api,
    running: &Running,
    task: i64,
    plan: &[u8],
    diff_contents: Option<&[u8]>,
) -> Result<()> {
    let name = format!("obsr-plan-{task}-1");
    api.activated(&name).await?;
    let ticket = api.ticket(&name, "send")?;
    let work = tempfile::tempdir()?;
    let root = work.path().join("tmp/obsr-sigdata/kernel");
    std::fs::create_dir_all(&root)?;
    std::fs::write(root.join("do_build.sigdata"), b"fixture signature")?;
    if let Some(contents) = diff_contents {
        std::fs::write(root.join("do_build.diff"), contents)?;
    }
    let mut sigdata = Vec::new();
    let mut diff = Vec::new();
    let sizes = output::pack_attribution(work.path(), Default::default(), &mut sigdata, &mut diff)?;
    let mut files = vec![
        ("output", plan.to_vec()),
        (
            "targets",
            br#"{"schema_version":1,"targets":{"kernel":"kernel"}}"#.to_vec(),
        ),
        ("sigdata", sigdata),
    ];
    files.extend(sizes.diff.map(|_| ("diff", diff)));
    for (endpoint, bytes) in files {
        assert_eq!(
            running
                .transfer(Method::PUT, endpoint, &ticket)
                .body(bytes)
                .send()
                .await?
                .status(),
            StatusCode::NO_CONTENT,
            "uploading {endpoint}"
        );
    }
    api.complete(&name);
    Ok(())
}

#[tokio::test]
async fn distinct_diff_archives_for_one_plan_have_distinct_receipt_keys() -> Result<()> {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    let api = Api::start().await?;
    seed_catalog(pool, &api).await?;
    let (domain, tool) = domain(pool, "Build").await?;
    let target = target(pool, "Composition", domain).await?;
    let mut inputs = inputs(domain, tool);
    let (prior, prior_context) = enqueue_plan(pool, &target, &inputs).await?;
    let plan = serde_json::to_vec(&json!({
        "schema_version": 1,
        "units": [{
            "unit": "kernel",
            "pn": "kernel",
            "kind": "recipe",
            "layer": "obsr:oe-core",
            "recipe_path": "meta/recipes-kernel/kernel.bb",
            "signature": "c".repeat(64),
        }]
    }))?;
    let running = api.run(api.services(db.db()).await?).await?;
    complete_plan(&api, &running, prior, &plan, None).await?;
    let old_receipt = output_for(pool, prior).await?;
    let digest: Sha256 = old_receipt["blob_sha256"]
        .as_str()
        .context("missing prior plan digest")?
        .parse()?;
    assert!(old_receipt["stats"]["attribution"]["diff_sha256"].is_null());
    let graph = parse_installed_graph(&plan, &PlanLimits::default())?;
    let mut tx = pool.begin().await?;
    plans::ingest(
        &mut tx,
        &epoch(&target),
        &target,
        prior,
        Some(plans::PlanIndex {
            blob_sha256: &digest,
            units: &graph.output().units,
        }),
    )
    .await?;
    tx.commit().await?;

    let mut keys = Vec::new();
    for (config_rev, contents) in [
        (2, b"first diff\n".as_slice()),
        (3, b"second diff\n".as_slice()),
    ] {
        inputs.config_rev = config_rev;
        let (id, context_id) = enqueue_plan(pool, &target, &inputs).await?;
        complete_plan(&api, &running, id, &plan, Some(contents)).await?;
        let receipt = output_for(pool, id).await?;
        assert_eq!(receipt["blob_sha256"], json!(digest));
        assert_eq!(receipt["stats"]["context_id"], context_id);
        assert_eq!(receipt["stats"]["previous_context_id"], prior_context);
        let hash: Sha256 = receipt["stats"]["attribution"]["diff_sha256"]
            .as_str()
            .context("missing diff digest")?
            .parse()?;
        let key = CacheKey::attribution(domain, &digest, AttributionKind::Diff, &hash)?;
        let compressed = api
            .cached(&key)
            .context("receipt's diff key is missing from storage")?;
        assert_eq!(hash.as_str(), hex::encode(Hasher::digest(&compressed)));
        let mut archive = tar::Archive::new(StreamingDecoder::new(compressed.as_ref())?);
        let mut entries = archive.entries()?;
        let mut entry = entries.next().context("diff archive has no entries")??;
        assert_eq!(
            entry.path()?.as_ref(),
            std::path::Path::new("kernel/do_build.diff")
        );
        let mut text = Vec::new();
        entry.read_to_end(&mut text)?;
        assert_eq!(text, contents);
        assert!(entries.next().is_none());
        keys.push(key);
    }
    assert_ne!(keys[0], keys[1]);
    running.stop().await?;
    db.close().await;
    Ok(())
}

#[tokio::test]
async fn same_domain_waits_while_other_domain_runs_concurrently() -> Result<()> {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    let api = Api::start().await?;
    seed_catalog(pool, &api).await?;
    let (first_domain, first_tool) = domain(pool, "First").await?;
    let (other_domain, other_tool) = domain(pool, "Other").await?;
    let first = target(pool, "CompositionA", first_domain).await?;
    let queued = target(pool, "CompositionB", first_domain).await?;
    let other = target(pool, "CompositionC", other_domain).await?;
    let first_inputs = inputs(first_domain, first_tool);
    let (first, _) = enqueue_plan(pool, &first, &first_inputs).await?;
    let (queued, _) = enqueue_plan(pool, &queued, &first_inputs).await?;
    let (other, _) = enqueue_plan(pool, &other, &inputs(other_domain, other_tool)).await?;

    let running = api.run(api.services(db.db()).await?).await?;
    let first_job = format!("obsr-plan-{first}-1");
    let queued_job = format!("obsr-plan-{queued}-1");
    let other_job = format!("obsr-plan-{other}-1");
    api.activated(&first_job).await?;
    api.activated(&other_job).await?;
    assert_eq!(task_state(pool, queued).await?, "running");
    assert_eq!(api.created_jobs(), [first_job.clone(), other_job.clone()]);
    assert!(api.has_job(&first_job));

    // A completed Job without uploads yields no receipt but does release its
    // place in the domain queue after the Job is deleted.
    api.complete(&first_job);
    api.deleted("jobs", &first_job).await?;
    api.activated(&queued_job).await?;
    assert!(api.has_job(&other_job));
    assert!(!api.has_job(&first_job));
    running.stop().await?;
    assert!(api.has_job(&queued_job));
    assert!(api.has_job(&other_job));
    db.close().await;
    Ok(())
}
