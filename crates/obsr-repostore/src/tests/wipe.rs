use std::{fs, slice};

use obsr_db::build::binaries::BinaryOrigin;
use obsr_db::build::history::{PackageHistoryRow, package_history};
use obsr_db::build::success_meta::{PgSuccessMeta, SuccessMetaRepository as _};
use obsr_filestore::VolumePath;
use obsr_model::types::{Attempt, Producer, Prpa};
use obsr_storage_client::v1::{
    GuardedWipePackage, GuardedWipeRequest, GuardedWipeResponse, MAX_WIPE_JSON_BYTES,
    MAX_WIPE_PACKAGES, ResultVersion, WipeRequest, WipeResponse,
};

use super::*;
use crate::importer::recovery;
use crate::wipe as wipe_service;
use crate::writer::WriterInFlight;

const BUILT_REQUIREMENTS: &[u8] = b"BuildRequires: demo\n";
const WORKER_META: &[u8] = b"0123456789abcdef0123456789abcdef  pkg\n";

#[tokio::test]
async fn guarded_wipe_applies_matching_results_only() -> anyhow::Result<()> {
    let fixture = built_fixture().await?;
    let before = fixture.generation().await?;
    let previous_history = history(&fixture).await?;
    let mut request = guarded_request(&fixture).await?;

    request.repository_id += 1;
    assert!(
        post_guarded_wipe(&fixture, &request)
            .await?
            .applied
            .is_empty()
    );
    assert_eq!(fixture.generation().await?, before);
    assert_catalog(&fixture, true).await?;
    assert_result_paths(&fixture, true)?;
    request.repository_id = fixture.target.repository_id;

    let mut stale = request.packages[0].clone();
    stale.last = None;
    let current = std::mem::replace(&mut request.packages[0], stale);
    let other = "pkg:unbuilt".parse()?;
    request.packages.push(GuardedWipePackage {
        name: other,
        last: None,
        success: None,
    });
    assert_eq!(
        post_guarded_wipe(&fixture, &request).await?.applied,
        slice::from_ref(&request.packages[1].name)
    );
    assert_eq!(fixture.generation().await?, before);
    assert_catalog(&fixture, true).await?;
    assert_result_paths(&fixture, true)?;

    request.packages.clear();
    request.packages.push(current);
    assert_eq!(
        post_guarded_wipe(&fixture, &request).await?.applied,
        slice::from_ref(&fixture.package)
    );
    let generation = fixture.generation().await?;
    assert!(generation > before);
    assert_wiped(&fixture, u64::try_from(generation)?, &previous_history).await?;
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn guarded_wipe_preserves_independently_replaced_binaries() -> anyhow::Result<()> {
    let fixture = built_fixture().await?;
    let request = guarded_request(&fixture).await?;
    let producer = Producer::from(fixture.package.clone());
    let pool = fixture.db().pool();
    let mut tx = pool.begin().await?;
    let mut files: Vec<_> = PgBinaries
        .list_package(&mut tx, &fixture.target, &producer)
        .await?
        .into_iter()
        .map(|row| row.file)
        .collect();
    assert!(!files.is_empty());
    let success = request.packages[0].success.expect("successful result");
    for file in &mut files {
        file.origin = BinaryOrigin::Job {
            id: success.job_id,
            attempt: Attempt::new(success.attempt.get() + 1),
        };
    }
    // Like a transfer, replace binary data without touching either metadata row.
    PgBinaries
        .replace_package_results(&mut tx, &fixture.target, &producer, &files, None)
        .await?;
    tx.commit().await?;
    let generation = fixture.generation().await?;

    assert!(
        post_guarded_wipe(&fixture, &request)
            .await?
            .applied
            .is_empty()
    );
    assert_eq!(fixture.generation().await?, generation);
    assert_eq!(guarded_request(&fixture).await?, request);
    let mut conn = pool.acquire().await?;
    let preserved: Vec<_> = PgBinaries
        .list_package(&mut conn, &fixture.target, &producer)
        .await?
        .into_iter()
        .map(|row| row.file)
        .collect();
    assert_eq!(preserved, files);
    let payload = fixture
        .download(&format!("{REPO_URL}/{PACKAGE}/payload.rpm"))
        .await;
    assert_eq!(payload.status(), StatusCode::OK);
    assert_eq!(bytes(payload).await, RPM_1);
    drop(conn);
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn guarded_wipe_replays_on_either_side_of_commit() -> anyhow::Result<()> {
    let fixture = built_fixture().await?;
    let request = guarded_request(&fixture).await?;
    let prpa: Prpa = REPO_URL.trim_start_matches("/v1/repo/").parse()?;
    let before = fixture.generation().await?;
    let previous_history = history(&fixture).await?;
    let state = &fixture.store.state;
    let target = &fixture.target;
    let intent =
        RepoLayout::tmp(target.repository_id, &target.arch)?.join(wipe_service::DIRECTORY)?;
    let intent = fixture.dir.path().join(intent.as_str());

    for commit in [false, true] {
        let tx = wipe_service::pending_guarded_wipe(state, target, &prpa, &request).await?;
        assert_catalog(&fixture, true).await?;
        assert_result_paths(&fixture, true)?;
        if commit {
            tx.commit().await?;
        } else {
            tx.rollback().await?;
        }
        state.mark_settled(target);
        importer::recover(state).await?;
        assert!(!intent.try_exists()?);
        let generation = fixture.generation().await?;
        if commit {
            assert!(generation > before);
            assert_wiped(&fixture, u64::try_from(generation)?, &previous_history).await?;
        } else {
            assert_eq!(generation, before);
            assert_catalog(&fixture, true).await?;
            assert_result_paths(&fixture, true)?;
        }
    }
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn wipe_removes_results_and_preserves_history_and_buildreqs() -> anyhow::Result<()> {
    let fixture = built_fixture().await?;
    let before = fixture.generation().await?;
    let history = history(&fixture).await?;
    assert_eq!(history.len(), 1, "the successful build has a history entry");
    assert_catalog(&fixture, true).await?;
    assert_result_paths(&fixture, true)?;

    let oversized = "x".repeat(MAX_WIPE_JSON_BYTES);
    for packages in [
        vec![PACKAGE; MAX_WIPE_PACKAGES + 1],
        vec![oversized.as_str()],
    ] {
        let response = post_wipe(&fixture, REPO_URL, SERVICE, &packages).await?;
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }
    assert_eq!(wipe(&fixture, &[]).await?, u64::try_from(before)?);
    assert_catalog(&fixture, true).await?;
    assert_result_paths(&fixture, true)?;

    let generation = wipe(&fixture, &[PACKAGE, PACKAGE]).await?;
    assert!(generation > u64::try_from(before)?);
    assert_wiped(&fixture, generation, &history).await?;

    assert_eq!(wipe(&fixture, &[PACKAGE]).await?, generation);
    assert_eq!(u64::try_from(fixture.generation().await?)?, generation);
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn wipe_recovers_on_either_side_of_the_postgres_commit() -> anyhow::Result<()> {
    let fixture = built_fixture().await?;
    let before = fixture.generation().await?;
    let previous_history = history(&fixture).await?;
    let intent = RepoLayout::tmp(fixture.target.repository_id, &fixture.target.arch)?
        .join("wipe")?
        .join("intent.json")?;
    let intent_path = fixture.dir.path().join(intent.as_str());

    // Intent durable, but PostgreSQL rolled back. Startup must preserve the published view.
    stage_intent(&fixture, &intent).await?;
    importer::recover(&fixture.store.state).await?;
    assert!(
        !intent_path.try_exists()?,
        "rolled-back intent was not retired",
    );
    assert_eq!(fixture.generation().await?, before);
    assert_catalog(&fixture, true).await?;
    assert_result_paths(&fixture, true)?;
    assert_full_solv(
        fixture.download(&format!("{REPO_URL}/_full.solv")).await,
        before,
        "1",
    )
    .await?;

    // PostgreSQL committed, but nothing was published to the volume. Discard the
    // in-memory marker: startup only has the durable intent and the catalog.
    stage_intent(&fixture, &intent).await?;
    let state = &fixture.store.state;
    {
        let _guard = state.import_lock(&fixture.target).lock_owned().await;
        let _view = state.view_lock(&fixture.target).write_owned().await;
        let _delta =
            wipe_service::commit(state, &fixture.target, slice::from_ref(&fixture.package)).await?;
        state.mark_settled(&fixture.target);
    }
    let generation = fixture.generation().await?;
    assert!(generation > before);
    assert_result_paths(&fixture, true)?;

    importer::recover(&fixture.store.state).await?;
    assert!(
        !intent_path.try_exists()?,
        "committed intent was not retired",
    );
    assert_wiped(&fixture, u64::try_from(generation)?, &previous_history).await?;
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn wipe_recovery_waits_for_an_in_flight_commit() -> anyhow::Result<()> {
    let fixture = built_fixture().await?;
    let state = &fixture.store.state;
    let target = &fixture.target;
    let before = fixture.generation().await?;
    let previous_history = history(&fixture).await?;
    let request = WipeRequest {
        packages: vec![fixture.package.clone()],
    };
    let id = target.repository_id;
    let arch = &target.arch;
    let on_disk = |path: &VolumePath| fixture.dir.path().join(path.as_str());
    let intent_dir = on_disk(&RepoLayout::tmp(id, arch)?.join(wipe_service::DIRECTORY)?);
    let package = RepoLayout::package(id, arch, &fixture.package)?.join("payload.rpm")?;
    let full = RepoLayout::full(id, arch)?.join(FULL_NAME)?;
    let solv = RepoLayout::full_solv(id, arch)?;
    let solv_url = format!("{REPO_URL}/_full.solv");
    assert_full_solv(fixture.download(&solv_url).await, before, "1").await?;
    let old_solv = fs::read(on_disk(&solv))?;

    // Roll back first so the same published result can then be wiped by a commit.
    for commit in [false, true] {
        let tx = wipe_service::pending_wipe(state, target, &request).await?;
        {
            let _import = state.import_lock(target).lock_owned().await;
            let error = recovery::repair_target(state, target)
                .await
                .expect_err("wipe writer is still in flight");
            assert!(
                error.downcast_ref::<WriterInFlight>().is_some(),
                "unexpected recovery error: {error:#}",
            );
        }
        importer::recover(state).await?;
        assert!(
            state.is_unsettled(target),
            "pending wipe was marked settled"
        );
        assert!(
            intent_dir.join("intent.json").try_exists()?,
            "pending wipe intent was retired",
        );
        assert_eq!(fixture.generation().await?, before);
        assert_catalog(&fixture, true).await?;
        assert_result_paths(&fixture, true)?;
        assert_eq!(fs::read(on_disk(&package))?, RPM_1);
        assert_eq!(fs::read(on_disk(&full))?, RPM_1);
        assert_eq!(fs::read(on_disk(&solv))?, old_solv);
        let response = fixture
            .download(&format!("{REPO_URL}/{PACKAGE}/payload.rpm"))
            .await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);

        if commit {
            tx.commit().await?;
        } else {
            tx.rollback().await?;
        }
        importer::recover(state).await?;
        assert!(
            !state.is_unsettled(target),
            "finished wipe is still unsettled"
        );
        assert!(
            !intent_dir.try_exists()?,
            "finished wipe intent was not retired"
        );
        let generation = fixture.generation().await?;
        if commit {
            assert!(generation > before);
            assert_wiped(&fixture, u64::try_from(generation)?, &previous_history).await?;
        } else {
            assert_eq!(generation, before);
            assert_catalog(&fixture, true).await?;
            assert_result_paths(&fixture, true)?;
            assert_full_solv(fixture.download(&solv_url).await, before, "1").await?;
        }
    }
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn wipe_rejects_nonlocal_targets_and_worker_requests() -> anyhow::Result<()> {
    let fixture = Fixture::start().await?;
    let lease = fixture.schedule().await?;
    let capability = capability(lease, 0, 0);
    let missing = format!("/v1/repo/{PROJECT}/missing/{ARCH}");
    let external = format!("/repos/main{REPO_URL}");
    for (base, token, status) in [
        (missing.as_str(), SERVICE, StatusCode::NOT_FOUND),
        (REMOTE_REPO_URL, SERVICE, StatusCode::MISDIRECTED_REQUEST),
        (REPO_URL, capability.as_str(), StatusCode::FORBIDDEN),
        (external.as_str(), SERVICE, StatusCode::NOT_FOUND),
    ] {
        let response = post_wipe(&fixture, base, token, &[PACKAGE]).await?;
        assert_eq!(response.status(), status, "POST {base}/_wipe");
    }
    fixture.close().await;
    Ok(())
}

async fn built_fixture() -> anyhow::Result<Fixture> {
    let fixture = Fixture::start().await?;
    let meta = large_meta(SRC, "wipe");
    for (outcome, uploads) in [
        (
            BuildOutcome::Succeeded,
            &[
                ("payload.rpm", RPM_1),
                ("meta", WORKER_META),
                ("logfile", FIRST_LOG),
            ][..],
        ),
        (
            BuildOutcome::Failed,
            &[("meta", WORKER_META), ("logfile", b"failed build\n")][..],
        ),
        (
            BuildOutcome::GenBuildReqs,
            &[
                ("_generated_buildreqs", BUILT_REQUIREMENTS),
                ("logfile", b"requirements\n"),
            ][..],
        ),
    ] {
        let lease = fixture.schedule_with_meta(&meta).await?;
        let files = fixture.stage(lease, uploads).await;
        assert_eq!(
            settlement(fixture.commit(lease, outcome, files).await).await,
            CommitResponse::Accepted,
        );
        assert!(importer::import_package(&fixture.store.state).await?);
    }
    Ok(fixture)
}

async fn history(fixture: &Fixture) -> anyhow::Result<Vec<PackageHistoryRow>> {
    let mut conn = fixture.db().pool().acquire().await?;
    Ok(package_history(&mut conn, &fixture.target, &fixture.package, 10).await?)
}

async fn post_wipe(
    fixture: &Fixture,
    base: &str,
    token: &str,
    packages: &[&str],
) -> anyhow::Result<Response> {
    let body = serde_json::to_vec(&serde_json::json!({ "packages": packages }))?;
    Ok(send(
        &fixture.app,
        Method::POST,
        &format!("{base}/_wipe"),
        token,
        &[("content-type", "application/json")],
        body,
    )
    .await)
}

async fn post_guarded_wipe(
    fixture: &Fixture,
    request: &GuardedWipeRequest,
) -> anyhow::Result<GuardedWipeResponse> {
    let response = send(
        &fixture.app,
        Method::POST,
        &format!("{REPO_URL}/_wipe-guarded"),
        SERVICE,
        &[("content-type", "application/json")],
        serde_json::to_vec(request)?,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    Ok(serde_json::from_slice(&bytes(response).await)?)
}

async fn guarded_request(fixture: &Fixture) -> anyhow::Result<GuardedWipeRequest> {
    let mut conn = fixture.db().pool().acquire().await?;
    let last = PgBuildMeta
        .get(&mut conn, &fixture.target, &fixture.package)
        .await?;
    let success = PgSuccessMeta
        .get_many(
            &mut conn,
            &fixture.target,
            slice::from_ref(&fixture.package),
        )
        .await?;
    Ok(GuardedWipeRequest {
        repository_id: fixture.target.repository_id,
        packages: vec![GuardedWipePackage {
            name: fixture.package.clone(),
            last: last.map(|row| ResultVersion {
                job_id: row.metadata.job_id,
                attempt: row.metadata.job_attempt,
            }),
            success: success.get(&fixture.package).map(|row| ResultVersion {
                job_id: row.metadata.job_id,
                attempt: row.metadata.job_attempt,
            }),
        }],
    })
}

async fn wipe(fixture: &Fixture, packages: &[&str]) -> anyhow::Result<u64> {
    let response = post_wipe(fixture, REPO_URL, SERVICE, packages).await?;
    assert_eq!(response.status(), StatusCode::OK, "wiping {packages:?}");
    let response: WipeResponse = serde_json::from_slice(&bytes(response).await)?;
    Ok(response.generation)
}

async fn stage_intent(fixture: &Fixture, path: &VolumePath) -> anyhow::Result<()> {
    let body = serde_json::to_vec(&serde_json::json!({ "packages": [PACKAGE] }))?;
    let mut writer = fixture.store.state.volume.writer().await?;
    writer.write_chunk(&body).await?;
    writer.commit_replace(path).await?;
    Ok(())
}

async fn assert_catalog(fixture: &Fixture, present: bool) -> anyhow::Result<()> {
    let mut conn = fixture.db().pool().acquire().await?;
    let target = &fixture.target;
    let package = &fixture.package;
    let binaries = PgBinaries
        .list_package(&mut conn, target, &Producer::from(package.clone()))
        .await?;
    assert_eq!(!binaries.is_empty(), present, "package binaries");
    let entries = PgBinaries.list_full(&mut conn, target).await?;
    assert_eq!(!entries.is_empty(), present, "selected binaries");
    let last = PgBuildMeta.get(&mut conn, target, package).await?;
    assert_eq!(last.is_some(), present, "last build metadata");
    let success = PgSuccessMeta
        .get_many(&mut conn, target, slice::from_ref(package))
        .await?;
    assert_eq!(
        success.contains_key(package),
        present,
        "successful build metadata",
    );
    Ok(())
}

fn assert_result_paths(fixture: &Fixture, present: bool) -> anyhow::Result<()> {
    let repo = fixture.target.repository_id;
    let arch = &fixture.target.arch;
    let package = &fixture.package;
    for path in [
        RepoLayout::package(repo, arch, package)?,
        RepoLayout::full(repo, arch)?.join(FULL_NAME)?,
        RepoLayout::success_log(repo, arch, package)?,
        RepoLayout::failure_log(repo, arch, package)?,
        RepoLayout::meta(repo, arch, package)?,
        RepoLayout::success_meta(repo, arch, package)?,
    ] {
        assert_eq!(
            fixture.dir.path().join(path.as_str()).try_exists()?,
            present,
            "volume path {}",
            path.as_str(),
        );
    }
    let requirements = RepoLayout::genbuildreqs(repo, arch, package)?;
    assert_eq!(
        fs::read(fixture.dir.path().join(requirements.as_str()))?,
        BUILT_REQUIREMENTS,
        "generated build requirements must survive a wipe",
    );
    Ok(())
}

async fn assert_wiped(
    fixture: &Fixture,
    generation: u64,
    previous_history: &[PackageHistoryRow],
) -> anyhow::Result<()> {
    assert_catalog(fixture, false).await?;
    assert_result_paths(fixture, false)?;
    assert_eq!(history(fixture).await?, previous_history);
    let postgres = fixture.generation().await?;
    assert_eq!(generation, u64::try_from(postgres)?);

    // Check the marker before the GET, which can itself repair an outdated cache.
    let marker = RepoLayout::full_generation(fixture.target.repository_id, &fixture.target.arch)?;
    assert_eq!(
        fs::read_to_string(fixture.dir.path().join(marker.as_str()))?.trim(),
        postgres.to_string(),
    );
    let response = fixture.download(&format!("{REPO_URL}/_full.solv")).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers()[OBSR_FULL_GENERATION],
        postgres.to_string()
    );
    let mut pool = Pool::new();
    let solv = pool.repo_from_solv("after-wipe", &bytes(response).await)?;
    assert!(
        pool.packages(solv).next().is_none(),
        "solver cache must not contain the wiped RPM",
    );
    Ok(())
}
