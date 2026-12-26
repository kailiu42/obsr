use std::collections::BTreeMap;
use std::path::Path;
use std::{fs, io};

use obsr_db::build::binaries::{Binary, BinaryOrigin, FullBinary, FullChange, FullEntry};
use obsr_model::events::RepoScanV1;
use obsr_model::types::Producer;
use obsr_storage_client::v1::{
    ErrorBody, RepositoryChange, RepositoryUploadSet, RepositoryVersion,
};

use super::*;
use crate::repository::{interrupt_upload, pending_upload};

const PAYLOAD: &str = "payload.rpm";
const META: &str = "payload.meta";
const ISO: &str = "image.iso";
const META_BYTES: &[u8] = b"fixture metadata\n";
const ISO_BYTES: &[u8] = b"fixture image";
const ARCHIVE: &str = "batch.cpio";
const UPLOADS_URL: &str = "/v1/repo/Test:Core/standard/x86_64/_repository-uploads";
const NEWC_REGULAR_MODE: usize = 0o100644;
const ALPINE_BINSH: &[u8] =
    include_bytes!("../../obsr-solv/difftest/corpus/busybox-binsh-1.37.0-r24.apk");
const ALPINE_BUSYBOX: &[u8] =
    include_bytes!("../../obsr-solv/difftest/corpus/busybox-1.37.0-r24.apk");

#[tokio::test]
async fn put_rpm_selects_publishes_and_requests_a_scan() -> anyhow::Result<()> {
    let fixture = Fixture::start().await?;
    let generation = upload(&fixture, PAYLOAD, RPM_1).await?;
    assert_uploads(&fixture, &[(PAYLOAD, RPM_1)]).await?;
    assert_selected(&fixture, &Producer::Volatile, RPM_1).await?;
    assert_eq!(fs::read(producer_path(&fixture)?.join(PAYLOAD))?, RPM_1);
    assert_eq!(fs::read(full_path(&fixture)?)?, RPM_1);

    let response = fixture.download(&format!("{REPO_URL}/_full.solv")).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers()[OBSR_FULL_GENERATION],
        generation.to_string()
    );
    let mut pool = Pool::new();
    let solv = pool.repo_from_solv("uploaded", &bytes(response).await)?;
    let mut packages = pool.packages(solv);
    let rpm = pool
        .pkg(packages.next().context("uploaded RPM in solv")?)
        .context("valid package in published solv")?;
    assert_eq!(rpm.name(), RPM_NAME);
    assert!(
        rpm.data()
            .provides
            .iter()
            .any(|provide| provide.starts_with("obsr-fixture-virtual")),
        "the uploaded RPM's virtual provide is in the published solv"
    );
    assert!(
        packages.next().is_none(),
        "only the uploaded RPM is published"
    );
    assert_scans(&fixture, 1).await?;
    assert_eq!(fixture.generation().await?, generation);
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn alpine_upload_indexes_v2_artifact_and_rejects_non_packages() -> anyhow::Result<()> {
    let fixture = Fixture::start().await?;
    let filename = "busybox-binsh-1.37.0-r24.apk";
    upload(&fixture, "busybox-1.37.0-r24.apk", ALPINE_BUSYBOX).await?;
    let generation = upload(&fixture, filename, ALPINE_BINSH).await?;
    let mut conn = fixture.db().pool().acquire().await?;
    let entries = PgBinaries.list_full(&mut conn, &fixture.target).await?;
    assert_eq!(entries.len(), 2);
    let entry = &entries[0];
    assert_eq!(entry.name.as_str(), "busybox-binsh.apk");
    assert_eq!(entry.binary.file.filename.as_str(), filename);
    assert_eq!(entry.binary.package, Producer::Volatile);
    assert_eq!(entry.binary.file.origin, BinaryOrigin::Upload);
    assert_eq!(
        entry.binary.file.sha256.as_str(),
        "8ec24d6982d3c74bc27c45acb0fc89e402da5afcab51bb92afc6f2d2a30f5197"
    );
    drop(conn);
    for data in [b"ADB.".as_slice(), &ALPINE_BINSH[..12]] {
        let response = put(&fixture, "malformed.apk", data).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(fixture.generation().await?, generation);
    }
    let packages = |solv: &[u8]| -> anyhow::Result<BTreeMap<String, obsr_solv::BinaryInfo>> {
        let mut pool = Pool::new();
        pool.set_disttype(obsr_solv::DistType::Apk);
        let repo = pool.repo_from_solv("alpine", solv)?;
        pool.packages(repo)
            .map(|id| {
                let package = pool.pkg(id).context("indexed Alpine provider")?;
                assert_eq!(package.obs_producer(), None, "uploads have no OBS producer");
                Ok((package.name().to_owned(), package.data()))
            })
            .collect()
    };
    let url = format!("{REPO_URL}/_full.solv");
    let incremental = packages(&bytes(fixture.download(&url).await).await)?;
    assert_eq!(incremental["busybox"].arch, "x86_64");
    assert_eq!(incremental["busybox-binsh"].arch, "noarch");
    assert_eq!(
        incremental["busybox-binsh"].source.as_deref(),
        Some("busybox")
    );
    let path = RepoLayout::full_solv(fixture.target.repository_id, &fixture.target.arch)?;
    fixture.store.state.volume.remove_file(&path).await?;
    let response = fixture.download(&url).await;
    assert_eq!(
        response.headers()[OBSR_FULL_GENERATION],
        generation.to_string()
    );
    assert_eq!(incremental, packages(&bytes(response).await)?);
    assert_download(&fixture, filename, ALPINE_BINSH).await;
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn damaged_alpine_payloads_leave_raw_and_cpio_upload_catalog_unchanged() -> anyhow::Result<()>
{
    const NAME: &str = "busybox-binsh-1.37.0-r24.apk";
    // The fixture's two header members occupy bytes 0..1286. Its data gzip header
    // has no header CRC, so changing MTIME preserves gzip integrity but breaks datahash.
    const DATA_START: usize = 1286;
    let fixture = Fixture::start().await?;
    let generation = upload(&fixture, ARCHIVE, cpio(&[(NAME, ALPINE_BINSH)])).await?;
    let mut wrong_datahash = ALPINE_BINSH.to_vec();
    wrong_datahash[DATA_START + 4] ^= 1;
    let mut bad_crc = ALPINE_BINSH.to_vec();
    bad_crc[ALPINE_BINSH.len() - 8] ^= 1;
    let mut trailing = ALPINE_BINSH.to_vec();
    trailing.push(0);
    let mut extra_member = ALPINE_BINSH.to_vec();
    extra_member.extend_from_slice(&ALPINE_BINSH[DATA_START..]);

    for (damage, apk) in [
        ("missing data", &ALPINE_BINSH[..DATA_START]),
        ("wrong datahash", &wrong_datahash),
        ("corrupt gzip CRC", &bad_crc),
        ("truncated gzip", &ALPINE_BINSH[..ALPINE_BINSH.len() - 1]),
        ("trailing bytes", &trailing),
        ("extra data member", &extra_member),
    ] {
        let archive = cpio(&[(NAME, apk), (ISO, ISO_BYTES)]);
        for (upload_name, body) in [(NAME, apk), (ARCHIVE, archive.as_slice())] {
            let response = put(&fixture, upload_name, body.to_vec()).await;
            assert_eq!(
                response.status(),
                StatusCode::BAD_REQUEST,
                "{damage} in {upload_name}"
            );
            let body: ErrorBody = serde_json::from_slice(&bytes(response).await)?;
            assert_eq!(
                body.error, "invalid_package_data",
                "{damage} in {upload_name}"
            );
            assert_eq!(
                fixture.generation().await?,
                generation,
                "{damage} in {upload_name}"
            );
            assert_download(&fixture, NAME, ALPINE_BINSH).await;
            assert_download_missing(&fixture, ISO).await;
        }
    }
    assert_uploads(&fixture, &[(NAME, ALPINE_BINSH)]).await?;
    assert_scans(&fixture, 1).await?;
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn uploads_download_by_original_name_not_by_canonical_name() -> anyhow::Result<()> {
    const FIRST: &str = "obsr-repostore-fixture-1-1.noarch.rpm";
    const SECOND: &str = "obsr-repostore-fixture-2-1.noarch.rpm";

    let fixture = Fixture::start().await?;
    upload(&fixture, FIRST, RPM_1).await?;
    upload(&fixture, SECOND, RPM_2).await?;
    assert_uploads(&fixture, &[(FIRST, RPM_1), (SECOND, RPM_2)]).await?;
    assert_selected(&fixture, &Producer::Volatile, RPM_2).await?;

    for (name, rpm) in [(FIRST, RPM_1), (SECOND, RPM_2)] {
        let path = repository_path(name);
        let response = fixture.download(&path).await;
        assert_eq!(response.status(), StatusCode::OK, "GET {name}");
        assert_eq!(response.headers()[OBSR_BINARY_NAME], name);
        assert_eq!(
            response.headers()[header::ETAG],
            format!("\"{}\"", file(name, rpm).sha256.as_str()),
            "GET {name}"
        );
        assert_eq!(bytes(response).await, rpm, "GET {name}");

        let head = send(
            &fixture.app,
            Method::HEAD,
            &path,
            SERVICE,
            &[],
            Body::empty(),
        )
        .await;
        assert_eq!(head.status(), StatusCode::OK, "HEAD {name}");
        assert_eq!(head.headers()[OBSR_BINARY_NAME], name);
        assert_eq!(
            head.headers()[header::CONTENT_LENGTH],
            rpm.len().to_string(),
            "HEAD {name}"
        );
        assert!(
            bytes(head).await.is_empty(),
            "HEAD {name} must not send a body"
        );

        let partial = send(
            &fixture.app,
            Method::GET,
            &path,
            SERVICE,
            &[("range", "bytes=2-5")],
            Body::empty(),
        )
        .await;
        assert_eq!(
            partial.status(),
            StatusCode::PARTIAL_CONTENT,
            "GET range {name}"
        );
        assert_eq!(partial.headers()[OBSR_BINARY_NAME], name);
        assert_eq!(
            partial.headers()[header::CONTENT_RANGE],
            format!("bytes 2-5/{}", rpm.len()),
            "GET range {name}"
        );
        assert_eq!(bytes(partial).await, &rpm[2..=5], "GET range {name}");
    }
    let generation = fixture.generation().await?;
    assert_missing(delete(&fixture, RPM_NAME).await, RPM_NAME).await?;
    assert_eq!(fixture.generation().await?, generation);
    let alias = fixture.download(&repository_path(RPM_NAME)).await;
    assert_eq!(alias.status(), StatusCode::OK, "GET {RPM_NAME}");
    assert_eq!(alias.headers()[OBSR_BINARY_NAME], SECOND);
    assert_eq!(bytes(alias).await, RPM_2, "GET {RPM_NAME}");
    // `assert_selected` also verifies that the canonical name is not downloadable.
    assert_download_missing(&fixture, "missing.rpm").await;

    // The percent-encoded response header must carry the full uploaded filename.
    const ENCODED: &str = "r%C3%A9sultat%202.rpm";
    let generation = upload(&fixture, ENCODED, RPM_2).await?;
    let response = fixture.download(&repository_path(ENCODED)).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[OBSR_BINARY_NAME], ENCODED);
    assert_eq!(bytes(response).await, RPM_2);

    // An inconsistent selection must not make the package-name fallback
    // pick an arbitrary entry when more than one has the same package name.
    let full = selected(&fixture).await?;
    let [entry] = full.as_slice() else {
        panic!("expected one selected binary, got {full:?}");
    };
    let mut tx = fixture.db().pool().begin().await?;
    PgBinaries
        .update_full_entries(
            &mut tx,
            &fixture.target,
            &[FullChange::Select(FullEntry {
                name: format!("{RPM_NAME}.deb").parse()?,
                binary_id: entry.binary.id,
            })],
            generation,
        )
        .await?;
    tx.commit().await?;
    let response = fixture.download(&repository_path(RPM_NAME)).await;
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let error: ErrorBody = serde_json::from_slice(&bytes(response).await)?;
    assert_eq!(error.error, "download_failed");

    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn cpio_stores_all_members_but_selects_only_packages() -> anyhow::Result<()> {
    let fixture = Fixture::start().await?;
    let generation = upload(&fixture, ARCHIVE, bundle(RPM_1)).await?;
    assert_uploads(
        &fixture,
        &[(ISO, ISO_BYTES), (META, META_BYTES), (PAYLOAD, RPM_1)],
    )
    .await?;
    assert_selected(&fixture, &Producer::Volatile, RPM_1).await?;
    assert_full_solv(
        fixture.download(&format!("{REPO_URL}/_full.solv")).await,
        generation,
        "1",
    )
    .await?;
    for (name, data) in [(META, META_BYTES), (ISO, ISO_BYTES)] {
        assert_download(&fixture, name, data).await;
    }
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn replacing_an_upload_drops_old_meta_and_identical_put_is_a_noop() -> anyhow::Result<()> {
    let fixture = Fixture::start().await?;
    upload(&fixture, ARCHIVE, bundle(RPM_1)).await?;
    assert_selected(&fixture, &Producer::Volatile, RPM_1).await?;
    assert_scans(&fixture, 1).await?;
    let generation = upload(&fixture, PAYLOAD, RPM_2).await?;
    assert_selected(&fixture, &Producer::Volatile, RPM_2).await?;
    assert_uploads(&fixture, &[(ISO, ISO_BYTES), (PAYLOAD, RPM_2)]).await?;
    assert!(!producer_path(&fixture)?.join(META).try_exists()?);

    assert_noop(&fixture, generation, put(&fixture, PAYLOAD, RPM_2).await).await?;
    assert_scans(&fixture, 2).await?;
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn ignoreolder_skips_a_downgrade_but_accepts_an_upgrade() -> anyhow::Result<()> {
    let fixture = Fixture::start().await?;
    let generation = upload(&fixture, PAYLOAD, RPM_2).await?;

    let checked = format!("{PAYLOAD}?ignoreolder=1");
    assert_noop(&fixture, generation, put(&fixture, &checked, RPM_1).await).await?;
    assert_selected(&fixture, &Producer::Volatile, RPM_2).await?;
    assert_scans(&fixture, 1).await?;

    upload(&fixture, PAYLOAD, RPM_1).await?;
    assert_selected(&fixture, &Producer::Volatile, RPM_1).await?;
    upload(&fixture, &checked, RPM_2).await?;
    assert_selected(&fixture, &Producer::Volatile, RPM_2).await?;
    assert_scans(&fixture, 3).await?;
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn put_wipe_clears_uploads_before_ignoreolder_and_keeps_builds() -> anyhow::Result<()> {
    let fixture = Fixture::start().await?;
    fixture.commit_rpm(RPM_2, FIRST_LOG).await?;
    assert!(importer::import_package(&fixture.store.state).await?);
    upload(&fixture, ARCHIVE, bundle(RPM_2)).await?;

    upload(&fixture, &format!("{PAYLOAD}?wipe=1&ignoreolder=1"), RPM_1).await?;
    assert_uploads(&fixture, &[(PAYLOAD, RPM_1)]).await?;
    let built = Producer::Package(fixture.package.clone());
    assert_selected(&fixture, &built, RPM_2).await?;

    upload(&fixture, &format!("{ARCHIVE}?wipe=1"), cpio(&[])).await?;
    assert_uploads(&fixture, &[]).await?;
    assert_selected(&fixture, &built, RPM_2).await?;
    assert_scans(&fixture, 3).await?;
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn delete_removes_upload_and_companion_but_not_build_results() -> anyhow::Result<()> {
    let fixture = Fixture::start().await?;
    let generation = upload(&fixture, ARCHIVE, bundle(RPM_1)).await?;
    assert_missing(delete(&fixture, FULL_NAME).await, FULL_NAME).await?;
    assert_eq!(fixture.generation().await?, generation);

    let generation = assert_advanced(&fixture, generation, delete(&fixture, PAYLOAD).await).await?;
    assert_uploads(&fixture, &[(ISO, ISO_BYTES)]).await?;
    assert!(selected(&fixture).await?.is_empty());
    for name in [META, PAYLOAD] {
        assert!(!producer_path(&fixture)?.join(name).try_exists()?);
        assert_download_missing(&fixture, name).await;
    }
    assert!(!full_path(&fixture)?.try_exists()?);
    assert_missing(delete(&fixture, PAYLOAD).await, PAYLOAD).await?;
    assert_eq!(fixture.generation().await?, generation);
    assert_scans(&fixture, 2).await?;

    fixture.commit_rpm(RPM_2, FIRST_LOG).await?;
    assert!(importer::import_package(&fixture.store.state).await?);
    let generation = fixture.generation().await?;
    for name in [FULL_NAME, PAYLOAD] {
        assert_missing(delete(&fixture, name).await, name).await?;
    }
    assert_eq!(fixture.generation().await?, generation);
    assert_selected(&fixture, &Producer::Package(fixture.package.clone()), RPM_2).await?;
    assert_scans(&fixture, 2).await?;
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn a_build_outranks_an_upload_until_the_build_is_wiped() -> anyhow::Result<()> {
    let fixture = Fixture::start().await?;
    upload(&fixture, PAYLOAD, RPM_2).await?;
    assert_selected(&fixture, &Producer::Volatile, RPM_2).await?;

    fixture.commit_rpm(RPM_1, FIRST_LOG).await?;
    assert!(importer::import_package(&fixture.store.state).await?);
    assert_selected(&fixture, &Producer::Package(fixture.package.clone()), RPM_1).await?;
    assert_download(&fixture, PAYLOAD, RPM_2).await;

    let response = send(
        &fixture.app,
        Method::POST,
        &format!("{REPO_URL}/_wipe"),
        SERVICE,
        &[("content-type", "application/json")],
        serde_json::to_vec(&serde_json::json!({ "packages": [PACKAGE] }))?,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK, "wipe the built package");
    assert_selected(&fixture, &Producer::Volatile, RPM_2).await?;
    assert_full_solv(
        fixture.download(&format!("{REPO_URL}/_full.solv")).await,
        fixture.generation().await?,
        "2",
    )
    .await?;
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn invalid_uploads_leave_the_catalog_and_volume_untouched() -> anyhow::Result<()> {
    let fixture = Fixture::start().await?;
    let generation = upload(&fixture, PAYLOAD, RPM_1).await?;
    let before_full = selected(&fixture).await?;
    let before_volume = volume_contents(&fixture)?;
    let mut truncated = cpio(&[(PAYLOAD, RPM_2)]);
    truncated.truncate(truncated.len() - 20);
    for (name, body, detail) in [
        (
            "unsupported.txt",
            Body::from(RPM_2),
            Some("file name must end in .deb, .rpm, or .cpio"),
        ),
        (".hidden.rpm", Body::from(RPM_2), None),
        (
            "broken.rpm",
            Body::from(&RPM_2[..32]),
            Some("cannot parse package header: broken.rpm"),
        ),
        (
            ARCHIVE,
            Body::from(cpio(&[(PAYLOAD, RPM_2), (".hidden.iso", ISO_BYTES)])),
            Some("illegal file in cpio archive: .hidden.iso"),
        ),
        (ARCHIVE, Body::from(truncated), None),
    ] {
        let response = put(&fixture, &format!("{name}?wipe=1"), body).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{name}");
        if let Some(detail) = detail {
            let body: ErrorBody = serde_json::from_slice(&bytes(response).await)?;
            assert_eq!(body.message, detail);
        }
        assert_eq!(fixture.generation().await?, generation, "{name}");
        assert_eq!(selected(&fixture).await?, before_full, "{name}");
        assert_uploads(&fixture, &[(PAYLOAD, RPM_1)]).await?;
        assert_eq!(volume_contents(&fixture)?, before_volume, "{name}");
    }
    assert_scans(&fixture, 1).await?;
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn body_disconnect_discards_even_completed_archive_members() -> anyhow::Result<()> {
    let fixture = Fixture::start().await?;
    let generation = upload(&fixture, PAYLOAD, RPM_1).await?;
    let before_full = selected(&fixture).await?;
    let before_volume = volume_contents(&fixture)?;
    let mut archive = Vec::new();
    cpio_member(&mut archive, PAYLOAD, NEWC_REGULAR_MODE, RPM_2);
    let interrupted = Body::from_stream(futures_util::stream::iter([
        Ok(Bytes::from(archive)),
        Err(io::Error::new(
            io::ErrorKind::ConnectionReset,
            "test upload disconnected",
        )),
    ]));
    let response = put(&fixture, ARCHIVE, interrupted).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(fixture.generation().await?, generation);
    assert_eq!(selected(&fixture).await?, before_full);
    assert_uploads(&fixture, &[(PAYLOAD, RPM_1)]).await?;
    assert_eq!(volume_contents(&fixture)?, before_volume);
    assert_scans(&fixture, 1).await?;
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn upload_limit_applies_across_body_chunks() -> anyhow::Result<()> {
    let fixture = Fixture::start_with_max_object_bytes(u64::try_from(RPM_1.len())?).await?;
    let generation = fixture.generation().await?;
    let before_volume = volume_contents(&fixture)?;
    let oversized = Body::from_stream(futures_util::stream::iter([
        Ok::<_, io::Error>(Bytes::from_static(RPM_1)),
        Ok(Bytes::from_static(b"one chunk too many")),
    ]));
    let response = put(&fixture, PAYLOAD, oversized).await;
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(fixture.generation().await?, generation);
    assert_uploads(&fixture, &[]).await?;
    assert_eq!(volume_contents(&fixture)?, before_volume);
    assert_scans(&fixture, 0).await?;
    upload(&fixture, PAYLOAD, RPM_1).await?;
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn concurrent_uploads_and_import_preserve_every_result() -> anyhow::Result<()> {
    const OTHER: &str = "other.rpm";
    const LATER: &str = "later.rpm";

    let fixture = Fixture::start().await?;
    let generation = fixture.generation().await?;
    let (first, second) = tokio::join!(put(&fixture, PAYLOAD, RPM_1), put(&fixture, OTHER, RPM_2));
    let first = change(first).await?;
    let second = change(second).await?;
    assert!(first.changed && second.changed);
    let mut generations = [
        i64::try_from(first.generation)?,
        i64::try_from(second.generation)?,
    ];
    generations.sort_unstable();
    let [first, second] = generations;
    assert!(
        generation < first && first < second,
        "both uploads advance the generation"
    );
    assert_eq!(fixture.generation().await?, second);
    assert_uploads(&fixture, &[(OTHER, RPM_2), (PAYLOAD, RPM_1)]).await?;

    let lease = fixture.commit_rpm(RPM_1, FIRST_LOG).await?;
    let (upload, import) = tokio::join!(
        put(&fixture, LATER, RPM_2),
        importer::import_package(&fixture.store.state)
    );
    let upload = change(upload).await?;
    assert!(upload.changed);
    let upload_generation = i64::try_from(upload.generation)?;
    assert!(import?);
    assert_eq!(fixture.state(lease).await?, BuildJobState::Done);
    let final_generation = fixture.generation().await?;
    assert!((second + 1..=final_generation).contains(&upload_generation));
    assert_uploads(
        &fixture,
        &[(LATER, RPM_2), (OTHER, RPM_2), (PAYLOAD, RPM_1)],
    )
    .await?;
    assert_selected(&fixture, &Producer::Package(fixture.package.clone()), RPM_1).await?;
    assert_scans(&fixture, 3).await?;
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn conditional_puts_using_the_same_empty_version_have_one_winner() -> anyhow::Result<()> {
    const OTHER: &str = "other.rpm";

    let fixture = Fixture::start().await?;
    let empty = assert_upload_set(&fixture, &[]).await?;
    let generation = fixture.generation().await?;
    let (first, second) = tokio::join!(
        conditional(&fixture, Method::PUT, PAYLOAD, empty, RPM_1),
        conditional(&fixture, Method::PUT, OTHER, empty, RPM_2)
    );
    let (winner, loser, name, rpm) = if first.status() == StatusCode::OK {
        (first, second, PAYLOAD, RPM_1)
    } else {
        (second, first, OTHER, RPM_2)
    };
    let version = assert_upload_set(&fixture, &[(name, rpm)]).await?;
    assert_etag(&winner, version);
    assert_advanced(&fixture, generation, winner).await?;
    assert_stale(loser, version).await?;
    assert_uploads(&fixture, &[(name, rpm)]).await?;
    assert_selected(&fixture, &Producer::Volatile, rpm).await?;
    assert_scans(&fixture, 1).await?;
    assert_staging_empty(&fixture)?;
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn stale_writes_leave_files_indexes_generation_events_and_staging_untouched()
-> anyhow::Result<()> {
    let fixture = Fixture::start().await?;
    let empty = assert_upload_set(&fixture, &[]).await?;
    upload(&fixture, PAYLOAD, RPM_2).await?;
    let stale = assert_upload_set(&fixture, &[(PAYLOAD, RPM_2)]).await?;
    let generation = upload(&fixture, ARCHIVE, bundle(RPM_1)).await?;
    let expected = [(ISO, ISO_BYTES), (META, META_BYTES), (PAYLOAD, RPM_1)];
    let current = assert_upload_set(&fixture, &expected).await?;
    assert_full_solv(
        fixture.download(&format!("{REPO_URL}/_full.solv")).await,
        generation,
        "1",
    )
    .await?;
    let before = repository_state(&fixture).await?;

    for (name, tag, body) in [
        (PAYLOAD, empty, Body::from(RPM_2)),
        ("payload.rpm?wipe=1", stale, Body::from(RPM_2)),
        (
            "batch.cpio?wipe=1",
            stale,
            Body::from(cpio(&[(PAYLOAD, RPM_2), (META, b"different metadata")])),
        ),
    ] {
        assert_stale(
            conditional(&fixture, Method::PUT, name, tag, body).await,
            current,
        )
        .await?;
        assert_eq!(repository_state(&fixture).await?, before, "PUT {name}");
    }
    for name in [PAYLOAD, "missing.rpm"] {
        assert_stale(
            conditional(&fixture, Method::DELETE, name, stale, Body::empty()).await,
            current,
        )
        .await?;
        assert_eq!(repository_state(&fixture).await?, before, "DELETE {name}");
    }
    assert_upload_set(&fixture, &expected).await?;
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn legacy_and_conditional_writes_use_the_same_upload_version() -> anyhow::Result<()> {
    const MISSING: &str = "missing.rpm";

    let fixture = Fixture::start().await?;
    let original = [(ISO, ISO_BYTES), (META, META_BYTES), (PAYLOAD, RPM_1)];
    let before = fixture.generation().await?;
    // The legacy archive puts these filenames in reverse listing order.
    let legacy = put(&fixture, ARCHIVE, bundle(RPM_1)).await;
    let original_version = assert_upload_set(&fixture, &original).await?;
    assert_etag(&legacy, original_version);
    let generation = assert_advanced(&fixture, before, legacy).await?;
    let before_noop = repository_state(&fixture).await?;

    let noop = put(&fixture, ARCHIVE, bundle(RPM_1)).await;
    assert_etag(&noop, original_version);
    assert_noop(&fixture, generation, noop).await?;
    let noop = conditional(
        &fixture,
        Method::PUT,
        ARCHIVE,
        original_version,
        bundle(RPM_1),
    )
    .await;
    assert_etag(&noop, original_version);
    assert_noop(&fixture, generation, noop).await?;
    assert_missing(
        conditional(
            &fixture,
            Method::DELETE,
            MISSING,
            original_version,
            Body::empty(),
        )
        .await,
        MISSING,
    )
    .await?;
    assert_eq!(repository_state(&fixture).await?, before_noop);

    let checked = conditional(&fixture, Method::PUT, PAYLOAD, original_version, RPM_2).await;
    let updated = assert_upload_set(&fixture, &[(ISO, ISO_BYTES), (PAYLOAD, RPM_2)]).await?;
    assert_etag(&checked, updated);
    let generation = assert_advanced(&fixture, generation, checked).await?;

    let legacy = put(&fixture, ARCHIVE, bundle(RPM_1)).await;
    assert_etag(&legacy, original_version);
    let generation = assert_advanced(&fixture, generation, legacy).await?;
    assert_eq!(
        assert_upload_set(&fixture, &original).await?,
        original_version
    );
    assert_stale(
        conditional(&fixture, Method::DELETE, PAYLOAD, updated, Body::empty()).await,
        original_version,
    )
    .await?;

    let legacy = delete(&fixture, PAYLOAD).await;
    let remaining = assert_upload_set(&fixture, &[(ISO, ISO_BYTES)]).await?;
    assert_etag(&legacy, remaining);
    let generation = assert_advanced(&fixture, generation, legacy).await?;
    assert_stale(
        conditional(&fixture, Method::PUT, PAYLOAD, original_version, RPM_2).await,
        remaining,
    )
    .await?;

    let checked = conditional(&fixture, Method::DELETE, ISO, remaining, Body::empty()).await;
    assert_etag(&checked, RepositoryVersion::EMPTY);
    assert_advanced(&fixture, generation, checked).await?;
    assert_upload_set(&fixture, &[]).await?;
    assert_uploads(&fixture, &[]).await?;
    assert_scans(&fixture, 5).await?;
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn conditional_writes_require_one_strong_if_match() -> anyhow::Result<()> {
    let fixture = Fixture::start().await?;
    upload(&fixture, PAYLOAD, RPM_1).await?;
    let current = assert_upload_set(&fixture, &[(PAYLOAD, RPM_1)]).await?;
    let current = current.to_string();
    let uppercase = current.to_uppercase();
    let list = format!("{current}, \"0\"");
    let before = repository_state(&fixture).await?;
    let path = format!("{UPLOADS_URL}/{PAYLOAD}");

    for method in [Method::PUT, Method::DELETE] {
        let response = send(&fixture.app, method.clone(), &path, SERVICE, &[], RPM_2).await;
        assert_eq!(
            response.status(),
            StatusCode::PRECONDITION_REQUIRED,
            "{method}"
        );
        for headers in [
            &[("if-match", "")][..],
            &[("if-match", "*")],
            &[("if-match", "0")],
            &[("if-match", "\"1\"")],
            &[("if-match", "W/\"0\"")],
            &[("if-match", uppercase.as_str())],
            &[("if-match", list.as_str())],
            &[
                ("if-match", current.as_str()),
                ("if-match", current.as_str()),
            ],
        ] {
            let response = send(&fixture.app, method.clone(), &path, SERVICE, headers, RPM_2).await;
            assert_eq!(
                response.status(),
                StatusCode::BAD_REQUEST,
                "{method} {headers:?}"
            );
        }
    }
    assert_eq!(repository_state(&fixture).await?, before);
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn conditional_put_rechecks_the_version_after_receiving_its_body() -> anyhow::Result<()> {
    let fixture = Fixture::start().await?;
    let generation = upload(&fixture, ARCHIVE, bundle(RPM_1)).await?;
    let original = [(ISO, ISO_BYTES), (META, META_BYTES), (PAYLOAD, RPM_1)];
    let original_version = assert_upload_set(&fixture, &original).await?;

    let (started, body_polled) = tokio::sync::oneshot::channel();
    let (resume, finish_body) = tokio::sync::oneshot::channel();
    let body = Body::from_stream(futures_util::stream::once(async move {
        started.send(()).expect("test is waiting for the body");
        finish_body.await.map_err(io::Error::other)?;
        Ok::<_, io::Error>(Bytes::from(cpio(&[(PAYLOAD, RPM_1)])))
    }));
    let winner = async {
        body_polled
            .await
            .context("conditional PUT polled its body")?;
        // This request must be able to finish while the conditional body is paused.
        let response = put(&fixture, ARCHIVE, bundle(RPM_2)).await;
        resume
            .send(())
            .expect("conditional PUT is reading its body");
        Ok::<_, anyhow::Error>(response)
    };
    let (loser, winner) = timeout(VIEW_TIMEOUT, async {
        tokio::join!(
            conditional(
                &fixture,
                Method::PUT,
                "batch.cpio?wipe=1",
                original_version,
                body,
            ),
            winner
        )
    })
    .await
    .context("both uploads must finish")?;

    let expected = [(ISO, ISO_BYTES), (META, META_BYTES), (PAYLOAD, RPM_2)];
    let current = assert_upload_set(&fixture, &expected).await?;
    let winner = winner?;
    assert_etag(&winner, current);
    let generation = assert_advanced(&fixture, generation, winner).await?;
    assert_stale(loser, current).await?;
    assert_uploads(&fixture, &expected).await?;
    for (name, content) in expected {
        assert_eq!(fs::read(producer_path(&fixture)?.join(name))?, content);
    }
    assert_eq!(fs::read(full_path(&fixture)?)?, RPM_2);
    assert_full_solv(
        fixture.download(&format!("{REPO_URL}/_full.solv")).await,
        generation,
        "2",
    )
    .await?;
    assert_scans(&fixture, 2).await?;
    assert_staging_empty(&fixture)?;
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn replay_keeps_the_only_upload_view_until_the_writer_finishes() -> anyhow::Result<()> {
    let fixture = Fixture::start().await?;
    let state = &fixture.store.state;
    let target = &fixture.target;
    let journal = RepoLayout::tmp(target.repository_id, &target.arch)?.join("_repository")?;
    let dir = fixture.dir.path().join(journal.as_str());
    let volatile = producer_path(&fixture)?.join(PAYLOAD);
    let full = full_path(&fixture)?;

    // The first upload has no generation row to lock. Release the local
    // guards as on connection loss, but keep PostgreSQL's writer transaction.
    for commit in [true, false] {
        let before = fixture.generation().await?;
        let attempted = if commit { RPM_1 } else { RPM_2 };
        let writer = pending_upload(
            state,
            target,
            &prpa()?,
            PAYLOAD.parse()?,
            Body::from(attempted),
        )
        .await?;
        let error = importer::recovery::repair_target(state, target)
            .await
            .expect_err("writer is still active");
        assert!(error.is::<crate::writer::WriterInFlight>());
        importer::recover(state).await?;
        assert!(state.is_unsettled(target));
        assert!(dir.join("prepared.json").is_file());
        assert_eq!(fs::read(dir.join("view").join(PAYLOAD))?, attempted);
        assert_eq!(fixture.generation().await?, before);
        if commit {
            assert!(!volatile.try_exists()? && !full.try_exists()?);
            writer.commit().await?;
        } else {
            assert_eq!(fs::read(&volatile)?, RPM_1);
            assert_eq!(fs::read(&full)?, RPM_1);
            writer.rollback().await?;
        }
        importer::recover(state).await?;
        assert!(!state.is_unsettled(target));
        assert!(!dir.try_exists()?);
        let generation = fixture.generation().await?;
        assert_eq!(generation > before, commit);
        assert_eq!(fs::read(&volatile)?, RPM_1);
        assert_eq!(fs::read(&full)?, RPM_1);
        assert_uploads(&fixture, &[(PAYLOAD, RPM_1)]).await?;
        assert_selected(&fixture, &Producer::Volatile, RPM_1).await?;
        assert_full_solv(
            fixture.download(&format!("{REPO_URL}/_full.solv")).await,
            generation,
            "1",
        )
        .await?;
        assert_scans(&fixture, 1).await?;
    }
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn recovery_replays_only_the_committed_upload() -> anyhow::Result<()> {
    use importer::CrashPoint::{PackageExchanged, PgCommitted, Prepared};

    let fixture = Fixture::start().await?;
    let state = &fixture.store.state;
    let prpa = prpa()?;
    upload(&fixture, PAYLOAD, RPM_1).await?;
    let volatile = producer_path(&fixture)?.join(PAYLOAD);
    let full = full_path(&fixture)?;
    let journal =
        RepoLayout::tmp(fixture.target.repository_id, &fixture.target.arch)?.join("_repository")?;
    let journal = fixture.dir.path().join(journal.as_str());

    let mut previous = RPM_1;
    for (point, attempted, expected, version, scans) in [
        (Prepared, RPM_2, RPM_1, "1", 1),
        (PgCommitted, RPM_2, RPM_2, "2", 2),
        (PackageExchanged, RPM_1, RPM_1, "1", 3),
    ] {
        let before = fixture.generation().await?;
        interrupt_upload(
            state,
            &fixture.target,
            &prpa,
            PAYLOAD.parse()?,
            Body::from(attempted),
            point,
        )
        .await?;
        assert!(
            journal.join("prepared.json").is_file(),
            "intent must be durable"
        );
        let on_disk = if matches!(point, PackageExchanged) {
            expected
        } else {
            previous
        };
        assert_eq!(fs::read(&volatile)?, on_disk);
        assert_eq!(fs::read(&full)?, previous);
        let generation = fixture.generation().await?;
        if matches!(point, Prepared) {
            assert_eq!(generation, before);
        } else {
            assert!(
                generation > before,
                "committed upload advances generation before publication"
            );
        }
        assert_scans(&fixture, scans).await?;

        // On a fresh process the durable intent, not the memory fence, drives recovery.
        state.mark_settled(&fixture.target);
        importer::recover(state).await?;
        assert!(!journal.try_exists()?, "replayed intent must be retired");
        assert_eq!(fs::read(&volatile)?, expected);
        assert_eq!(fs::read(&full)?, expected);
        assert_uploads(&fixture, &[(PAYLOAD, expected)]).await?;
        assert_selected(&fixture, &Producer::Volatile, expected).await?;
        assert_full_solv(
            fixture.download(&format!("{REPO_URL}/_full.solv")).await,
            generation,
            version,
        )
        .await?;
        assert_eq!(fixture.generation().await?, generation);
        assert_scans(&fixture, scans).await?;
        previous = expected;
    }
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn read_binary_capability_can_download_volatile_by_uploaded_filename() -> anyhow::Result<()> {
    let fixture = Fixture::start().await?;
    upload(&fixture, PAYLOAD, RPM_1).await?;
    let token = capability(fixture.schedule().await?, 0, 0);
    let path = format!("/repos/main/v1/worker/repo/{PROJECT}/{REPO}/{ARCH}/_volatile/{PAYLOAD}");
    let response = send(
        &fixture.app,
        Method::GET,
        &path,
        token.as_str(),
        &[],
        Body::empty(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(bytes(response).await, RPM_1);
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn repository_writes_require_service_credentials() -> anyhow::Result<()> {
    let fixture = Fixture::start().await?;
    let generation = upload(&fixture, PAYLOAD, RPM_1).await?;
    let token = capability(fixture.schedule().await?, 0, 0);
    let path = repository_path(PAYLOAD);
    for method in [Method::PUT, Method::DELETE] {
        let denied = send(
            &fixture.app,
            method.clone(),
            &path,
            token.as_str(),
            &[],
            RPM_2,
        )
        .await;
        assert_eq!(denied.status(), StatusCode::FORBIDDEN, "{method}");
        let request = Request::builder()
            .method(method.clone())
            .uri(path.as_str())
            .body(Body::from(RPM_2))?;
        let denied = fixture.app.clone().oneshot(request).await?;
        assert_eq!(denied.status(), StatusCode::UNAUTHORIZED, "{method}");
    }
    assert_eq!(fixture.generation().await?, generation);
    assert_selected(&fixture, &Producer::Volatile, RPM_1).await?;
    assert_scans(&fixture, 1).await?;
    fixture.close().await;
    Ok(())
}

fn prpa() -> anyhow::Result<Prpa> {
    Ok(Prpa::new(PROJECT.parse()?, REPO.parse()?, ARCH.parse()?))
}

fn repository_path(name: &str) -> String {
    format!("{REPO_URL}/_repository/{name}")
}

async fn put(fixture: &Fixture, name: &str, body: impl Into<Body>) -> Response {
    send(
        &fixture.app,
        Method::PUT,
        &repository_path(name),
        SERVICE,
        &[],
        body,
    )
    .await
}

async fn upload(fixture: &Fixture, name: &str, body: impl Into<Body>) -> anyhow::Result<i64> {
    let before = fixture.generation().await?;
    assert_advanced(fixture, before, put(fixture, name, body).await).await
}

async fn delete(fixture: &Fixture, name: &str) -> Response {
    send(
        &fixture.app,
        Method::DELETE,
        &repository_path(name),
        SERVICE,
        &[],
        Body::empty(),
    )
    .await
}

async fn conditional(
    fixture: &Fixture,
    method: Method,
    name: &str,
    expected: RepositoryVersion,
    body: impl Into<Body>,
) -> Response {
    send(
        &fixture.app,
        method,
        &format!("{UPLOADS_URL}/{name}"),
        SERVICE,
        &[("if-match", &expected.to_string())],
        body,
    )
    .await
}

fn assert_etag(response: &Response, expected: RepositoryVersion) {
    assert_eq!(response.headers()[header::ETAG], expected.to_string());
}

async fn assert_stale(response: Response, current: RepositoryVersion) -> anyhow::Result<()> {
    let status = response.status();
    assert_eq!(status, StatusCode::PRECONDITION_FAILED);
    assert_etag(&response, current);
    let body: ErrorBody = serde_json::from_slice(&bytes(response).await)?;
    assert_eq!(body.error, "precondition_failed");
    Ok(())
}

async fn assert_upload_set(
    fixture: &Fixture,
    expected: &[(&str, &[u8])],
) -> anyhow::Result<RepositoryVersion> {
    let response = fixture.download(UPLOADS_URL).await;
    assert_eq!(response.status(), StatusCode::OK);
    let etag = response.headers()[header::ETAG].clone();
    let listed: RepositoryUploadSet = serde_json::from_slice(&bytes(response).await)?;
    assert_eq!(listed.files.len(), expected.len());
    let mut digest = Sha256::new();
    for (listed_file, &(name, data)) in listed.files.iter().zip(expected) {
        let expected_file = file(name, data);
        assert_eq!(listed_file.name.as_str(), name);
        assert_eq!(listed_file.sha256, expected_file.sha256, "{name}");
        assert_eq!(listed_file.size, expected_file.size, "{name}");
        digest.update(name.as_bytes());
        digest.update(b"\0");
        digest.update(expected_file.sha256.as_str().as_bytes());
    }
    let expected_tag = if expected.is_empty() {
        "\"0\"".to_owned()
    } else {
        format!("\"{}\"", hex::encode(digest.finalize()))
    };
    assert_eq!(etag, expected_tag);
    assert_eq!(listed.version.to_string(), expected_tag);
    Ok(listed.version)
}

#[derive(Debug, PartialEq, Eq)]
struct RepositoryState {
    generation: i64,
    uploads: Vec<Binary>,
    full: Vec<FullBinary>,
    events: Vec<(i64, String, i16, serde_json::Value)>,
    volume: BTreeMap<PathBuf, Option<[u8; 32]>>,
}

async fn repository_state(fixture: &Fixture) -> anyhow::Result<RepositoryState> {
    let generation = fixture.generation().await?;
    let mut conn = fixture.db().pool().acquire().await?;
    Ok(RepositoryState {
        generation,
        uploads: PgBinaries
            .list_package(&mut conn, &fixture.target, &Producer::Volatile)
            .await?,
        full: PgBinaries.list_full(&mut conn, &fixture.target).await?,
        events: sqlx::query_as("SELECT id, kind, version, payload FROM events ORDER BY id")
            .fetch_all(&mut *conn)
            .await?,
        volume: volume_contents(fixture)?,
    })
}

async fn change(response: Response) -> anyhow::Result<RepositoryChange> {
    let status = response.status();
    let body = bytes(response).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let body: serde_json::Value = serde_json::from_slice(&body)?;
    let change: RepositoryChange = serde::Deserialize::deserialize(&body)?;
    assert_eq!(
        body,
        serde_json::json!({ "generation": change.generation, "changed": change.changed })
    );
    Ok(change)
}

async fn assert_advanced(
    fixture: &Fixture,
    before: i64,
    response: Response,
) -> anyhow::Result<i64> {
    let response = change(response).await?;
    let generation = fixture.generation().await?;
    assert!(generation > before, "catalog generation must advance");
    assert_eq!(response.generation, u64::try_from(generation)?);
    assert!(response.changed, "mutated upload set must report a change");
    Ok(generation)
}

async fn assert_noop(fixture: &Fixture, generation: i64, response: Response) -> anyhow::Result<()> {
    let response = change(response).await?;
    assert_eq!(response.generation, u64::try_from(generation)?);
    assert!(
        !response.changed,
        "unchanged upload set must not report a change"
    );
    assert_eq!(fixture.generation().await?, generation);
    Ok(())
}

async fn assert_missing(response: Response, name: &str) -> anyhow::Result<()> {
    assert_eq!(response.status(), StatusCode::NOT_FOUND, "DELETE {name}");
    let body: ErrorBody = serde_json::from_slice(&bytes(response).await)?;
    assert_eq!(
        body.message,
        format!("{PROJECT}/{REPO}/{ARCH}/{name}: No such file or directory")
    );
    Ok(())
}

async fn assert_uploads(fixture: &Fixture, expected: &[(&str, &[u8])]) -> anyhow::Result<()> {
    let uploads = {
        let mut conn = fixture.db().pool().acquire().await?;
        PgBinaries
            .list_package(&mut conn, &fixture.target, &Producer::Volatile)
            .await?
    };
    let names: Vec<_> = uploads
        .iter()
        .map(|binary| binary.file.filename.as_str())
        .collect();
    let expected_names: Vec<_> = expected.iter().map(|(name, _)| *name).collect();
    assert_eq!(names, expected_names, "catalogued upload filenames");
    for (
        Binary {
            package,
            file: stored,
            ..
        },
        &(name, data),
    ) in uploads.iter().zip(expected)
    {
        assert_eq!(*package, Producer::Volatile, "{name}");
        assert_eq!(stored.origin, BinaryOrigin::Upload, "{name}");
        assert_eq!(stored.sha256, file(name, data).sha256, "{name}");
        if name.ends_with(".rpm") || name.ends_with(".apk") {
            assert!(matches!(stored.kind, BinaryKind::Package(_)), "{name}");
        } else {
            assert_eq!(stored.kind, BinaryKind::Other, "{name}");
        }
    }
    Ok(())
}

async fn selected(fixture: &Fixture) -> anyhow::Result<Vec<FullBinary>> {
    let mut conn = fixture.db().pool().acquire().await?;
    Ok(PgBinaries.list_full(&mut conn, &fixture.target).await?)
}

async fn assert_selected(fixture: &Fixture, producer: &Producer, rpm: &[u8]) -> anyhow::Result<()> {
    let full = selected(fixture).await?;
    let [selected] = full.as_slice() else {
        panic!("expected a single :full entry, got {full:?}");
    };
    assert_eq!(selected.name.as_str(), FULL_NAME);
    assert_eq!(&selected.binary.package, producer);
    assert_eq!(selected.binary.file.sha256, file(FULL_NAME, rpm).sha256);
    let listed_name = selected.listed_name().as_str();
    match producer {
        Producer::Volatile => {
            assert_eq!(listed_name, selected.binary.file.filename.as_str());
            if listed_name != FULL_NAME {
                assert_download_missing(fixture, FULL_NAME).await;
            }
        }
        Producer::Package(_) => assert_eq!(listed_name, FULL_NAME),
    }
    assert_download(fixture, listed_name, rpm).await;
    Ok(())
}

async fn assert_download(fixture: &Fixture, name: &str, data: &[u8]) {
    let response = fixture.download(&repository_path(name)).await;
    assert_eq!(response.status(), StatusCode::OK, "GET {name}");
    assert_eq!(bytes(response).await, data, "GET {name}");
}

async fn assert_download_missing(fixture: &Fixture, name: &str) {
    assert_eq!(
        fixture.download(&repository_path(name)).await.status(),
        StatusCode::NOT_FOUND,
        "GET {name}"
    );
}

async fn assert_scans(fixture: &Fixture, expected: usize) -> anyhow::Result<()> {
    let events: Vec<(i16, serde_json::Value)> =
        sqlx::query_as("SELECT version, payload FROM events WHERE kind = 'repo.scan'")
            .fetch_all(fixture.db().pool())
            .await?;
    assert_eq!(events.len(), expected, "repo.scan outbox rows: {events:?}");
    let payload = serde_json::to_value(RepoScanV1::new(prpa()?))?;
    for (version, recorded) in events {
        assert_eq!(u16::try_from(version)?, RepoScanV1::VERSION);
        assert_eq!(recorded, payload);
    }
    Ok(())
}

fn producer_path(fixture: &Fixture) -> anyhow::Result<PathBuf> {
    let path = RepoLayout::producer(
        fixture.target.repository_id,
        &fixture.target.arch,
        &Producer::Volatile,
    )?;
    Ok(fixture.dir.path().join(path.as_str()))
}

fn full_path(fixture: &Fixture) -> anyhow::Result<PathBuf> {
    let path =
        RepoLayout::full(fixture.target.repository_id, &fixture.target.arch)?.join(FULL_NAME)?;
    Ok(fixture.dir.path().join(path.as_str()))
}

fn assert_staging_empty(fixture: &Fixture) -> anyhow::Result<()> {
    let staging = fixture
        .dir
        .path()
        .join(RepoLayout::repository_staging()?.as_str());
    if staging.try_exists()? {
        assert!(
            fs::read_dir(&staging)?.next().is_none(),
            "upload staging leaked"
        );
    }
    Ok(())
}

fn volume_contents(fixture: &Fixture) -> anyhow::Result<BTreeMap<PathBuf, Option<[u8; 32]>>> {
    fn read_tree(
        root: &Path,
        dir: &Path,
        staging: &Path,
        contents: &mut BTreeMap<PathBuf, Option<[u8; 32]>>,
    ) -> anyhow::Result<()> {
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            if path == staging {
                continue;
            }
            let digest = if entry.file_type()?.is_dir() {
                read_tree(root, &path, staging, contents)?;
                None
            } else {
                Some(Sha256::digest(fs::read(&path)?).into())
            };
            contents.insert(path.strip_prefix(root)?.to_owned(), digest);
        }
        Ok(())
    }
    assert_staging_empty(fixture)?;
    let root = fixture.dir.path();
    let staging = root.join(RepoLayout::repository_staging()?.as_str());
    let mut contents = BTreeMap::new();
    read_tree(root, root, &staging, &mut contents)?;
    Ok(contents)
}

fn bundle(rpm: &[u8]) -> Vec<u8> {
    cpio(&[(PAYLOAD, rpm), (META, META_BYTES), (ISO, ISO_BYTES)])
}

fn cpio(members: &[(&str, &[u8])]) -> Vec<u8> {
    let mut archive = Vec::new();
    for &(name, bytes) in members {
        cpio_member(&mut archive, name, NEWC_REGULAR_MODE, bytes);
    }
    cpio_member(&mut archive, "TRAILER!!!", 0, b"");
    archive
}

fn cpio_member(archive: &mut Vec<u8>, name: &str, mode: usize, data: &[u8]) {
    use std::io::Write as _;

    archive.extend_from_slice(b"070701");
    for field in [
        0,
        mode,
        0,
        0,
        1,
        0,
        data.len(),
        0,
        0,
        0,
        0,
        name.len() + 1,
        0,
    ] {
        write!(archive, "{field:08x}").expect("write newc field");
    }
    archive.extend_from_slice(name.as_bytes());
    archive.push(0);
    archive.resize(archive.len().next_multiple_of(4), 0);
    archive.extend_from_slice(data);
    archive.resize(archive.len().next_multiple_of(4), 0);
}
