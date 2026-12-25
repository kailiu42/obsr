use std::fs;

use anyhow::ensure;
use futures_util::StreamExt as _;
use obsr_db::build::binaries::{BinaryFile, BinaryOrigin, BinaryPackage, FullEntry};
use obsr_model::types::Producer;
use obsr_storage_client::v1::ErrorBody;
use time::OffsetDateTime;

use super::*;

const FIRST_PACKAGE: &str = "alpha";
const FIRST_UPLOAD: &str = "alpha-1-1.noarch.rpm";
const FIRST_CANONICAL: &str = "alpha.rpm";
const SECOND_PACKAGE: &str = "alpha-sub";
const SECOND_UPLOAD: &str = "alpha-sub-2-1.noarch.rpm";
const SECOND_CANONICAL: &str = "alpha-sub.rpm";
const THIRD_PACKAGE: &str = "omega";
const THIRD_UPLOAD: &str = "omega-1-1.noarch.rpm";
const THIRD_CANONICAL: &str = "omega.rpm";
const BATCH_SIZE: usize = 64;
const NEWC_HEADER_BYTES: usize = 110;
const TRAILER: &str = "TRAILER!!!";

#[tokio::test]
async fn repository_cpio_preserves_requested_order_and_reports_missing_names() -> anyhow::Result<()>
{
    let fixture = Fixture::start().await?;
    seed_repository(&fixture).await?;

    let response = fixture
        .download(&format!(
            "{REPO_URL}/_repository?view=cpio&binary={SECOND_PACKAGE}&binary=missing\
             &binary={FIRST_PACKAGE}&binary={SECOND_PACKAGE}&module=foo&module=bar"
        ))
        .await;
    let archive = archive_bytes(response).await?;
    assert_eq!(
        newc_members(&archive)?,
        [
            (SECOND_CANONICAL, RPM_2),
            (FIRST_CANONICAL, RPM_1),
            (SECOND_CANONICAL, RPM_2),
            (".errors", b"missing: not available\n"),
        ]
    );

    let response = fixture
        .download(&format!("{REPO_URL}/_repository?view=cpio"))
        .await;
    let archive = archive_bytes(response).await?;
    assert_eq!(
        newc_members(&archive)?,
        [
            (FIRST_CANONICAL, RPM_1),
            (SECOND_CANONICAL, RPM_2),
            (THIRD_CANONICAL, RPM_1),
        ],
        "sort by header name: alpha precedes alpha-sub, but alpha.rpm follows alpha-sub.rpm"
    );

    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn package_cpio_filters_sorted_files_and_distinguishes_missing_targets() -> anyhow::Result<()>
{
    let fixture = Fixture::start().await?;
    let package_url = format!("{REPO_URL}/{PACKAGE}");
    let all_url = format!("{package_url}?view=cpio");
    let archive = archive_bytes(fixture.download(&all_url).await).await?;
    assert!(
        newc_members(&archive)?.is_empty(),
        "an existing package may have no results"
    );

    let lease = fixture.schedule().await?;
    let manifest = fixture
        .stage(
            lease,
            &[
                ("z-note.txt", b"note\n"),
                ("payload.rpm", RPM_1),
                ("a-stat.txt", b"stats\n"),
                ("_ccache.tar", b"cache"),
                ("meta", b"0123456789abcdef0123456789abcdef  pkg\n"),
                ("logfile", FIRST_LOG),
            ],
        )
        .await;
    assert_eq!(
        settlement(
            fixture
                .commit(lease, BuildOutcome::Succeeded, manifest)
                .await
        )
        .await,
        CommitResponse::Accepted
    );
    assert!(importer::import_package(&fixture.store.state).await?);

    let archive = archive_bytes(fixture.download(&all_url).await).await?;
    assert_eq!(
        newc_members(&archive)?,
        [
            ("a-stat.txt", b"stats\n".as_slice()),
            ("payload.rpm", RPM_1),
            ("z-note.txt", b"note\n")
        ]
    );
    let filtered_url = format!(
        "{all_url}&binary=z-note.txt&binary=missing.txt&binary=_ccache.tar\
         &binary=a-stat.txt&binary=a-stat.txt"
    );
    let archive = archive_bytes(fixture.download(&filtered_url).await).await?;
    assert_eq!(
        newc_members(&archive)?,
        [
            ("a-stat.txt", b"stats\n".as_slice()),
            ("z-note.txt", b"note\n")
        ]
    );

    // Send the response body directly into the existing newc upload reader.
    // A single RPM member is valid in both directions of the protocol.
    let archive = fixture
        .download(&format!("{all_url}&binary=payload.rpm"))
        .await;
    assert_archive_response(&archive);
    let upload = send(
        &fixture.app,
        Method::PUT,
        &format!("{REPO_URL}/_repository/roundtrip.cpio"),
        SERVICE,
        &[],
        archive.into_body(),
    )
    .await;
    assert_eq!(
        upload.status(),
        StatusCode::OK,
        "existing reader rejected the archive"
    );
    let response = fixture
        .download(&format!("{REPO_URL}/_repository/payload.rpm"))
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(bytes(response).await, RPM_1);

    let dir = producer_dir(&fixture, &Producer::from(fixture.package.clone()))?;
    fs::remove_file(dir.join("z-note.txt"))?;
    let archive = archive_bytes(fixture.download(&filtered_url).await).await?;
    assert_eq!(
        newc_members(&archive)?,
        [
            ("a-stat.txt", b"stats\n".as_slice()),
            (".errors", b"z-note.txt: not available\n")
        ]
    );

    for path in [
        package_url,
        format!("{REPO_URL}/_repository"),
        format!("{REPO_URL}/_repository?view=names"),
    ] {
        assert_error(
            fixture.download(&path).await,
            StatusCode::BAD_REQUEST,
            "unsupported_view",
        )
        .await?;
    }
    for path in [
        format!("{REPO_URL}/absent?view=cpio"),
        format!("/v1/repo/{PROJECT}/absent/{ARCH}/_repository?view=cpio"),
    ] {
        assert_error(
            fixture.download(&path).await,
            StatusCode::NOT_FOUND,
            "not_found",
        )
        .await?;
    }
    assert_error(
        fixture
            .download(&format!("{REMOTE_REPO_URL}/_repository?view=cpio"))
            .await,
        StatusCode::MISDIRECTED_REQUEST,
        "misdirected",
    )
    .await?;
    let response = fixture
        .download(&format!("{REPO_URL}/_full.solv?view=cpio"))
        .await;
    assert_full_solv(response, fixture.generation().await?, "1").await?;
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn repository_cpio_reopens_later_batches_and_keeps_the_first_batch_pinned()
-> anyhow::Result<()> {
    let fixture = Fixture::start().await?;
    let dir = seed_repository(&fixture).await?;
    let first = format!("&binary={FIRST_PACKAGE}").repeat(BATCH_SIZE + 1);
    let path = format!(
        "{REPO_URL}/_repository?view=cpio{first}&binary={SECOND_PACKAGE}&binary={THIRD_PACKAGE}"
    );
    let response = fixture.download(&path).await;
    assert_eq!(response.status(), StatusCode::OK);

    // The handler prepares the first batch before returning the response.
    // Change the volume before polling its body, without taking away pinned fds.
    {
        let _view = fixture
            .store
            .state
            .view_lock(&fixture.target)
            .try_write_owned()
            .context("a paused archive body must not hold the repository view lock")?;
        let replacement = dir.join("replacement");
        fs::write(&replacement, b"shorter")?;
        fs::rename(replacement, dir.join(FIRST_UPLOAD))?;
        fs::OpenOptions::new()
            .write(true)
            .open(dir.join(SECOND_UPLOAD))?
            .set_len(0)?;
    }

    let archive = archive_bytes(response).await?;
    let members = newc_members(&archive)?;
    let (first, later) = members
        .split_at_checked(BATCH_SIZE)
        .context("complete first batch")?;
    assert_eq!(first, [(FIRST_CANONICAL, RPM_1); BATCH_SIZE]);
    assert_eq!(
        later,
        [
            (THIRD_CANONICAL, RPM_1),
            (
                ".errors",
                b"alpha: not available\nalpha-sub: not available\n"
            ),
        ]
    );
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn package_cpio_streams_a_sparse_file_in_bounded_chunks() -> anyhow::Result<()> {
    const NAME: &str = "sparse.img";
    const SIZE: u64 = 64 * 1024 * 1024;
    const MAX_CHUNK: usize = 64 * 1024;

    let fixture = Fixture::start().await?;
    let lease = fixture.schedule().await?;
    let producer = Producer::from(fixture.package.clone());
    let dir = producer_dir(&fixture, &producer)?;
    fs::create_dir_all(&dir)?;
    fs::File::create(dir.join(NAME))?.set_len(SIZE)?;
    let binary = BinaryFile {
        filename: NAME.parse()?,
        kind: BinaryKind::Other,
        sha256: "3b6a07d0d404fab4e23b6d34bc6696a6a312dd92821332385e5af7c01c421351".parse()?,
        size: SIZE,
        mtime: OffsetDateTime::UNIX_EPOCH,
        origin: BinaryOrigin::Job {
            id: lease.job.id,
            attempt: lease.job.attempt,
        },
    };
    let mut tx = fixture.db().pool().begin().await?;
    PgBinaries
        .replace_package_results(&mut tx, &fixture.target, &producer, &[binary], None)
        .await?;
    tx.commit().await?;

    let response = fixture
        .download(&format!("{REPO_URL}/{PACKAGE}?view=cpio"))
        .await;
    assert_archive_response(&response);
    let mut stream = response.into_body().into_data_stream();
    let mut received = 0;
    while let Some(chunk) = stream.next().await {
        let len = chunk?.len();
        assert!(len <= MAX_CHUNK, "archive produced a {len}-byte chunk");
        received += u64::try_from(len)?;
    }
    let header_len = |name: &str| (NEWC_HEADER_BYTES + name.len() + 1).next_multiple_of(4);
    assert_eq!(
        received,
        SIZE + u64::try_from(header_len(NAME) + header_len(TRAILER))?
    );
    fixture.close().await;
    Ok(())
}

async fn seed_repository(fixture: &Fixture) -> anyhow::Result<PathBuf> {
    // Seed the selected headers and their producer files directly, so the
    // tests can vary package-name order independently of the RPM fixtures.
    let producer = Producer::Volatile;
    let dir = producer_dir(fixture, &producer)?;
    fs::create_dir_all(&dir)?;
    let entries = [
        (FIRST_PACKAGE, FIRST_UPLOAD, FIRST_CANONICAL, RPM_1),
        (SECOND_PACKAGE, SECOND_UPLOAD, SECOND_CANONICAL, RPM_2),
        (THIRD_PACKAGE, THIRD_UPLOAD, THIRD_CANONICAL, RPM_1),
    ];
    let mut files = Vec::with_capacity(entries.len());
    for (name, upload, _, data) in entries {
        fs::write(dir.join(upload), data)?;
        let manifest = file(upload, data);
        files.push(BinaryFile {
            filename: upload.parse()?,
            kind: BinaryKind::Package(Box::new(BinaryPackage {
                name: name.into(),
                epoch: 0,
                version: "1".into(),
                release: "1".into(),
                arch: "noarch".parse()?,
                hdrmd5: manifest.md5,
                deps: Default::default(),
            })),
            sha256: manifest.sha256,
            size: manifest.size,
            mtime: OffsetDateTime::UNIX_EPOCH,
            origin: BinaryOrigin::Upload,
        });
    }
    let mut tx = fixture.db().pool().begin().await?;
    let generation = PgBinaries
        .replace_package_results(&mut tx, &fixture.target, &producer, &files, None)
        .await?;
    let rows = PgBinaries
        .list_package(&mut tx, &fixture.target, &producer)
        .await?;
    let full = entries.map(|(_, upload, canonical, _)| {
        let binary = rows
            .iter()
            .find(|row| row.file.filename.as_str() == upload)
            .expect("each fixture upload was indexed");
        FullEntry {
            name: canonical.parse().expect("valid canonical filename"),
            binary_id: binary.id,
        }
    });
    PgBinaries
        .set_full_entries(&mut tx, &fixture.target, &full, generation)
        .await?;
    tx.commit().await?;
    Ok(dir)
}

fn producer_dir(fixture: &Fixture, producer: &Producer) -> anyhow::Result<PathBuf> {
    let target = &fixture.target;
    let path = RepoLayout::producer(target.repository_id, &target.arch, producer)?;
    Ok(fixture.dir.path().join(path.as_str()))
}

async fn assert_error(response: Response, status: StatusCode, code: &str) -> anyhow::Result<()> {
    assert_eq!(response.status(), status, "{code}");
    let body: ErrorBody = serde_json::from_slice(&bytes(response).await)?;
    assert_eq!(body.error, code);
    Ok(())
}

fn assert_archive_response(response: &Response) {
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers()[header::CONTENT_TYPE],
        "application/x-cpio"
    );
    assert!(!response.headers().contains_key(header::CONTENT_LENGTH));
}

async fn archive_bytes(response: Response) -> anyhow::Result<Bytes> {
    assert_archive_response(&response);
    Ok(to_bytes(response.into_body(), 2 * 1024 * 1024).await?)
}

fn newc_members(mut rest: &[u8]) -> anyhow::Result<Vec<(&str, &[u8])>> {
    let mut members = Vec::new();
    loop {
        let (header, after_header) = rest
            .split_at_checked(NEWC_HEADER_BYTES)
            .context("newc header")?;
        ensure!(header.starts_with(b"070701"), "unexpected newc magic");
        let hex = |field| -> anyhow::Result<usize> {
            Ok(usize::from_str_radix(std::str::from_utf8(field)?, 16)?)
        };
        let size = hex(&header[54..62])?;
        let name_len = hex(&header[94..102])?;
        let name = after_header.get(..name_len).context("newc member name")?;
        let name = std::str::from_utf8(name.strip_suffix(b"\0").context("terminated newc name")?)?;
        let data_offset = (NEWC_HEADER_BYTES + name_len).next_multiple_of(4) - NEWC_HEADER_BYTES;
        let after_name = after_header
            .get(data_offset..)
            .context("newc name padding")?;
        let data = after_name.get(..size).context("newc member data")?;
        rest = after_name
            .get(size.next_multiple_of(4)..)
            .context("newc data padding")?;
        if name == TRAILER {
            ensure!(
                data.is_empty() && rest.is_empty(),
                "unexpected bytes at newc trailer"
            );
            return Ok(members);
        }
        members.push((name, data));
    }
}
