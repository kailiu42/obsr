use std::time::Duration;

use md5::Md5 as Md5Hasher;
use obsr_backend::source::{FileDownload, PureDirectory, SourcePin, StoredTreePin};
use obsr_db::source::revisions::{PgSources, PseudoEntry, SourceRepository, TreeEntry};
use obsr_db::source::services::{self, Outcome, Receipt, RunSelector, RunState};
use obsr_db::tasks::PgTaskQueue;
use obsr_model::types::Md5;
use obsr_source::testing::WriteAudit;
use obsr_storage_client::routes::{
    SOURCE_DIFF_PURE_PATH, SOURCE_EXPAND_PURE_PATH, SOURCE_EXPANDED_BLOB_PATH,
};

use super::*;

fn assert_read_only_requests(shard: &TestSrcstore, required: &[&str]) {
    let requests = shard.requests();
    for (method, path) in &requests {
        let path = path.as_str();
        assert!(
            (*method == Method::GET && matches!(path, SOURCE_READ_PATH | SOURCE_TREE_MTIMES_PATH))
                || (*method == Method::POST
                    && matches!(
                        path,
                        SOURCE_EXPAND_PURE_PATH | SOURCE_EXPANDED_BLOB_PATH | SOURCE_DIFF_PURE_PATH
                    )),
            "unexpected request in a pure read: {method} {path}",
        );
    }
    for route in required {
        assert!(
            requests.iter().any(|(_, path)| path.as_str() == *route),
            "pure read did not use {route}",
        );
    }
}

async fn pure_listing(
    f: &Fixture,
    package: &SourcePackage,
    rev: &str,
    expand: bool,
) -> anyhow::Result<PureDirectory> {
    let options = ReadOptions {
        rev: Some(rev.parse()?),
        expand,
        ..ReadOptions::default()
    };
    Ok(f.service
        .list_files_pure(&package.project, &package.package, &options, &Gate::Allow)
        .await?)
}

async fn open_pinned(
    f: &Fixture,
    package: &SourcePackage,
    name: &str,
    pin: &SourcePin,
    md5: &Md5,
    range: Option<ByteRange>,
    access: &dyn ServiceAccess,
) -> Result<FileDownload, SourceServiceError> {
    f.service
        .open_file_pure(
            &package.project,
            &package.package,
            &name.parse().expect("valid fixture filename"),
            pin,
            md5,
            range,
            access,
        )
        .await
}

fn stored_pin(listing: &PureDirectory, package_id: i64) -> &SourcePin {
    let pin = listing
        .pin
        .as_ref()
        .expect("stored tree has a replay identity");
    let SourcePin::Stored(stored) = pin else {
        panic!("expected a stored tree pin");
    };
    assert_eq!(stored.package_id, package_id);
    if let Some(DirectorySource::Digest(digest)) = &listing.directory.srcmd5 {
        assert_eq!(&stored.srcmd5, digest);
    }
    pin
}

#[tokio::test]
async fn pure_stored_latest_and_numeric_listings_and_ranges() -> anyhow::Result<()> {
    let f = Fixture::start().await?;
    let pkg = address("Stored", "plain");
    f.project(&pkg.project, &ProjectMetaSpec::default()).await?;
    f.package(&pkg, &PackageMetaSpec::default()).await?;
    f.put(&pkg, "file.txt", EARLY, UploadTarget::Commit).await?;
    f.put(&pkg, "file.txt", LATE, UploadTarget::Commit).await?;
    let package_id = f.package_id(&pkg).await?;
    let audit = WriteAudit::install(f.db.db().pool(), [f.shard.volume_path()]).await;
    f.shard.clear_requests();
    let window = audit.begin().await;

    let latest = pure_listing(&f, &pkg, "latest", false).await?;
    let numeric = pure_listing(&f, &pkg, "1", false).await?;
    let latest_pin = stored_pin(&latest, package_id);
    let numeric_pin = stored_pin(&numeric, package_id);
    for (listing, rev, bytes) in [(&latest, "2", LATE), (&numeric, "1", EARLY)] {
        assert_eq!(listing.directory.rev, Some(revision(rev)));
        assert_eq!(
            listing.directory.name.as_deref(),
            Some(pkg.package.as_str())
        );
        let file = entry(&listing.directory, "file.txt");
        assert_eq!(file.size, Some(bytes.len() as u64));
        let expected_md5 = u128::from_be_bytes(Md5Hasher::digest(bytes).into());
        assert_eq!(
            file.md5.as_ref().expect("entry MD5").as_str(),
            format!("{expected_md5:032x}"),
        );
        assert!(file.mtime.is_some(), "stored listing includes a file mtime");
    }
    assert_ne!(digest(&latest.directory), digest(&numeric.directory));
    assert_requests(
        &f.shard,
        &[
            (Method::GET, SOURCE_TREE_MTIMES_PATH),
            (Method::GET, SOURCE_TREE_MTIMES_PATH),
        ],
    );

    f.shard.clear_requests();
    let old_md5 = entry(&numeric.directory, "file.txt").md5.as_ref().unwrap();
    let md5 = entry(&latest.directory, "file.txt").md5.as_ref().unwrap();
    let old = open_pinned(
        &f,
        &pkg,
        "file.txt",
        numeric_pin,
        old_md5,
        None,
        &Gate::Allow,
    )
    .await?;
    assert_eq!(collect(old.body).await, EARLY);
    let legacy = f
        .service
        .open_file(
            &pkg.project,
            &pkg.package,
            &"file.txt".parse()?,
            &ReadOptions::default(),
            None,
        )
        .await?;
    let full = open_pinned(&f, &pkg, "file.txt", latest_pin, md5, None, &Gate::Allow).await?;
    assert_eq!(&full.md5, md5);
    assert!(full.sha256.is_some());
    assert_eq!(full.sha256, legacy.sha256);
    assert_eq!(full.content_length, legacy.content_length);
    assert_eq!(full.content_range, None);
    assert_eq!(collect(full.body).await, LATE);
    assert_eq!(collect(legacy.body).await, LATE);
    let size = LATE.len() as u64;
    for (range, start, end) in [
        (ByteRange::Inclusive { start: 1, end: 5 }, 1, 5),
        (ByteRange::Suffix(4), size - 4, size - 1),
    ] {
        let file = open_pinned(
            &f,
            &pkg,
            "file.txt",
            latest_pin,
            md5,
            Some(range),
            &Gate::Allow,
        )
        .await?;
        assert_eq!(&file.md5, md5);
        assert_eq!(file.sha256, full.sha256);
        assert_eq!(file.size, size);
        assert_eq!(file.content_length, end - start + 1);
        assert_eq!(
            file.content_range,
            Some(ContentRange::Satisfied {
                start,
                end,
                complete_length: size
            }),
        );
        assert_eq!(
            collect(file.body).await,
            LATE[start as usize..=end as usize]
        );
    }
    let error = open_pinned(
        &f,
        &pkg,
        "file.txt",
        latest_pin,
        md5,
        Some(ByteRange::From(size)),
        &Gate::Allow,
    )
    .await
    .expect_err("an off-end range cannot yield bytes");
    assert_eq!(error.code, "range_not_satisfiable");
    assert_eq!(
        error.content_range(),
        Some(ContentRange::Unsatisfied {
            complete_length: size
        }),
    );
    assert_requests(&f.shard, &[const { (Method::GET, SOURCE_READ_PATH) }; 6]);

    f.shard.clear_requests();
    let mismatch = open_pinned(
        &f,
        &pkg,
        "file.txt",
        latest_pin,
        old_md5,
        None,
        &Gate::Allow,
    )
    .await
    .expect_err("an old file MD5 must not select bytes outside the pinned tree");
    assert_eq!(mismatch.kind, SourceErrorKind::NotFound);
    assert_eq!(mismatch.code, "unknown_file");
    let missing_tree = SourcePin::Stored(StoredTreePin {
        package_id,
        srcmd5: "00000000000000000000000000000000".parse()?,
    });
    let missing = open_pinned(&f, &pkg, "file.txt", &missing_tree, md5, None, &Gate::Allow)
        .await
        .expect_err("a missing tree must not fall back to head");
    assert_eq!(missing.kind, SourceErrorKind::NotFound);
    assert_eq!(missing.code, "unknown_revision");
    assert_requests(&f.shard, &[]);
    window.assert_no_writes().await;
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn stored_upload_pin_keeps_the_old_bytes_after_replacement() -> anyhow::Result<()> {
    let f = Fixture::start().await?;
    let pkg = address("Stored", "upload");
    f.project(&pkg.project, &ProjectMetaSpec::default()).await?;
    f.package(&pkg, &PackageMetaSpec::default()).await?;
    f.put(&pkg, "file.txt", EARLY, UploadTarget::Upload).await?;
    let id = f.package_id(&pkg).await?;
    let audit = WriteAudit::install(f.db.db().pool(), [f.shard.volume_path()]).await;
    f.shard.clear_requests();
    let window = audit.begin().await;
    let old = pure_listing(&f, &pkg, "upload", false).await?;
    let old_pin = stored_pin(&old, id);
    assert_eq!(old.directory.srcmd5, Some(DirectorySource::Upload));
    assert_requests(&f.shard, &[(Method::GET, SOURCE_TREE_MTIMES_PATH)]);
    window.assert_no_writes().await;

    f.put(&pkg, "file.txt", LATE, UploadTarget::Upload).await?;
    f.shard.clear_requests();
    let window = audit.begin().await;
    let current = pure_listing(&f, &pkg, "upload", false).await?;
    let current_pin = stored_pin(&current, id);
    assert_ne!(old_pin, current_pin);
    for (listing, pin, expected) in [(&old, old_pin, EARLY), (&current, current_pin, LATE)] {
        let md5 = entry(&listing.directory, "file.txt").md5.as_ref().unwrap();
        let file = open_pinned(&f, &pkg, "file.txt", pin, md5, None, &Gate::Allow).await?;
        assert_eq!(collect(file.body).await, expected);
    }
    assert_requests(
        &f.shard,
        &[
            (Method::GET, SOURCE_TREE_MTIMES_PATH),
            (Method::GET, SOURCE_READ_PATH),
            (Method::GET, SOURCE_READ_PATH),
        ],
    );
    window.assert_no_writes().await;
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn stored_pin_does_not_cross_a_deleted_package_identity() -> anyhow::Result<()> {
    let f = Fixture::start().await?;
    let pkg = address("Stored", "recreated");
    f.project(&pkg.project, &ProjectMetaSpec::default()).await?;
    f.package(&pkg, &PackageMetaSpec::default()).await?;
    f.put(&pkg, "file.txt", EARLY, UploadTarget::Commit).await?;
    let original_id = f.package_id(&pkg).await?;
    let audit = WriteAudit::install(f.db.db().pool(), [f.shard.volume_path()]).await;
    f.shard.clear_requests();
    let window = audit.begin().await;
    let original = pure_listing(&f, &pkg, "latest", false).await?;
    let original_pin = stored_pin(&original, original_id);
    let md5 = entry(&original.directory, "file.txt").md5.as_ref().unwrap();
    assert_requests(&f.shard, &[(Method::GET, SOURCE_TREE_MTIMES_PATH)]);
    window.assert_no_writes().await;

    f.service.delete_package(&pkg.project, &pkg.package).await?;
    f.shard.clear_requests();
    let window = audit.begin().await;
    let deleted = open_pinned(&f, &pkg, "file.txt", original_pin, md5, None, &Gate::Allow)
        .await
        .expect_err("a pin does not keep a deleted package readable");
    assert_eq!(deleted.kind, SourceErrorKind::NotFound);
    assert_requests(&f.shard, &[]);
    window.assert_no_writes().await;

    f.package(&pkg, &PackageMetaSpec::default()).await?;
    f.put(&pkg, "file.txt", EARLY, UploadTarget::Commit).await?;
    let replacement_id = f.package_id(&pkg).await?;
    assert_ne!(replacement_id, original_id);
    f.shard.clear_requests();
    let window = audit.begin().await;
    let replacement = pure_listing(&f, &pkg, "latest", false).await?;
    let replacement_pin = stored_pin(&replacement, replacement_id);
    assert_eq!(digest(&replacement.directory), digest(&original.directory));
    assert_eq!(
        entry(&replacement.directory, "file.txt").md5.as_ref(),
        Some(md5)
    );
    let stale = open_pinned(&f, &pkg, "file.txt", original_pin, md5, None, &Gate::Allow)
        .await
        .expect_err("matching source and file digests cannot rebind the old pin");
    assert_eq!(stale.kind, SourceErrorKind::Conflict);
    assert_eq!(stale.code, "expansion_changed");
    assert_requests(&f.shard, &[(Method::GET, SOURCE_TREE_MTIMES_PATH)]);

    f.shard.clear_requests();
    let file = open_pinned(
        &f,
        &pkg,
        "file.txt",
        replacement_pin,
        md5,
        None,
        &Gate::Allow,
    )
    .await?;
    assert_eq!(collect(file.body).await, EARLY);
    assert_requests(&f.shard, &[(Method::GET, SOURCE_READ_PATH)]);
    window.assert_no_writes().await;
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn stored_link_diagnostic_requires_current_target_access() -> anyhow::Result<()> {
    const BROKEN_LINK: &[u8] = br#"<link project="Private" package="target" missingok="true">
        <patches><apply name="missing.patch"/></patches>
    </link>"#;
    let f = Fixture::start().await?;
    let linked = address("Origin", "broken");
    let target = address("Private", "target");
    for pkg in [&linked, &target] {
        f.project(&pkg.project, &ProjectMetaSpec::default()).await?;
        f.package(pkg, &PackageMetaSpec::default()).await?;
    }
    f.put(&target, "file.txt", EARLY, UploadTarget::Commit)
        .await?;
    let name = "_link".parse()?;
    let commit = f
        .service
        .upload_file(
            &linked.project,
            &linked.package,
            upload(&name, UploadTarget::Commit, commit(&f.user)),
            body([BROKEN_LINK]),
        )
        .await?
        .directory
        .expect("broken link commit has a directory");
    let diagnostic = linkinfo(&commit)
        .xsrcmd5
        .as_ref()
        .expect("persisted diagnostic digest");
    let id = f.package_id(&linked).await?;
    let audit = WriteAudit::install(f.db.db().pool(), [f.shard.volume_path()]).await;
    f.shard.clear_requests();
    let window = audit.begin().await;
    let listing = pure_listing(&f, &linked, diagnostic.as_str(), false).await?;
    let pin = stored_pin(&listing, id);
    let md5 = entry(&listing.directory, "_linkerror")
        .md5
        .as_ref()
        .unwrap();
    let file = open_pinned(&f, &linked, "_linkerror", pin, md5, None, &Gate::Allow).await?;
    assert!(String::from_utf8(collect(file.body).await)?.contains("missing.patch"));
    assert_read_only_requests(&f.shard, &[SOURCE_EXPAND_PURE_PATH, SOURCE_READ_PATH]);

    f.shard.clear_requests();
    let denied = open_pinned(
        &f,
        &linked,
        "_linkerror",
        pin,
        md5,
        None,
        &Gate::DenyRead(&target),
    )
    .await
    .expect_err("the on-disk diagnostic does not bypass current target access");
    assert_eq!(denied.kind, SourceErrorKind::Forbidden);
    assert_requests(&f.shard, &[(Method::POST, SOURCE_EXPAND_PURE_PATH)]);
    window.assert_no_writes().await;
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn pure_service_source_is_stored_but_service_output_requires_an_expansion_pin()
-> anyhow::Result<()> {
    const PLAN: &[u8] = br#"<services><service name="set_version">
        <param name="version">3</param>
    </service></services>"#;
    const GENERATED: &str = "_service:set_version:example.spec";
    const OUTPUT: &[u8] = b"Version: 3\n";
    let f = Fixture::start().await?;
    let pkg = address("Stored", "serviced");
    f.project(&pkg.project, &ProjectMetaSpec::default()).await?;
    f.package(&pkg, &PackageMetaSpec::default()).await?;
    f.put(&pkg, "_service", PLAN, UploadTarget::Commit).await?;
    let id = f.package_id(&pkg).await?;
    let serviced = settle_service(&f, &pkg, id, GENERATED, OUTPUT).await?;
    let audit = WriteAudit::install(f.db.db().pool(), [f.shard.volume_path()]).await;
    f.shard.clear_requests();
    let window = audit.begin().await;

    let raw = pure_listing(&f, &pkg, "latest", false).await?;
    let pin = stored_pin(&raw, id);
    let md5 = entry(&raw.directory, "_service").md5.as_ref().unwrap();
    let file = open_pinned(&f, &pkg, "_service", pin, md5, None, &Gate::Allow).await?;
    assert_eq!(collect(file.body).await, PLAN);
    assert_read_only_requests(&f.shard, &[SOURCE_EXPAND_PURE_PATH, SOURCE_READ_PATH]);

    f.shard.clear_requests();
    let expanded = pure_listing(&f, &pkg, "latest", true).await?;
    let direct = pure_listing(&f, &pkg, serviced.as_str(), false).await?;
    for listing in [&expanded, &direct] {
        assert_eq!(digest(&listing.directory), &serviced);
        let pin = listing
            .pin
            .as_ref()
            .expect("service result must be replayable");
        let SourcePin::Expanded(expansion) = pin else {
            panic!("service output must not have a stored pin");
        };
        assert_eq!(expansion.xsrcmd5, serviced);
        let md5 = entry(&listing.directory, GENERATED).md5.as_ref().unwrap();
        let file = open_pinned(&f, &pkg, GENERATED, pin, md5, None, &Gate::Allow).await?;
        assert_eq!(collect(file.body).await, OUTPUT);
    }
    assert_read_only_requests(
        &f.shard,
        &[SOURCE_EXPAND_PURE_PATH, SOURCE_EXPANDED_BLOB_PATH],
    );

    f.shard.clear_requests();
    let fabricated = SourcePin::Stored(StoredTreePin {
        package_id: id,
        srcmd5: serviced,
    });
    let md5 = entry(&direct.directory, GENERATED).md5.as_ref().unwrap();
    let error = open_pinned(&f, &pkg, GENERATED, &fabricated, md5, None, &Gate::Allow)
        .await
        .expect_err("a fabricated pin cannot bypass service expansion replay");
    assert_eq!(error.kind, SourceErrorKind::Conflict);
    assert_eq!(error.code, "expansion_changed");
    assert_requests(&f.shard, &[]);
    window.assert_no_writes().await;
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn pure_effective_multibuild_falls_back_to_the_authored_manifest() -> anyhow::Result<()> {
    const MANIFEST: &str = "_multibuild";
    const CONTENT: &[u8] = br#"<multibuild><flavor>base</flavor></multibuild>"#;
    let f = Fixture::start().await?;
    let pkg = address("Stored", "unserviced");
    f.project(&pkg.project, &ProjectMetaSpec::default()).await?;
    f.package(&pkg, &PackageMetaSpec::default()).await?;
    f.put(&pkg, MANIFEST, CONTENT, UploadTarget::Commit).await?;

    let listing = pure_listing(&f, &pkg, "latest", true).await?;
    let name = listing
        .effective_multibuild
        .as_ref()
        .expect("the effective view selects the authored manifest");
    assert_eq!(name.as_str(), MANIFEST);
    let pin = stored_pin(&listing, f.package_id(&pkg).await?);
    let md5 = entry(&listing.directory, name.as_str())
        .md5
        .as_ref()
        .unwrap();
    let file = open_pinned(&f, &pkg, name.as_str(), pin, md5, None, &Gate::Allow).await?;
    assert_eq!(collect(file.body).await, CONTENT);

    f.close().await;
    Ok(())
}

async fn settle_service(
    f: &Fixture,
    package: &SourcePackage,
    package_id: i64,
    name: &str,
    content: &'static [u8],
) -> anyhow::Result<SrcMd5> {
    const RUNNER: &str = "test-runner";
    let db = f.db.db();
    let (run, mut entries) = {
        let mut conn = db.pool().acquire().await?;
        let run = services::get(&mut conn, RunSelector::Revision(package_id, Rev::new(1)))
            .await?
            .expect("the source commit queued a service run");
        let entries = PgSources
            .get_tree(&mut conn, package_id, &run.srcmd5)
            .await?
            .expect("the raw source tree exists");
        (run, entries)
    };
    let name = name.parse()?;
    let router = ShardRouter::new(Arc::new(PgShardCatalog::new(db.clone())));
    let storage = StorageClient::new(router, ServiceToken::new(f.shard.token_path()))?;
    let output = storage
        .put_source_blob(
            &package.project,
            &package.package,
            &name,
            body([content]),
            None,
        )
        .await?;
    entries.retain(|entry| entry.name() != "/SERVICE");
    entries.push(TreeEntry::Pseudo {
        kind: PseudoEntry::LService,
        md5: run.srcmd5.as_str().parse()?,
    });
    entries.push(TreeEntry::File {
        name,
        md5: output.md5,
        sha256: output.sha256,
        size: output.size,
    });
    entries.sort_by(|left, right| left.name().cmp(right.name()));

    let claim = PgTaskQueue::new(db)
        .claim(services::QUEUE, 1, Duration::from_secs(60), RUNNER)
        .await?
        .pop()
        .expect("the service run is claimable");
    assert_eq!(Some(claim.id), run.task_id);
    let mut tx = db.pool().begin().await?;
    let state = services::finish(
        &mut tx,
        Receipt {
            run_id: run.id,
            mark: &run.mark,
            plan_digest: &run.plan_digest,
            task_id: claim.id,
            attempt: claim.attempt,
            owner: RUNNER,
        },
        Outcome::Success(&entries),
    )
    .await?;
    tx.commit().await?;
    assert_eq!(state, RunState::Succeeded);
    Ok(run.mark.0.into())
}

#[tokio::test]
async fn pure_facade_lists_and_streams_a_cold_link_and_authorizes_diff() -> anyhow::Result<()> {
    const LINK: &[u8] = br#"<link project="Upstream" package="pkg"/>"#;
    let f = Fixture::start().await?;
    let linked = address("Origin", "linked");
    let target = address("Upstream", "pkg");
    for name in [&linked, &target] {
        f.project(&name.project, &ProjectMetaSpec::default())
            .await?;
        f.package(name, &PackageMetaSpec::default()).await?;
    }
    f.put(&target, "file.txt", EARLY, UploadTarget::Commit)
        .await?;
    f.put(&linked, "_link", LINK, UploadTarget::Commit).await?;
    // Advance the target after writing the link so the new expansion is cold.
    f.put(&target, "file.txt", LATE, UploadTarget::Commit)
        .await?;
    let audit = WriteAudit::install(f.db.db().pool(), [f.shard.volume_path()]).await;
    f.shard.clear_requests();
    let window = audit.begin().await;

    let raw = pure_listing(&f, &linked, "latest", false).await?;
    let raw_pin = stored_pin(&raw, f.package_id(&linked).await?);
    let raw_md5 = entry(&raw.directory, "_link").md5.as_ref().unwrap();
    assert_read_only_requests(&f.shard, &[SOURCE_EXPAND_PURE_PATH]);
    f.shard.clear_requests();
    let link = open_pinned(&f, &linked, "_link", raw_pin, raw_md5, None, &Gate::Allow).await?;
    assert_eq!(collect(link.body).await, LINK);
    assert_requests(&f.shard, &[(Method::GET, SOURCE_READ_PATH)]);
    f.shard.clear_requests();

    let selection = ReadOptions {
        rev: Some("latest".parse()?),
        expand: true,
        ..ReadOptions::default()
    };
    let pure = f
        .service
        .list_files_pure(&linked.project, &linked.package, &selection, &Gate::Allow)
        .await?;
    let pin = pure
        .pin
        .as_ref()
        .expect("expanded directory has a replay identity");
    let SourcePin::Expanded(expansion) = pin else {
        panic!("expected an expansion pin");
    };
    assert_eq!(
        expansion.hops[0].package_id,
        Some(f.package_id(&target).await?)
    );
    assert_eq!(digest(&pure.directory), &expansion.xsrcmd5);
    let md5 = entry(&pure.directory, "file.txt")
        .md5
        .as_ref()
        .expect("file MD5");
    let ranged = open_pinned(
        &f,
        &linked,
        "file.txt",
        pin,
        md5,
        Some(ByteRange::Inclusive { start: 1, end: 5 }),
        &Gate::Allow,
    )
    .await?;
    assert_eq!(ranged.size, LATE.len() as u64);
    assert_eq!(ranged.content_length, 5);
    assert_eq!(
        ranged.content_range,
        Some(ContentRange::Satisfied {
            start: 1,
            end: 5,
            complete_length: LATE.len() as u64
        })
    );
    let ranged_sha = ranged.sha256;
    assert_eq!(collect(ranged.body).await, b"ater ");
    let full = open_pinned(&f, &linked, "file.txt", pin, md5, None, &Gate::Allow).await?;
    assert_eq!(full.sha256, ranged_sha);
    assert_eq!(collect(full.body).await, LATE);

    let options = DiffOptions {
        rev: selection.rev.clone(),
        orev: Some("0".parse()?),
        expand: true,
        ..diff(&linked)
    };
    let denied = f
        .service
        .diff_sources_pure(options.clone(), &Gate::DenyRead(&target))
        .await
        .expect_err("the physical target must be authorized before rendering");
    assert_eq!(denied.kind, SourceErrorKind::Forbidden);
    let diff = f
        .service
        .diff_sources_pure(options.clone(), &Gate::Allow)
        .await?;
    assert!(diff.body.contains("+later content\n"));
    let mut conn = f.db.db().pool().acquire().await?;
    assert!(
        PgSources
            .get_tree(&mut conn, expansion.package_id, &expansion.xsrcmd5)
            .await?
            .is_none()
    );
    drop(conn);
    assert_read_only_requests(
        &f.shard,
        &[
            SOURCE_EXPAND_PURE_PATH,
            SOURCE_EXPANDED_BLOB_PATH,
            SOURCE_DIFF_PURE_PATH,
        ],
    );
    window.assert_no_writes().await;

    let name = "file.txt".parse()?;
    let legacy = f
        .service
        .list_files(&linked.project, &linked.package, &selection)
        .await?;
    let legacy_blob = f
        .service
        .open_file(&linked.project, &linked.package, &name, &selection, None)
        .await?;
    assert_eq!(legacy_blob.sha256, ranged_sha);
    assert_eq!(collect(legacy_blob.body).await, LATE);
    let without_times = |mut dir: Directory| {
        for item in &mut dir.items {
            if let DirectoryItem::Entry(file) = item {
                file.mtime = None;
            }
        }
        dir
    };
    assert_eq!(without_times(pure.directory), without_times(legacy));
    let legacy_diff = f.service.diff_sources(options, &Gate::Allow).await?;
    assert_eq!(diff.body, legacy_diff.body);
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn pure_build_log_checks_a_target_project_even_if_the_package_is_absent() -> anyhow::Result<()>
{
    let f = Fixture::start().await?;
    let linked = address("Origin", "linked");
    let target: ProjectName = "Private".parse()?;
    f.project(&linked.project, &ProjectMetaSpec::default())
        .await?;
    f.project(&target, &ProjectMetaSpec::default()).await?;
    f.package(&linked, &PackageMetaSpec::default()).await?;
    f.put(
        &linked,
        "_link",
        br#"<link project="Private" package="absent"/>"#,
        UploadTarget::Commit,
    )
    .await?;
    let audit = WriteAudit::install(f.db.db().pool(), [f.shard.volume_path()]).await;
    f.shard.clear_requests();
    let window = audit.begin().await;
    let denied = f
        .service
        .build_source_error_pure(
            &linked.project,
            &linked.package,
            &Gate::DenyProject(&target),
        )
        .await
        .expect_err("don't disclose whether the target project exists");
    assert_eq!(denied.kind, SourceErrorKind::Forbidden);
    let pure = f
        .service
        .build_source_error_pure(&linked.project, &linked.package, &Gate::Allow)
        .await?;
    assert_eq!(
        pure.as_deref(),
        Some("Private/absent: package 'absent' does not exist\n")
    );
    assert_read_only_requests(&f.shard, &[SOURCE_EXPAND_PURE_PATH]);
    window.assert_no_writes().await;
    assert_eq!(
        pure,
        f.service
            .build_source_error(&linked.project, &linked.package)
            .await?
    );
    f.close().await;
    Ok(())
}
