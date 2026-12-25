use obsr_db::source::revisions::{PgSources, SourceRepository};

use super::*;

#[tokio::test]
async fn pure_facade_lists_and_streams_a_cold_link_and_authorizes_diff() -> anyhow::Result<()> {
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
    f.put(
        &linked,
        "_link",
        br#"<link project="Upstream" package="pkg"/>"#,
        UploadTarget::Commit,
    )
    .await?;
    // Advance the target after writing the link so the new expansion is cold.
    f.put(&target, "file.txt", LATE, UploadTarget::Commit)
        .await?;

    let selection = ReadOptions {
        rev: Some("latest".parse()?),
        expand: true,
        ..ReadOptions::default()
    };
    let pure = f
        .service
        .list_files_pure(&linked.project, &linked.package, &selection, &Gate::Allow)
        .await?;
    let pin = pure.pin.expect("expanded directory has a replay identity");
    assert_eq!(pin.hops[0].package_id, Some(f.package_id(&target).await?));
    assert_eq!(digest(&pure.directory), &pin.xsrcmd5);
    let md5 = entry(&pure.directory, "file.txt")
        .md5
        .clone()
        .expect("file MD5");
    let name = "file.txt".parse()?;
    let ranged = f
        .service
        .open_file_pure(
            &linked.project,
            &linked.package,
            &name,
            &pin,
            &md5,
            Some(ByteRange::Inclusive { start: 1, end: 5 }),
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
    let full = f
        .service
        .open_file_pure(&linked.project, &linked.package, &name, &pin, &md5, None)
        .await?;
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
            .get_tree(&mut conn, pin.package_id, &pin.xsrcmd5)
            .await?
            .is_none()
    );
    drop(conn);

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
    assert_eq!(
        pure,
        f.service
            .build_source_error(&linked.project, &linked.package)
            .await?
    );
    f.close().await;
    Ok(())
}
