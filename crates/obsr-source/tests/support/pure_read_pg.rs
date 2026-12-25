//! Run with `cargo test -p obsr-source --test expand_pg pure_read_pg::`.

use axum::http::{StatusCode, header};
use futures_util::future::join_all;
use obsr_db::source::packages::Package;
use obsr_db::source::projects::{
    LinkRevisionMode, PgProjects, Project, ProjectLinkSpec, ProjectMetaSpec, ProjectRepository,
};
use obsr_db::source::revisions::TreeEntry;
use obsr_model::types::{FlagKind, SrcMd5};
use obsr_storage_client::ClientError;
use obsr_storage_client::v1::collaboration::{
    DiffOptions, DiffPreview, DiffRequest, DiffResponse, SourcePackage,
};
use obsr_storage_client::v1::{
    ByteRange, ContentRange, ExpandedBlobRequest, ExpansionEntry, ExpansionPin, PureExpandRequest,
    PureExpandResponse,
};

use super::peer_requests::PeerWriteAudit;
use super::{Fixture, folded};

const PATCH: &[u8] = b"--- text\n+++ text\n@@ -1 +1 @@\n-old\n+new\n";
const PATCH_LINK: &[u8] =
    br#"<link package="target"><patches><apply name="edit.diff"/></patches></link>"#;

async fn audit(fixture: &Fixture) -> PeerWriteAudit<'_> {
    PeerWriteAudit::install(
        fixture.db().pool(),
        [fixture.root.path(), fixture.remote.root.path()],
        &fixture.remote.requests,
    )
    .await
}

async fn expand(
    fixture: &Fixture,
    project: &Project,
    package: &Package,
    srcmd5: &SrcMd5,
    linkrev: Option<&str>,
    pin: Option<ExpansionPin>,
) -> PureExpandResponse {
    fixture
        .storage
        .expand_package_pure(
            &project.name,
            &package.name,
            &PureExpandRequest {
                srcmd5: srcmd5.clone(),
                linkrev: linkrev.map(str::to_owned),
                pin,
            },
        )
        .await
        .expect("read pure expansion")
}

fn file_request(expanded: &PureExpandResponse, file: &str) -> ExpandedBlobRequest {
    let (name, md5) = expanded
        .entries
        .iter()
        .find_map(|entry| match entry {
            ExpansionEntry::File { name, md5, .. } if name.as_str() == file => Some((name, md5)),
            _ => None,
        })
        .expect("listed file exists");
    ExpandedBlobRequest {
        pin: expanded
            .pin
            .clone()
            .expect("successful expansion has a pin"),
        name: name.clone(),
        md5: md5.clone(),
    }
}

async fn read_file(
    fixture: &Fixture,
    project: &Project,
    package: &Package,
    request: &ExpandedBlobRequest,
) -> Vec<u8> {
    fixture
        .storage
        .get_expanded_blob(&project.name, &package.name, request, None)
        .await
        .expect("open pinned file")
        .bytes()
        .await
        .expect("read pinned file content")
        .to_vec()
}

async fn assert_range(
    fixture: &Fixture,
    project: &Project,
    package: &Package,
    request: &ExpandedBlobRequest,
    range: ByteRange,
    expected: (&str, &[u8]),
) {
    let response = fixture
        .storage
        .get_expanded_blob(&project.name, &package.name, request, Some(range))
        .await
        .expect("open pinned Range");
    assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(response.headers()[header::CONTENT_RANGE], expected.0);
    let bytes = response.bytes().await.expect("read Range bytes");
    assert_eq!(bytes.as_ref(), expected.1);
}

fn http_error(error: ClientError) -> obsr_storage_client::HttpError {
    let ClientError::Http(error) = error else {
        panic!("expected source HTTP error, got {error:?}");
    };
    error
}

async fn assert_persisted_entries(fixture: &Fixture, package: &Package, pure: &PureExpandResponse) {
    let persisted = fixture.tree(package, &pure.expansion.xsrcmd5).await;
    assert_eq!(pure.entries.len(), persisted.len());
    for pure in &pure.entries {
        let name = match pure {
            ExpansionEntry::File { name, .. } => name.as_str(),
            ExpansionEntry::Link { .. } => "/LINK",
            ExpansionEntry::Local { .. } => "/LOCAL",
        };
        let stored = persisted
            .iter()
            .find(|entry| entry.name() == name)
            .expect("pure manifest entry is also persisted");
        match (pure, stored) {
            (
                ExpansionEntry::File {
                    name,
                    md5,
                    sha256,
                    size,
                },
                TreeEntry::File {
                    name: stored_name,
                    md5: stored_md5,
                    sha256: stored_sha256,
                    size: stored_size,
                },
            ) => assert_eq!(
                (name, md5, sha256, size),
                (stored_name, stored_md5, stored_sha256, stored_size)
            ),
            (
                ExpansionEntry::Link { md5 } | ExpansionEntry::Local { md5 },
                TreeEntry::Pseudo {
                    md5: stored_md5, ..
                },
            ) => {
                assert_eq!(md5.as_str(), stored_md5.as_str());
            }
            _ => panic!("pure entry {pure:?} does not match stored entry {stored:?}"),
        }
    }
}

#[tokio::test]
async fn cold_and_persist_warmed_patch_spec_and_branch_match_materialized_content() {
    let fixture = Fixture::start().await;
    let project = fixture.project("Demo").await;
    let target = fixture.package(&project, "target").await;
    let patcher = fixture.package(&project, "patcher").await;
    let branch = fixture.package(&project, "branch").await;
    let base = fixture
        .revision(
            &target,
            1,
            "1.2",
            &[
                ("text", b"old\n"),
                ("merge", b"one\nmiddle\nlast\n"),
                ("keep", b"keep me"),
                (
                    "demo.spec",
                    b"Name: demo\nVersion: 1\nSource0: demo.tar.gz\n\n%prep\n%setup -q\n\n%build\n",
                ),
            ],
        )
        .await;
    let patched_raw = fixture.revision(&patcher, 1, "1", &[
        ("_link", br#"<link package="target" rev="1"><patches><apply name="edit.diff"/><add name="declared.patch"/><topadd># added</topadd></patches></link>"#),
        ("edit.diff", PATCH), ("declared.patch", b"to be applied by rpm"),
    ]).await;
    fixture
        .revision(&target, 2, "2", &[("merge", b"one\nmiddle\ntheirs\n")])
        .await;
    let branch_link =
        format!(r#"<link package="target" baserev="{base}"><patches><branch/></patches></link>"#);
    let branch_raw = fixture
        .revision(
            &branch,
            1,
            "1",
            &[
                ("_link", branch_link.as_bytes()),
                ("merge", b"mine\nmiddle\nlast\n"),
            ],
        )
        .await;

    let audit = audit(&fixture).await;
    let cold = audit.begin().await;
    let pure = expand(&fixture, &project, &patcher, &patched_raw, None, None).await;
    assert_eq!(pure.expansion.error, None);
    assert_eq!(pure.expansion.xsrcmd5, folded(&base, &patched_raw));
    assert!(
        pure.entries
            .iter()
            .any(|entry| matches!(entry, ExpansionEntry::Link { .. }))
    );
    assert!(
        pure.entries
            .iter()
            .any(|entry| matches!(entry, ExpansionEntry::Local { .. }))
    );
    let mut contents = Vec::new();
    for name in ["demo.spec", "declared.patch", "keep", "merge", "text"] {
        let request = file_request(&pure, name);
        contents.push((
            name,
            read_file(&fixture, &project, &patcher, &request).await,
        ));
    }
    assert_eq!(contents[4].1.as_slice(), b"new\n");
    let spec = std::str::from_utf8(&contents[0].1).expect("edited spec is text");
    assert!(spec.starts_with("# added\n"));
    assert!(spec.contains("Patch: declared.patch\n"));
    assert!(spec.contains("%patch"));
    assert!(!pure.entries.iter().any(|entry| matches!(
        entry, ExpansionEntry::File { name, .. } if name.as_str() == "edit.diff"
    )));
    let merged = expand(&fixture, &project, &branch, &branch_raw, None, None).await;
    let based = expand(&fixture, &project, &branch, &branch_raw, Some("base"), None).await;
    assert_eq!(merged.expansion.error, None);
    assert_eq!(based.expansion.error, None);
    assert_eq!(based.expansion.hops[0].srcmd5, base);
    assert_ne!(based.expansion.xsrcmd5, merged.expansion.xsrcmd5);
    for (result, expected) in [
        (&merged, b"mine\nmiddle\ntheirs\n".as_slice()),
        (&based, b"mine\nmiddle\nlast\n".as_slice()),
    ] {
        assert_eq!(
            read_file(&fixture, &project, &branch, &file_request(result, "merge")).await,
            expected
        );
    }
    cold.assert_no_writes().await;

    let persistent = fixture.expand(&project, &patcher, &patched_raw, None).await;
    assert_eq!(pure.expansion, persistent);
    assert_persisted_entries(&fixture, &patcher, &pure).await;
    for (name, bytes) in contents {
        assert_eq!(
            std::fs::read(fixture.blob(&patcher, name, &bytes))
                .expect("read matching persisted blob"),
            bytes
        );
    }
    for (result, linkrev) in [(&merged, None), (&based, Some("base"))] {
        assert_eq!(
            result.expansion,
            fixture
                .expand(&project, &branch, &branch_raw, linkrev)
                .await
        );
        assert_persisted_entries(&fixture, &branch, result).await;
    }

    // Use a new package so only the persisted cache is warm on its first pure read.
    let hot_package = fixture.package(&project, "hot").await;
    let hot_raw = fixture
        .revision(
            &hot_package,
            1,
            "1",
            &[("_link", PATCH_LINK), ("edit.diff", PATCH)],
        )
        .await;
    // Override the default latest target with the old revision containing text.
    let warm = fixture
        .expand(&project, &hot_package, &hot_raw, Some(base.as_str()))
        .await;
    assert_eq!(warm.error, None);
    let hot = audit.begin().await;
    let response = expand(
        &fixture,
        &project,
        &hot_package,
        &hot_raw,
        Some(base.as_str()),
        None,
    )
    .await;
    assert_eq!(response.expansion, warm);
    assert_persisted_entries(&fixture, &hot_package, &response).await;
    assert_eq!(
        read_file(
            &fixture,
            &project,
            &hot_package,
            &file_request(&response, "text")
        )
        .await
        .as_slice(),
        b"new\n"
    );
    hot.assert_no_writes().await;
    fixture.pg.close().await;
}

#[tokio::test]
async fn nested_cross_shard_pin_streams_peer_blobs_and_generated_ranges() {
    let fixture = Fixture::start().await;
    let local = fixture.project("Demo").await;
    let remote = fixture.project("Remote:Upstream").await;
    let target = fixture.package(&remote, "target").await;
    let inner = fixture.package(&local, "inner").await;
    let middle = fixture.package(&remote, "middle").await;
    let outer = fixture.package(&local, "outer").await;
    let base = fixture
        .revision_on(
            &fixture.remote.volume,
            &target,
            1,
            "1",
            &[("file", b"0123456789"), ("text", b"old\n")],
        )
        .await;
    let inner_raw = fixture.revision(&inner, 1, "1", &[
        ("_link", br#"<link project="Remote:Upstream" package="target"><patches><apply name="edit.diff"/></patches></link>"#),
        ("edit.diff", PATCH),
    ]).await;
    let middle_raw = fixture
        .revision_on(
            &fixture.remote.volume,
            &middle,
            1,
            "1",
            &[("_link", br#"<link project="Demo" package="inner"/>"#)],
        )
        .await;
    let outer_raw = fixture
        .revision(
            &outer,
            1,
            "1",
            &[(
                "_link",
                br#"<link project="Remote:Upstream" package="middle"/>"#,
            )],
        )
        .await;

    let audit = audit(&fixture).await;
    let window = audit.begin().await;
    let response = expand(&fixture, &local, &outer, &outer_raw, None, None).await;
    assert_eq!(response.expansion.error, None);
    assert_eq!(
        response.expansion.xsrcmd5,
        folded(&folded(&folded(&base, &inner_raw), &middle_raw), &outer_raw)
    );
    let pin = response
        .pin
        .as_ref()
        .expect("successful expansion is pinned");
    assert_eq!(pin.package_id, outer.id);
    assert_eq!(pin.srcmd5, outer_raw);
    assert_eq!(pin.xsrcmd5, response.expansion.xsrcmd5);
    assert_eq!(
        pin.hops
            .iter()
            .map(|hop| (hop.package_id, &hop.tree))
            .collect::<Vec<_>>(),
        [
            (Some(middle.id), &middle_raw),
            (Some(inner.id), &inner_raw),
            (Some(target.id), &base)
        ]
    );
    assert_range(
        &fixture,
        &local,
        &outer,
        &file_request(&response, "file"),
        ByteRange::Inclusive { start: 2, end: 5 },
        ("bytes 2-5/10", b"2345"),
    )
    .await;
    assert_range(
        &fixture,
        &local,
        &outer,
        &file_request(&response, "text"),
        ByteRange::Suffix(2),
        ("bytes 2-3/4", b"w\n"),
    )
    .await;
    let outside = fixture
        .storage
        .get_expanded_blob(
            &local.name,
            &outer.name,
            &file_request(&response, "text"),
            Some(ByteRange::From(4)),
        )
        .await
        .expect_err("a range starting at EOF is unsatisfiable");
    let outside = http_error(outside);
    assert_eq!(outside.status(), StatusCode::RANGE_NOT_SATISFIABLE);
    assert_eq!(
        outside.content_range(),
        Some(ContentRange::Unsatisfied { complete_length: 4 })
    );
    let mut mismatch = file_request(&response, "file");
    mismatch.md5 = file_request(&response, "text").md5;
    let error = fixture
        .storage
        .get_expanded_blob(&local.name, &outer.name, &mismatch, None)
        .await
        .expect_err("a filename cannot select another listed file's digest");
    assert_eq!(http_error(error).status(), StatusCode::NOT_FOUND);
    assert_eq!(window.assert_no_writes().await.ranged_gets, 1);
    fixture.pg.close().await;
}

#[tokio::test]
async fn simultaneous_cold_patch_reads_compute_once_without_writes() {
    let fixture = Fixture::start().await;
    let local = fixture.project("Demo").await;
    let remote = fixture.project("Remote:Upstream").await;
    let target = fixture.package(&remote, "target").await;
    let package = fixture.package(&local, "linked").await;
    let base = fixture
        .revision_on(
            &fixture.remote.volume,
            &target,
            1,
            "1",
            &[("text", b"old\n")],
        )
        .await;
    let raw = fixture.revision(&package, 1, "1", &[
        ("_link", br#"<link project="Remote:Upstream" package="target"><patches><apply name="edit.diff"/></patches></link>"#),
        ("edit.diff", PATCH),
    ]).await;

    let audit = audit(&fixture).await;
    let window = audit.begin().await;
    let results =
        join_all((0..8).map(|_| expand(&fixture, &local, &package, &raw, None, None))).await;
    for result in results {
        assert_eq!(result.expansion.error, None);
        assert_eq!(result.expansion.xsrcmd5, folded(&base, &raw));
        assert_eq!(
            read_file(&fixture, &local, &package, &file_request(&result, "text"))
                .await
                .as_slice(),
            b"new\n"
        );
    }
    // The only peer input is `text`, which applying the patch must fetch. The
    // result reads above are from generated bytes, not repeat upstream reads.
    assert_eq!(window.assert_no_writes().await.gets, 1);
    fixture.pg.close().await;
}

#[tokio::test]
async fn expansion_errors_do_not_register_or_publish_linkerror() {
    let fixture = Fixture::start().await;
    let project = fixture.project("Demo").await;
    let target = fixture.package(&project, "target").await;
    let broken = fixture.package(&project, "broken").await;
    fixture
        .revision(&target, 1, "1", &[("text", b"not old\n")])
        .await;
    let raw = fixture
        .revision(
            &broken,
            1,
            "1",
            &[("_link", PATCH_LINK), ("edit.diff", PATCH)],
        )
        .await;
    let audit = audit(&fixture).await;
    let window = audit.begin().await;
    let pure = expand(&fixture, &project, &broken, &raw, None, None).await;
    assert_eq!(
        pure.expansion.error.as_deref(),
        Some("could not apply patch 'edit.diff'")
    );
    assert!(pure.pin.is_none());
    assert!(pure.entries.is_empty());
    let repeated = expand(&fixture, &project, &broken, &raw, None, None).await;
    assert_eq!(repeated.expansion, pure.expansion);
    assert!(repeated.entries.is_empty());
    window.assert_no_writes().await;

    let persisted = fixture.expand(&project, &broken, &raw, None).await;
    assert_eq!(pure.expansion.error, persisted.error);
    assert_eq!(
        fixture
            .tree(&broken, &persisted.xsrcmd5)
            .await
            .iter()
            .map(TreeEntry::name)
            .collect::<Vec<_>>(),
        ["_linkerror"]
    );
    fixture.pg.close().await;
}

#[tokio::test]
async fn pin_retains_revision_but_rejects_access_changes_and_same_tree_retargeting() {
    let fixture = Fixture::start().await;
    let local = fixture.project("Demo").await;
    let virtual_project = fixture.project("Virtual").await;
    let remote = fixture.project("Remote:Upstream").await;
    let target = fixture.package(&remote, "target").await;
    let package = fixture.package(&local, "linked").await;
    let mut tx = fixture
        .db()
        .pool()
        .begin()
        .await
        .expect("begin project link setup");
    PgProjects
        .replace_meta(
            &mut tx,
            virtual_project.id,
            &ProjectMetaSpec {
                links: vec![ProjectLinkSpec {
                    project: remote.name.clone(),
                    vrevmode: LinkRevisionMode::Standard,
                }],
                ..ProjectMetaSpec::default()
            },
        )
        .await
        .expect("set provider of the virtual link target");
    tx.commit().await.expect("commit project link");
    let pinned_tree = fixture
        .revision_on(
            &fixture.remote.volume,
            &target,
            1,
            "1",
            &[("file", b"original")],
        )
        .await;
    let raw = fixture
        .revision(
            &package,
            1,
            "1",
            &[("_link", br#"<link project="Virtual" package="target"/>"#)],
        )
        .await;

    let audit = audit(&fixture).await;
    let window = audit.begin().await;
    let listing = expand(&fixture, &local, &package, &raw, None, None).await;
    let request = file_request(&listing, "file");
    assert_eq!(request.pin.hops[0].package_id, Some(target.id));
    window.assert_no_writes().await;

    fixture
        .revision_on(
            &fixture.remote.volume,
            &target,
            2,
            "2",
            &[("file", b"replacement")],
        )
        .await;
    let window = audit.begin().await;
    let latest = expand(&fixture, &local, &package, &raw, None, None).await;
    assert_ne!(latest.expansion.xsrcmd5, request.pin.xsrcmd5);
    let replay = expand(
        &fixture,
        &local,
        &package,
        &raw,
        None,
        Some(request.pin.clone()),
    )
    .await;
    assert_eq!(replay.expansion.xsrcmd5, request.pin.xsrcmd5);
    assert_eq!(
        read_file(&fixture, &local, &package, &request)
            .await
            .as_slice(),
        b"original"
    );
    assert_range(
        &fixture,
        &local,
        &package,
        &request,
        ByteRange::From(4),
        ("bytes 4-7/8", b"inal"),
    )
    .await;
    window.assert_no_writes().await;

    fixture.disable_flag(&remote, FlagKind::SourceAccess).await;
    let window = audit.begin().await;
    let denied = fixture
        .storage
        .get_expanded_blob(&local.name, &package.name, &request, None)
        .await
        .expect_err("a prior pin cannot authorize reads after sourceaccess is disabled");
    let denied = http_error(denied);
    assert_eq!(denied.status(), StatusCode::CONFLICT);
    assert_eq!(
        denied.body().expect("structured conflict").error,
        "expansion_changed"
    );
    // Explicit targets still need to be discoverable so the API can authorize
    // the protected hop for the actual actor.
    let protected = expand(&fixture, &local, &package, &raw, None, None).await;
    assert_eq!(protected.expansion.error, None);
    assert_eq!(protected.expansion.xsrcmd5, latest.expansion.xsrcmd5);
    assert_eq!(protected.expansion.hops[0].package_id, Some(target.id));
    assert_eq!(
        protected
            .pin
            .expect("explicit protected target still has a pin")
            .hops[0]
            .package_id,
        Some(target.id)
    );
    assert_eq!(window.assert_no_writes().await.gets, 0);

    let preferred = fixture.package(&virtual_project, "target").await;
    let new_tree = fixture
        .revision(&preferred, 1, "1", &[("file", b"original")])
        .await;
    assert_eq!(
        new_tree, pinned_tree,
        "retargeting must not depend on a changed digest"
    );
    let window = audit.begin().await;
    let current = expand(&fixture, &local, &package, &raw, None, None).await;
    assert_eq!(current.expansion.xsrcmd5, request.pin.xsrcmd5);
    assert_eq!(
        current.pin.expect("new target is permitted").hops[0].package_id,
        Some(preferred.id)
    );
    let changed = fixture
        .storage
        .get_expanded_blob(&local.name, &package.name, &request, None)
        .await
        .expect_err("inherited package shadowing invalidates the old pin");
    let changed = http_error(changed);
    assert_eq!(changed.status(), StatusCode::CONFLICT);
    assert_eq!(
        changed.body().expect("structured conflict").error,
        "expansion_changed"
    );
    window.assert_no_writes().await;
    fixture.pg.close().await;
}

async fn preview(fixture: &Fixture, options: &DiffOptions, pure: bool) -> DiffPreview {
    let request = DiffRequest {
        options: options.clone(),
        approved: None,
    };
    let result = if pure {
        fixture
            .storage
            .diff_sources_pure(fixture.shard, &request)
            .await
    } else {
        fixture.storage.diff_sources(fixture.shard, &request).await
    };
    let DiffResponse::Preview(preview) = result.expect("discover diff dependencies") else {
        panic!("preview must not return a rendered diff");
    };
    preview
}

async fn rendered(fixture: &Fixture, request: &DiffRequest, pure: bool) -> String {
    let result = if pure {
        fixture
            .storage
            .diff_sources_pure(fixture.shard, request)
            .await
    } else {
        fixture.storage.diff_sources(fixture.shard, request).await
    };
    let DiffResponse::Rendered { body } = result.expect("render authorized diff") else {
        panic!("approval must return the rendered diff");
    };
    body
}

#[tokio::test]
async fn one_sided_diff_and_linkdiff_discover_and_render_without_writes() {
    let fixture = Fixture::start().await;
    let project = fixture.project("Demo").await;
    let target = fixture.package(&project, "target").await;
    let old = fixture.package(&project, "before").await;
    let new = fixture.package(&project, "after").await;
    let linkdiff = fixture.package(&project, "linkdiff").await;
    fixture
        .revision(&target, 1, "1", &[("text", b"old\n")])
        .await;
    fixture.revision(&old, 1, "1", &[("text", b"old\n")]).await;
    for package in [&new, &linkdiff] {
        fixture
            .revision(
                package,
                1,
                "1",
                &[("_link", PATCH_LINK), ("edit.diff", PATCH)],
            )
            .await;
    }
    let audit = audit(&fixture).await;
    let mut approvals = Vec::new();
    for (package, link_diff) in [(&new, false), (&linkdiff, true)] {
        let options = DiffOptions {
            new: SourcePackage {
                project: project.name.clone(),
                package: package.name.clone(),
            },
            old_project: None,
            old_package: (!link_diff).then(|| old.name.clone()),
            rev: Some("1".parse().expect("numbered source revision")),
            orev: None,
            linkrev: None,
            olinkrev: None,
            link_diff,
            expand: false,
            meta: false,
            missingok: false,
            files: Vec::new(),
            unified: true,
            xml: false,
            file_limit: None,
            tar_limit: None,
            with_issues: false,
            only_issues: false,
        };
        let window = audit.begin().await;
        let discovered = preview(&fixture, &options, true).await;
        assert!(
            discovered
                .read
                .iter()
                .any(|observation| observation.package_id == Some(target.id))
        );
        if !link_diff {
            assert!(
                discovered
                    .read
                    .iter()
                    .any(|observation| observation.package_id == Some(old.id))
            );
        }
        let request = DiffRequest {
            options,
            approved: Some(discovered.fingerprint),
        };
        let body = rendered(&fixture, &request, true).await;
        assert!(body.contains("-old\n+new\n"), "{body}");
        assert!(
            !body.contains("_link") && !body.contains("edit.diff"),
            "{body}"
        );
        window.assert_no_writes().await;

        let persisted = preview(&fixture, &request.options, false).await;
        let persisted_request = DiffRequest {
            options: request.options.clone(),
            approved: Some(persisted.fingerprint),
        };
        assert_eq!(body, rendered(&fixture, &persisted_request, false).await);
        approvals.push(request);
    }

    fixture
        .revision(&target, 2, "2", &[("text", b"changed\n")])
        .await;
    let window = audit.begin().await;
    for request in approvals {
        let error = fixture
            .storage
            .diff_sources_pure(fixture.shard, &request)
            .await
            .expect_err("approval based on the old floating target must not render");
        assert_eq!(http_error(error).status(), StatusCode::CONFLICT);
    }
    window.assert_no_writes().await;
    fixture.pg.close().await;
}
