#[path = "support/service_runs.rs"]
mod harness;
mod support;

use std::collections::BTreeMap;
use std::io;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Method, StatusCode};
use bytes::Bytes;
use futures_util::stream;
use obsr_db::source::packages::{PackageRepository, PgPackages};
use obsr_db::source::revisions::{PseudoEntry, TreeEntry};
use obsr_db::source::services::{self, ProjectVersion, QUEUE, RunSelector, RunState, ServiceRun};
use obsr_model::events::{EventPayload, SourceChangedV1, SourceServiceChangedV1};
use obsr_model::service::ServiceMode;
use obsr_model::types::{Rev, SrcMd5};
use obsr_source::manifest::link_digest;
use obsr_storage_client::v1::services::{
    ServiceFailure, ServiceFinishOutcome, ServiceFinishRequest, ServiceOutputFile,
};
use obsr_storage_client::v1::{
    CommitEntry, CommitFiles, CommitPreview, CommitTarget, PackageCommitResponse,
};

use harness::{Fixture, LEASE, OTHER_RUNNER_TOKEN, RUNNER, RUNNER_TOKEN, attempt_path, blob_path};
use harness::{check_claim, json_body, request, send};
use support::SERVICE_TOKEN;

const LOCAL: &[u8] = br#"<services>
  <service name="set_version" mode="localonly"/>
  <service name="set_version" mode="manual"/>
  <service name="set_version" mode="disabled"/>
  <service name="set_version" mode="buildtime"/>
</services>"#;
const ACTIVE: &[u8] = br#"<services>
  <service name="set_version" mode="buildtime"/>
  <service name="set_version"/>
  <service name="set_version" mode="trylocal"/>
  <service name="set_version" mode="serveronly"/>
</services>"#;
const SOURCE: &[u8] = b"checked in source\n";
const OUTPUT: &[u8] = b"first generated result\n";
const NEW_OUTPUT: &[u8] = b"later generated result\n";
const GENERATED: &str = "_service:set_version:generated.txt";

#[tokio::test]
async fn ordinary_commit_fences_both_new_and_autocommitted_links() {
    let f = Fixture::start().await;
    let pkg = &f.package;
    let base = f.create_project("Upstream").await;
    let staged = f.create_package(&base, "staged").await;
    let final_target = f.create_package(&base, "requested").await;
    for target in [&staged, &final_target] {
        let file = f.put(target, "base.txt", SOURCE).await;
        f.checked_in(target, CommitFiles::Full(vec![file]), Rev::new(1))
            .await;
    }
    f.definition(&base, &service_xml("one", "serveronly")).await;
    let previous = f
        .put(
            pkg,
            "_link",
            br#"<link project="Upstream" package="staged"/>"#,
        )
        .await;
    let proposed = f
        .put(
            pkg,
            "_link",
            br#"<link project="Upstream" package="requested"/>"#,
        )
        .await;
    let first = request(CommitFiles::Full(vec![proposed]), CommitTarget::Revision);
    let baseline = f.outbox().await;
    f.commit(pkg, &first).await.expect(StatusCode::FORBIDDEN);
    let CommitPreview::Ready {
        fingerprint: before_upload,
        ..
    } = f.preview_commit(pkg, &first).await
    else {
        panic!("complete first revision");
    };
    f.commit(
        pkg,
        &request(CommitFiles::Full(vec![previous]), CommitTarget::Upload),
    )
    .await
    .expect(StatusCode::OK);
    let upload = f.upload_tree(pkg).await.expect("stored upload");
    f.commit_with_plan(pkg, &first, &before_upload)
        .await
        .expect(StatusCode::CONFLICT);
    let CommitPreview::Ready {
        authorization,
        fingerprint,
        ..
    } = f.preview_commit(pkg, &first).await
    else {
        panic!("complete autocommit pair");
    };
    let targets: Vec<_> = authorization
        .iter()
        .filter(|hop| hop.project == base.name)
        .filter_map(|hop| hop.package.as_ref())
        .collect();
    assert_eq!(targets, [&staged.name, &final_target.name]);
    f.definition(&base, &service_xml("two", "serveronly")).await;
    f.commit_with_plan(pkg, &first, &fingerprint)
        .await
        .expect(StatusCode::CONFLICT);
    assert_eq!(f.upload_tree(pkg).await, Some(upload));
    assert!(f.history(pkg).await.is_empty());
    assert_eq!(f.outbox().await, baseline);
    assert!(
        f.queue()
            .claim(QUEUE, 1, LEASE, RUNNER)
            .await
            .expect("queue")
            .is_empty()
    );
    f.close().await;
}

#[tokio::test]
async fn authorized_upload_pins_nested_links_and_stages_their_blobs() {
    let f = Fixture::start().await;
    let base = f.create_package(&f.project, "base").await;
    let middle = f.create_package(&f.project, "middle").await;
    let input = f.put(&base, "base.txt", SOURCE).await;
    let digest = input.md5.clone();
    let base_before = f
        .checked_in(&base, CommitFiles::Full(vec![input]), Rev::new(1))
        .await;
    let middle_link = f.put(&middle, "_link", br#"<link package="base"/>"#).await;
    let middle_raw = f
        .checked_in(&middle, CommitFiles::Full(vec![middle_link]), Rev::new(1))
        .await;
    let upload_link = f
        .put(&f.package, "_link", br#"<link package="middle"/>"#)
        .await;
    let request = request(CommitFiles::Full(vec![upload_link]), CommitTarget::Upload);
    let CommitPreview::Ready { fingerprint, .. } = f.preview_commit(&f.package, &request).await
    else {
        panic!("the nested upload link is ready for authorization");
    };
    let response = f
        .commit_with_plan(&f.package, &request, &fingerprint)
        .await
        .json(StatusCode::OK);
    let PackageCommitResponse::Committed {
        revision: None,
        srcmd5,
        link: Some(link),
    } = response
    else {
        panic!("the link upload must return a pin without advancing HEAD: {response:?}");
    };
    assert_eq!(f.upload_tree(&f.package).await, Some(srcmd5.clone()));
    assert_eq!(link.srcmd5, link_digest(&base_before, &middle_raw));
    assert_eq!(link.xsrcmd5, link_digest(&link.srcmd5, &srcmd5));

    let new_input = f.put(&base, "base.txt", b"new base\n").await;
    f.checked_in(&base, CommitFiles::Full(vec![new_input]), Rev::new(2))
        .await;
    let replayed = f.expand(&f.package, link.xsrcmd5.clone()).await;
    assert_eq!(replayed.xsrcmd5, link.xsrcmd5);
    assert!(replayed.verifymd5.is_some(), "{replayed:?}");
    let blob = f
        .send(
            Method::GET,
            &blob_path(&f.package, &format!("{digest}/base.txt")),
            SERVICE_TOKEN,
            Body::empty(),
        )
        .await;
    blob.expect(StatusCode::OK);
    assert_eq!(blob.body.as_ref(), SOURCE);
    f.close().await;
}

#[tokio::test]
async fn upload_negotiation_and_rejection_do_not_publish_runs_but_autocommit_does() {
    let f = Fixture::start().await;
    let pkg = &f.package;
    let local = f.put(pkg, "_service", LOCAL).await;
    let first = f
        .checked_in(pkg, CommitFiles::Full(vec![local]), Rev::new(1))
        .await;
    assert!(
        f.find_run(RunSelector::Revision(pkg.id, Rev::new(1)))
            .await
            .is_none()
    );
    assert!(
        f.tree(pkg, &first)
            .await
            .expect("plain tree")
            .iter()
            .all(|entry| entry.name() != "/SERVICE")
    );

    let active = f.put(pkg, "_service", ACTIVE).await;
    let staged = f
        .commit(
            pkg,
            &request(
                CommitFiles::Full(vec![active.clone()]),
                CommitTarget::Upload,
            ),
        )
        .await
        .json(StatusCode::OK);
    let PackageCommitResponse::Committed {
        revision: None,
        srcmd5: upload,
        ..
    } = staged
    else {
        panic!("staging must not advance HEAD: {staged:?}");
    };
    let baseline = f.outbox().await;
    let missing = CommitEntry {
        name: "not-staged.txt".parse().expect("filename"),
        md5: "00000000000000000000000000000000".parse().expect("MD5"),
        hash: None,
    };
    let negotiated: PackageCommitResponse = f
        .commit(
            pkg,
            &request(
                CommitFiles::Full(vec![active.clone(), missing]),
                CommitTarget::Revision,
            ),
        )
        .await
        .json(StatusCode::OK);
    assert!(matches!(negotiated, PackageCommitResponse::Missing { .. }));
    let denied = f
        .put(
            pkg,
            "_service",
            br#"<services><service name="download_files"/></services>"#,
        )
        .await;
    f.commit(
        pkg,
        &request(CommitFiles::Full(vec![denied]), CommitTarget::Revision),
    )
    .await
    .reject();
    assert_eq!(
        f.history(pkg).await.last().expect("original HEAD").srcmd5,
        first
    );
    assert_eq!(f.upload_tree(pkg).await, Some(upload.clone()));
    assert_eq!(
        f.outbox().await,
        baseline,
        "failed check-in must not even publish the staged commit"
    );
    assert!(
        f.queue()
            .claim(QUEUE, 1, LEASE, RUNNER)
            .await
            .expect("check ready queue")
            .is_empty()
    );

    let last = f
        .checked_in(pkg, CommitFiles::Full(vec![active]), Rev::new(3))
        .await;
    assert_eq!(f.upload_tree(pkg).await, None);
    let history = f.history(pkg).await;
    assert_eq!(
        history.iter().map(|row| row.rev).collect::<Vec<_>>(),
        [Rev::new(1), Rev::new(2), Rev::new(3)]
    );
    assert_eq!(
        history[1].time, history[2].time,
        "autocommit and requested commit share a transaction"
    );
    let staged_run = f.run(pkg, Rev::new(2)).await;
    let final_run = f.run(pkg, Rev::new(3)).await;
    assert_ne!(
        staged_run.mark, final_run.mark,
        "identical files in the same second must have different marks"
    );
    assert_ne!(staged_run.srcmd5, upload, "the upload tree was not marked");
    assert_eq!(final_run.srcmd5, last);
    for run in [&staged_run, &final_run] {
        assert_eq!(run.state, RunState::Pending);
        let tree = f.tree(pkg, &run.srcmd5).await.expect("run input tree");
        assert!(tree.contains(&TreeEntry::Pseudo {
            kind: PseudoEntry::Service,
            md5: run.mark.0.clone()
        }));
        assert_eq!(
            run.plan
                .steps()
                .iter()
                .map(|step| step.mode)
                .collect::<Vec<_>>(),
            [
                ServiceMode::BuildTime,
                ServiceMode::Default,
                ServiceMode::TryLocal,
                ServiceMode::ServerOnly
            ]
        );
        f.claim(run).await;
    }
    let events = f.outbox().await;
    let numbered: Vec<SourceChangedV1> = events
        .iter()
        .filter(|event| event.kind == SourceChangedV1::TYPE)
        .map(|event| serde_json::from_value(event.payload.clone()).expect("numbered event"))
        .collect();
    assert_eq!(
        numbered.iter().map(|event| event.rev).collect::<Vec<_>>(),
        [Some(Rev::new(1)), Some(Rev::new(2)), Some(Rev::new(3))]
    );
    assert_eq!(numbered[1].srcmd5.as_ref(), Some(&staged_run.srcmd5));
    assert_eq!(numbered[2].srcmd5.as_ref(), Some(&final_run.srcmd5));
    f.close().await;
}

#[tokio::test]
async fn inheritance_deduplicates_cycles_and_freezes_linked_input_and_project_versions() {
    let f = Fixture::start().await;
    let pkg = &f.package;
    let linked_project = f.create_project("Linked").await;
    let service_project = f.create_project("Services").await;
    let common = f.create_project("Common").await;
    let base_project = f.create_project("Base").await;
    let base = f.create_package(&base_project, "target").await;
    let base_def = f
        .put(
            &base,
            "_service",
            service_xml("base-package", "buildtime").as_bytes(),
        )
        .await;
    let old_base = f.put(&base, "base.txt", b"original link base").await;
    f.checked_in(
        &base,
        CommitFiles::Full(vec![base_def.clone(), old_base]),
        Rev::new(1),
    )
    .await;

    f.link_projects(&f.project, &[&linked_project]).await;
    f.link_projects(&linked_project, &[&common]).await;
    for project in [&linked_project, &common, &service_project] {
        f.create_package(project, pkg.name.as_str()).await;
    }
    let local = f.definition(&f.project,
        r#"<services><service name="set_version"><param name="version">local</param></service><link project="Services"/><link project="Common"/></services>"#,
    ).await;
    let linked = f
        .definition(&linked_project, &service_xml("project-link", "trylocal"))
        .await;
    let shared = f
        .definition(&common, &service_xml("first-visit", "serveronly"))
        .await;
    let from_service = f.definition(&service_project,
        r#"<services><link project="Demo"/><service name="set_version" mode="disabled"><param name="version">service-link</param></service></services>"#,
    ).await;
    let from_base = f
        .definition(&base_project, &service_xml("base-project", "buildtime"))
        .await;
    assert!(
        f.queue()
            .claim(QUEUE, 1, LEASE, RUNNER)
            .await
            .expect("inspect queue")
            .is_empty(),
        "editing a project definition must not queue any existing package"
    );

    let service = f
        .put(
            pkg,
            "_service",
            br#"<services>
        <service name="set_version">
          <param name="version">package</param>
          <param name="file">one.spec</param>
          <param name="file">two.spec</param>
        </service>
        </services>"#,
        )
        .await;
    let link = f
        .put(pkg, "_link", br#"<link project="Base" package="target"/>"#)
        .await;
    f.checked_in(pkg, CommitFiles::Full(vec![service, link]), Rev::new(1))
        .await;
    let run = f.run(pkg, Rev::new(1)).await;
    assert_eq!(
        run.projects,
        [local, linked, shared, from_service, from_base].map(|row| ProjectVersion {
            project_id: row.project_id,
            rev: row.rev,
        })
    );
    let values: Vec<_> = run
        .plan
        .steps()
        .iter()
        .map(|step| step.params[0].value.as_str())
        .collect();
    assert_eq!(
        values,
        [
            "package",
            "local",
            "project-link",
            "first-visit",
            "service-link",
            "base-project"
        ]
    );
    let args: Vec<_> = run.plan.steps()[0]
        .params
        .iter()
        .map(|param| (param.name.as_str(), param.value.as_str()))
        .collect();
    assert_eq!(
        args,
        [
            ("version", "package"),
            ("file", "one.spec"),
            ("file", "two.spec")
        ]
    );
    let preview = f.preview(pkg).await;
    assert!(preview.authorization.iter().any(
        |target| target.project == base.project && target.package.as_ref() == Some(&base.name)
    ));

    f.definition(
        &linked_project,
        &service_xml("new-project-definition", "trylocal"),
    )
    .await;
    let mut stale = request(
        CommitFiles::RerunServices {
            plan: preview.fingerprint,
        },
        CommitTarget::Revision,
    );
    stale.expected_rev = Some(Rev::new(1));
    f.commit(pkg, &stale).await.expect(StatusCode::CONFLICT);
    let preview = f.preview(pkg).await;
    let new_base = f.put(&base, "base.txt", b"new link base").await;
    f.checked_in(
        &base,
        CommitFiles::Full(vec![base_def, new_base]),
        Rev::new(2),
    )
    .await;
    stale.files = CommitFiles::RerunServices {
        plan: preview.fingerprint,
    };
    f.commit(pkg, &stale).await.expect(StatusCode::CONFLICT);
    assert_eq!(
        f.history(pkg).await.len(),
        1,
        "a stale authorized preview must not append a revision"
    );

    let claim = f.claim(&run).await;
    let attempt = attempt_path(&run, &claim);
    let manifest = f.manifest(&attempt).await;
    assert_eq!(
        manifest.plan, run.plan,
        "a runner sees the committed plan, not current definitions"
    );
    assert_eq!(manifest.input.plan_digest, run.plan_digest);
    let reply = f.archive(&attempt, &manifest.input).await;
    reply.expect(StatusCode::OK);
    assert_eq!(
        archive(&reply.body).get("base.txt").copied(),
        Some(b"original link base".as_slice())
    );
    assert!(
        manifest.input.lsrcmd5.is_some(),
        "linked input has a frozen expanded tree"
    );

    let output = f
        .output(&attempt, &manifest.input, "0/generated.txt", OUTPUT)
        .await;
    f.finish(&attempt, &manifest.input, success(vec![output]))
        .await
        .expect(StatusCode::NO_CONTENT);
    let result = f
        .tree(pkg, &mark_key(&run))
        .await
        .expect("linked service result");
    assert!(result.iter().any(|entry| matches!(entry,
        TreeEntry::Pseudo { kind: PseudoEntry::LxService, md5 }
            if manifest.input.lsrcmd5.as_ref().is_some_and(|digest| digest.as_str() == md5.as_str())
    )), "the linked result must retain its original expanded input checksum");
    let expanded = f.expand(pkg, run.srcmd5).await;
    let replay = f.expand(pkg, expanded.xsrcmd5.clone()).await;
    assert_eq!(
        replay.xsrcmd5, expanded.xsrcmd5,
        "the final linked tree is addressable by checksum"
    );
    f.close().await;
}

#[tokio::test]
async fn project_link_inherits_a_package_resolvable_through_project_links() {
    let f = Fixture::start().await;
    let pkg = &f.package;
    let linked = f.create_project("Linked").await;
    let origin = f.create_project("Origin").await;
    f.create_package(&origin, pkg.name.as_str()).await;
    f.link_projects(&f.project, &[&linked]).await;
    f.link_projects(&linked, &[&origin]).await;
    let linked_def = f
        .definition(&linked, &service_xml("linked", "trylocal"))
        .await;
    let origin_def = f
        .definition(&origin, &service_xml("origin", "trylocal"))
        .await;
    let preview = f.preview(pkg).await;
    assert!(
        preview
            .authorization
            .iter()
            .any(|target| { target.project == linked.name && target.package.is_none() })
    );
    assert!(preview.authorization.iter().any(|target| {
        target.project == origin.name && target.package.as_ref() == Some(&pkg.name)
    }));
    let source = f.put(pkg, "source.txt", SOURCE).await;
    f.checked_in(pkg, CommitFiles::Full(vec![source]), Rev::new(1))
        .await;
    assert_eq!(
        f.run(pkg, Rev::new(1)).await.projects,
        [linked_def, origin_def].map(|row| ProjectVersion {
            project_id: row.project_id,
            rev: row.rev,
        })
    );
    f.close().await;
}

#[tokio::test]
async fn missing_project_link_packages_do_not_inherit_services_and_fence_creation() {
    let f = Fixture::start().await;
    let pkg = &f.package;
    let metadata = f.create_project("MetadataLink").await;
    let service = f.create_project("ServiceLink").await;
    let fallback = f.create_project("Fallback").await;
    f.link_projects(&f.project, &[&metadata]).await;
    f.link_projects(&metadata, &[&fallback]).await;
    f.definition(
        &f.project,
        r#"<services><link project="ServiceLink"/></services>"#,
    )
    .await;
    for project in [&metadata, &service, &fallback] {
        f.definition(project, &service_xml("not-inherited", "trylocal"))
            .await;
    }
    let source = f.put(pkg, "source.txt", SOURCE).await;
    f.checked_in(pkg, CommitFiles::Full(vec![source]), Rev::new(1))
        .await;
    assert!(
        f.find_run(RunSelector::Revision(pkg.id, Rev::new(1)))
            .await
            .is_none()
    );

    let preview = f.preview(pkg).await;
    assert!(preview.project_plan.steps().is_empty());
    assert!(
        preview
            .authorization
            .iter()
            .all(|target| target.package.is_none())
    );
    f.create_package(&fallback, pkg.name.as_str()).await;
    let mut stale = request(
        CommitFiles::RerunServices {
            plan: preview.fingerprint,
        },
        CommitTarget::Revision,
    );
    stale.expected_rev = Some(Rev::new(1));
    f.commit(pkg, &stale).await.expect(StatusCode::CONFLICT);
    assert_eq!(f.history(pkg).await.len(), 1);
    f.close().await;
}

#[tokio::test]
async fn same_project_package_link_fences_source_without_restarting_service_inheritance() {
    use obsr_storage_client::v1::CommitPreview;

    let f = Fixture::start().await;
    let sibling = f.create_package(&f.project, "bar").await;
    let linked = f.create_project("Linked").await;
    f.create_package(&linked, sibling.name.as_str()).await;
    let leaf = f.create_project("Leaf").await;
    let leaf_pkg = f.create_package(&leaf, "base").await;
    let source = f.put(&leaf_pkg, "base.txt", SOURCE).await;
    f.checked_in(&leaf_pkg, CommitFiles::Full(vec![source]), Rev::new(1))
        .await;
    let link = f
        .put(
            &sibling,
            "_link",
            br#"<link project="Leaf" package="base"/>"#,
        )
        .await;
    f.checked_in(&sibling, CommitFiles::Full(vec![link]), Rev::new(1))
        .await;

    // Neither Linked/bar nor Leaf/base is reachable by service inheritance
    // for Demo/pkg. They would only be found by restarting it at Demo/bar.
    f.link_projects(&f.project, &[&linked]).await;
    for project in [&linked, &leaf] {
        f.definition(project, &service_xml("not-inherited", "serveronly"))
            .await;
    }
    let link = f
        .put(&f.package, "_link", br#"<link package="bar"/>"#)
        .await;
    let src = f
        .checked_in(
            &f.package,
            CommitFiles::Full(vec![link.clone()]),
            Rev::new(1),
        )
        .await;
    let preview = f.preview(&f.package).await;
    assert!(preview.project_plan.steps().is_empty());
    for dependency in [&sibling, &leaf_pkg] {
        assert!(preview.authorization.iter().any(|target| {
            target.project == dependency.project
                && target.package.as_ref() == Some(&dependency.name)
        }));
    }
    assert!(
        f.tree(&f.package, &src)
            .await
            .expect("numbered tree")
            .iter()
            .all(|entry| entry.name() != "/SERVICE")
    );
    assert!(
        f.find_run(RunSelector::Revision(f.package.id, Rev::new(1)))
            .await
            .is_none()
    );

    let proposed = request(CommitFiles::Full(vec![link]), CommitTarget::Revision);
    let CommitPreview::Ready { fingerprint, .. } = f.preview_commit(&f.package, &proposed).await
    else {
        panic!("all files are present");
    };
    let edited = f.put(&sibling, "local.txt", b"changed source").await;
    f.checked_in(&sibling, CommitFiles::Full(vec![edited]), Rev::new(2))
        .await;
    f.commit_with_plan(&f.package, &proposed, &fingerprint)
        .await
        .expect(StatusCode::CONFLICT);
    assert_eq!(f.history(&f.package).await.len(), 1);
    f.close().await;
}

#[tokio::test]
async fn project_inheritance_follows_the_package_links_of_the_selected_revision() {
    let f = Fixture::start().await;
    let pkg = &f.package;
    let linked = f.create_project("Linked").await;
    let intermediate = f.create_project("Intermediate").await;
    let old = f.create_project("Old").await;
    let new = f.create_project("New").await;
    let linked_pkg = f.create_package(&linked, pkg.name.as_str()).await;
    let intermediate_pkg = f.create_package(&intermediate, "base").await;
    f.create_package(&old, "base").await;
    f.create_package(&new, "base").await;
    for (project, content, rev) in [
        (&old, br#"<link project="Old"/>"#.as_slice(), Rev::new(1)),
        (&new, br#"<link project="New"/>"#.as_slice(), Rev::new(2)),
    ] {
        let link = f.put(&intermediate_pkg, "_link", content).await;
        f.checked_in(&intermediate_pkg, CommitFiles::Full(vec![link]), rev)
            .await;
        f.definition(project, &service_xml(project.name.as_str(), "trylocal"))
            .await;
    }
    let link = f
        .put(
            &linked_pkg,
            "_link",
            br#"<link project="Intermediate" package="base" rev="1"/>"#,
        )
        .await;
    f.checked_in(&linked_pkg, CommitFiles::Full(vec![link]), Rev::new(1))
        .await;
    f.link_projects(&f.project, &[&linked]).await;

    let source = f.put(pkg, "source.txt", SOURCE).await;
    f.checked_in(pkg, CommitFiles::Full(vec![source]), Rev::new(1))
        .await;
    let run = f.run(pkg, Rev::new(1)).await;
    let [step] = run.plan.steps() else {
        panic!("expected only the project reachable through the pinned revision");
    };
    assert_eq!(step.params[0].value, "Old");
    let preview = f.preview(pkg).await;
    assert!(preview.authorization.iter().any(|target| {
        target.project == old.name
            && target
                .package
                .as_ref()
                .is_some_and(|p| p.as_str() == "base")
    }));
    assert!(
        preview
            .authorization
            .iter()
            .all(|target| target.project != new.name)
    );

    let source = f.put(&linked_pkg, "source.txt", SOURCE).await;
    f.checked_in(&linked_pkg, CommitFiles::Full(vec![source]), Rev::new(2))
        .await;
    let mut stale = request(
        CommitFiles::RerunServices {
            plan: preview.fingerprint,
        },
        CommitTarget::Revision,
    );
    stale.expected_rev = Some(Rev::new(1));
    f.commit(pkg, &stale).await.expect(StatusCode::CONFLICT);
    assert_eq!(f.history(pkg).await.len(), 1);
    f.close().await;
}

#[tokio::test]
async fn finish_is_idempotent_and_a_late_result_is_available_only_under_its_own_mark() {
    let f = Fixture::start().await;
    let pkg = &f.package;
    let first = active_run(&f).await;
    let claim = f.claim(&first).await;
    let attempt = attempt_path(&first, &claim);
    let manifest_path = format!("{attempt}/manifest");
    for token in [SERVICE_TOKEN, OTHER_RUNNER_TOKEN] {
        f.send(Method::GET, &manifest_path, token, Body::empty())
            .await
            .reject();
    }
    let wrong_attempt = format!(
        "/v1/runner/services/{}/{}/{}/manifest",
        first.id,
        claim.id,
        claim.attempt.number() + 1
    );
    f.send(Method::GET, &wrong_attempt, RUNNER_TOKEN, Body::empty())
        .await
        .reject();
    let other_shard = f.other_shard().await;
    send(
        &other_shard,
        Method::GET,
        &manifest_path,
        RUNNER_TOKEN,
        Body::empty(),
    )
    .await
    .expect(StatusCode::MISDIRECTED_REQUEST);
    f.send(Method::GET, "/v1/shard", RUNNER_TOKEN, Body::empty())
        .await
        .reject();
    let manifest = f.manifest(&attempt).await;
    assert_eq!(manifest.input.mark, first.mark);
    assert_eq!(manifest.input.srcmd5, first.srcmd5);
    assert_eq!(manifest.rev, first.rev);
    let input = &manifest.input;
    let mut wrong = input.clone();
    wrong.plan_digest = "0000000000000000000000000000000000000000000000000000000000000000"
        .parse()
        .expect("SHA-256");
    f.archive(&attempt, &wrong).await.reject();
    let reply = f.archive(&attempt, input).await;
    reply.expect(StatusCode::OK);
    let files = archive(&reply.body);
    assert_eq!(files.get("source.txt").copied(), Some(SOURCE));
    assert_eq!(files.get("_service").copied(), Some(ACTIVE));
    for invalid in [
        "0/no-buildtime.txt",
        "1/_link",
        "1/_service",
        "1/%2e%2e%2fescape.txt",
    ] {
        f.stage(&attempt, input, invalid, Body::from(OUTPUT))
            .await
            .reject();
    }
    f.stage(&attempt, input, "1/too-large.txt", Body::from(vec![0; 65]))
        .await
        .reject();
    let broken = Body::from_stream(stream::iter([
        Ok(Bytes::from_static(b"partial")),
        Err(io::Error::new(
            io::ErrorKind::ConnectionReset,
            "interrupted upload",
        )),
    ]));
    f.stage(&attempt, input, "1/generated.txt", broken)
        .await
        .reject();
    let output = f.output(&attempt, input, "1/generated.txt", OUTPUT).await;
    f.stage(&attempt, input, "2/generated.txt", Body::from(NEW_OUTPUT))
        .await
        .expect(StatusCode::CONFLICT);
    let trylocal = f
        .output(&attempt, input, "2/trylocal.txt", b"trylocal")
        .await;
    f.stage(
        &attempt,
        input,
        "3/exceeds-file-count.txt",
        Body::from(b"extra".as_slice()),
    )
    .await
    .reject();
    assert_eq!(output.size, OUTPUT.len() as u64);
    assert_eq!(output.md5.as_str(), "856df3920b8108e062d6a9f76907def6");
    assert_eq!(
        output.sha256.as_str(),
        "2652ed63cc07da76b7347f1361d50c76f159926c19a6ceb91ab09e0bcf7b171b"
    );
    let mut forged = output.clone();
    forged.size += 1;
    f.finish(&attempt, input, success(vec![forged, trylocal.clone()]))
        .await
        .reject();
    f.finish(
        &attempt,
        input,
        success(vec![output.clone(), output.clone()]),
    )
    .await
    .reject();
    assert!(
        f.tree(pkg, &mark_key(&first)).await.is_none(),
        "staging and rejected receipts cannot publish a result"
    );

    f.finish(
        &attempt,
        input,
        success(vec![output.clone(), trylocal.clone()]),
    )
    .await
    .expect(StatusCode::NO_CONTENT);
    f.finish(
        &attempt,
        input,
        success(vec![trylocal.clone(), output.clone()]),
    )
    .await
    .expect(StatusCode::NO_CONTENT);
    f.finish(&attempt, input, success(Vec::new()))
        .await
        .expect(StatusCode::CONFLICT);
    let mut misaddressed = ServiceFinishRequest {
        input: input.clone(),
        outcome: success(vec![output.clone(), trylocal]),
        project: manifest.project,
        package: manifest.package,
    };
    misaddressed.package = "other".parse().expect("another package name");
    f.send(
        Method::POST,
        &format!("{attempt}/finish"),
        RUNNER_TOKEN,
        json_body(&misaddressed),
    )
    .await
    .reject();
    misaddressed.package = pkg.name.clone();
    send(
        &other_shard,
        Method::POST,
        &format!("{attempt}/finish"),
        RUNNER_TOKEN,
        json_body(&misaddressed),
    )
    .await
    .expect(StatusCode::MISDIRECTED_REQUEST);
    let tree = f
        .tree(pkg, &mark_key(&first))
        .await
        .expect("published service tree");
    assert!(tree.iter().any(|entry| matches!(entry, TreeEntry::Pseudo { kind: PseudoEntry::LService, md5 } if md5.as_str() == first.srcmd5.as_str())));
    assert!(
        tree.iter().all(|entry| entry.name() != "/SERVICE"),
        "a result must not be mistaken for another pending input tree"
    );
    assert!(tree.iter().any(|entry| matches!(entry, TreeEntry::File { name, md5, sha256, size }
        if name.as_str() == GENERATED && *md5 == output.md5 && *sha256 == output.sha256 && *size == output.size)));
    let events = f.outbox().await;
    let settled: Vec<_> = events
        .iter()
        .filter(|event| event.kind == SourceServiceChangedV1::TYPE)
        .map(|event| {
            serde_json::from_value::<SourceServiceChangedV1>(event.payload.clone())
                .expect("service event")
        })
        .filter(|event| event.run_id == first.id)
        .collect();
    assert_eq!(
        settled.len(),
        2,
        "enqueue and settlement publish one event each; replay publishes none"
    );

    rerun(&f, Rev::new(1)).await;
    let second = f.run(pkg, Rev::new(2)).await;
    assert_ne!(first.mark, second.mark);
    let second_attempt = attempt_path(&second, &f.claim(&second).await);
    let second_manifest = f.manifest(&second_attempt).await;
    let reply = f.archive(&second_attempt, &second_manifest.input).await;
    reply.expect(StatusCode::OK);
    let files = archive(&reply.body);
    assert_eq!(files.get("source.txt").copied(), Some(SOURCE));
    assert_eq!(
        files
            .get(".old/_service:set_version:generated.txt")
            .copied(),
        Some(OUTPUT)
    );
    assert!(
        !files.contains_key(GENERATED),
        "previous generated output is not a current input file"
    );

    let third_src = rerun(&f, Rev::new(2)).await;
    let late = f
        .output(
            &second_attempt,
            &second_manifest.input,
            "3/generated.txt",
            NEW_OUTPUT,
        )
        .await;
    f.finish(&second_attempt, &second_manifest.input, success(vec![late]))
        .await
        .expect(StatusCode::NO_CONTENT);
    let historical = f.expand(pkg, second.srcmd5.clone()).await;
    assert_eq!(historical.xsrcmd5, mark_key(&second));
    assert!(historical.verifymd5.is_some());
    let current = f.expand(pkg, third_src.clone()).await;
    assert_eq!(current.xsrcmd5, third_src);
    assert!(
        current.verifymd5.is_none(),
        "pending HEAD must not fall back to a previous successful result"
    );
    assert_eq!(f.run(pkg, Rev::new(3)).await.state, RunState::Pending);
    assert_eq!(
        f.history(pkg).await.last().expect("current HEAD").srcmd5,
        third_src
    );
    f.close().await;
}

#[tokio::test]
async fn expired_attempt_cannot_finish_or_supply_the_retry_output() {
    let f = Fixture::start().await;
    let run = active_run(&f).await;
    let claim = f.claim(&run).await;
    let attempt = attempt_path(&run, &claim);
    let manifest = f.manifest(&attempt).await;
    let output = f
        .output(&attempt, &manifest.input, "1/generated.txt", OUTPUT)
        .await;
    f.queue()
        .renew(&claim, Duration::from_micros(1))
        .await
        .expect("shorten just this attempt's lease");
    f.archive(&attempt, &manifest.input).await.reject();
    f.stage(&attempt, &manifest.input, "1/stale.txt", Body::from(OUTPUT))
        .await
        .reject();
    f.finish(&attempt, &manifest.input, success(vec![output.clone()]))
        .await
        .reject();
    assert!(f.tree(&f.package, &mark_key(&run)).await.is_none());
    assert_eq!(
        services::reap_expired(f.db().pool(), 1)
            .await
            .expect("reap expired run"),
        1
    );

    // The durable queue chooses a 2.5–5 second first retry delay.
    let retry = tokio::time::timeout(Duration::from_secs(8), async {
        let queue = f.queue();
        loop {
            let mut ready = queue
                .claim(QUEUE, 1, LEASE, RUNNER)
                .await
                .expect("claim retry");
            if let Some(claim) = ready.pop() {
                break claim;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("expired work becomes claimable again");
    check_claim(&retry, &run);
    assert_ne!(retry.attempt, claim.attempt);
    let retry_path = attempt_path(&run, &retry);
    let retry_input = f.manifest(&retry_path).await.input;
    f.finish(&retry_path, &retry_input, success(vec![output.clone()]))
        .await
        .reject();
    f.finish(&attempt, &manifest.input, success(vec![output]))
        .await
        .reject();
    f.finish(
        &retry_path,
        &retry_input,
        ServiceFinishOutcome::Failed {
            reason: ServiceFailure::Verification,
        },
    )
    .await
    .expect(StatusCode::NO_CONTENT);
    let failed = f.run(&f.package, Rev::new(1)).await;
    assert_eq!(failed.state, RunState::Failed);
    assert_eq!(failed.error.as_deref(), Some("verification"));
    assert!(f.tree(&f.package, &mark_key(&run)).await.is_none());
    f.close().await;
}

#[tokio::test]
async fn deleted_package_attempt_is_fenced_from_the_recreated_package() {
    let f = Fixture::start().await;
    let old = active_run(&f).await;
    let old_path = attempt_path(&old, &f.claim(&old).await);
    let old_input = f.manifest(&old_path).await.input;
    let old_output = f
        .output(&old_path, &old_input, "1/generated.txt", OUTPUT)
        .await;

    let mut tx = f.db().pool().begin().await.expect("begin package deletion");
    PgPackages
        .soft_delete(&mut tx, f.package.id)
        .await
        .expect("archive old package");
    tx.commit().await.expect("publish package deletion");
    let replacement = f.create_package(&f.project, "pkg").await;
    let service = f.put(&replacement, "_service", ACTIVE).await;
    let source = f.put(&replacement, "source.txt", SOURCE).await;
    f.checked_in(
        &replacement,
        CommitFiles::Full(vec![source, service]),
        Rev::new(1),
    )
    .await;
    let new = f.run(&replacement, Rev::new(1)).await;
    assert_ne!(new.id, old.id);
    f.archive(&old_path, &old_input).await.reject();
    f.finish(&old_path, &old_input, success(vec![old_output.clone()]))
        .await
        .reject();
    let new_path = attempt_path(&new, &f.claim(&new).await);
    let new_input = f.manifest(&new_path).await.input;
    f.finish(&new_path, &new_input, success(vec![old_output]))
        .await
        .reject();
    assert!(f.tree(&replacement, &mark_key(&new)).await.is_none());
    let new_output = f
        .output(&new_path, &new_input, "1/generated.txt", NEW_OUTPUT)
        .await;
    f.finish(&new_path, &new_input, success(vec![new_output]))
        .await
        .expect(StatusCode::NO_CONTENT);
    assert_eq!(
        f.run(&replacement, Rev::new(1)).await.state,
        RunState::Succeeded
    );
    f.close().await;
}

#[tokio::test]
async fn restart_after_blob_promotion_preserves_the_live_receipt_without_publishing_early() {
    let mut f = Fixture::start().await;
    let run = active_run(&f).await;
    let path = attempt_path(&run, &f.claim(&run).await);
    let input = f.manifest(&path).await.input;
    let output = f.output(&path, &input, "1/generated.txt", OUTPUT).await;
    // Recreate the crash boundary: the immutable generated blob has reached
    // disk, but no result tree or terminal receipt made it to PostgreSQL.
    let promoted = f.put(&f.package, GENERATED, OUTPUT).await;
    assert_eq!(promoted.md5, output.md5);
    let key = mark_key(&run);
    assert!(f.tree(&f.package, &key).await.is_none());

    f.restart_storage().await;
    assert_eq!(
        f.run(&f.package, Rev::new(1)).await.state,
        RunState::Running
    );
    assert!(f.tree(&f.package, &key).await.is_none());
    f.finish(&path, &input, success(vec![output.clone()]))
        .await
        .expect(StatusCode::NO_CONTENT);
    let name = format!("{}/{GENERATED}", output.md5);
    let blob = f
        .send(
            Method::GET,
            &blob_path(&f.package, &name),
            SERVICE_TOKEN,
            Body::empty(),
        )
        .await;
    blob.expect(StatusCode::OK);
    assert_eq!(blob.body.as_ref(), OUTPUT);
    assert_eq!(
        f.run(&f.package, Rev::new(1)).await.state,
        RunState::Succeeded
    );
    f.close().await;
}

async fn active_run(f: &Fixture) -> ServiceRun {
    let pkg = &f.package;
    let source = f.put(pkg, "source.txt", SOURCE).await;
    let service = f.put(pkg, "_service", ACTIVE).await;
    f.checked_in(pkg, CommitFiles::Full(vec![source, service]), Rev::new(1))
        .await;
    f.run(pkg, Rev::new(1)).await
}

async fn rerun(f: &Fixture, previous: Rev) -> SrcMd5 {
    let preview = f.preview(&f.package).await;
    assert_eq!(preview.head, Some(previous));
    let mut request = request(
        CommitFiles::RerunServices {
            plan: preview.fingerprint,
        },
        CommitTarget::Revision,
    );
    request.expected_rev = Some(previous);
    let result = f.commit(&f.package, &request).await.json(StatusCode::OK);
    let PackageCommitResponse::Committed {
        revision, srcmd5, ..
    } = result
    else {
        panic!("rerun should commit exactly one marked revision: {result:?}");
    };
    assert_eq!(revision, Some(Rev::new(previous.get() + 1)));
    srcmd5
}

fn service_xml(version: &str, mode: &str) -> String {
    format!(
        r#"<services><service name="set_version" mode="{mode}"><param name="version">{version}</param></service></services>"#
    )
}

fn success(files: Vec<ServiceOutputFile>) -> ServiceFinishOutcome {
    ServiceFinishOutcome::Succeeded { files }
}

fn mark_key(run: &ServiceRun) -> SrcMd5 {
    run.mark.as_str().parse().expect("mark is a tree checksum")
}

fn archive(bytes: &[u8]) -> BTreeMap<&str, &[u8]> {
    fn align(offset: usize) -> usize {
        (offset + 3) & !3
    }

    let mut offset = 0;
    let mut files = BTreeMap::new();
    loop {
        let header = &bytes[offset..offset + 110];
        assert_eq!(&header[..6], b"070701", "newc header at byte {offset}");
        let field = |start| {
            let hex = std::str::from_utf8(&header[start..start + 8]).expect("ASCII newc field");
            usize::from_str_radix(hex, 16).expect("newc hexadecimal field")
        };
        let size = field(54);
        let name_len = field(94);
        let start = offset + 110;
        let name = &bytes[start..start + name_len];
        let name = std::str::from_utf8(name.strip_suffix(b"\0").expect("terminated newc name"))
            .expect("UTF-8 source filename");
        if name == "TRAILER!!!" {
            assert_eq!(size, 0, "trailer is not a regular archive file");
            return files;
        }
        let start = align(start + name_len);
        assert!(
            files.insert(name, &bytes[start..start + size]).is_none(),
            "duplicate archive entry {name}"
        );
        offset = align(start + size);
    }
}

#[tokio::test]
async fn rerun_freezes_old_output_from_before_an_in_flight_revision() {
    let f = Fixture::start().await;
    let first = active_run(&f).await;
    let first_path = attempt_path(&first, &f.claim(&first).await);
    let first_input = f.manifest(&first_path).await.input;
    let output = f
        .output(&first_path, &first_input, "1/generated.txt", OUTPUT)
        .await;
    f.finish(&first_path, &first_input, success(vec![output]))
        .await
        .expect(StatusCode::NO_CONTENT);

    rerun(&f, Rev::new(1)).await;
    let second = f.run(&f.package, Rev::new(2)).await;
    let second_path = attempt_path(&second, &f.claim(&second).await);
    let second_input = f.manifest(&second_path).await.input;
    rerun(&f, Rev::new(2)).await;

    // Finishing revision 2 after revision 3 was enqueued must not change its archive.
    let output = f
        .output(&second_path, &second_input, "1/generated.txt", NEW_OUTPUT)
        .await;
    f.finish(&second_path, &second_input, success(vec![output]))
        .await
        .expect(StatusCode::NO_CONTENT);

    let third = f.run(&f.package, Rev::new(3)).await;
    let third_path = attempt_path(&third, &f.claim(&third).await);
    let third_input = f.manifest(&third_path).await.input;
    let reply = f.archive(&third_path, &third_input).await;
    reply.expect(StatusCode::OK);
    assert_eq!(
        archive(&reply.body),
        BTreeMap::from([
            (".old/_service:set_version:generated.txt", OUTPUT),
            ("_service", ACTIVE),
            ("source.txt", SOURCE),
        ]),
        "revision 3 must contain revision 1's generated file only under .old/"
    );
    f.close().await;
}
