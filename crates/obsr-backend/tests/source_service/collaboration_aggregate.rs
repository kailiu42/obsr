use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};

use obsr_db::source::meta::RepositorySpec;
use obsr_db::source::revisions::{PgSources, SourceRepository};

use super::*;

const MANIFEST: &[u8] = br#"<aggregatelist><aggregate project="Upstream">
    <package>input:flavor</package></aggregate></aggregatelist>"#;
const LATER_MANIFEST: &[u8] = br#"<aggregatelist/>"#;
const WILDCARD_MANIFEST: &[u8] =
    br#"<aggregatelist><aggregate project="Upstream"><nosources/></aggregate></aggregatelist>"#;
const DESTINATION_MANIFEST: &[u8] = br#"<aggregatelist><aggregate><package>input</package>
    <repository source="producer" target="consumer"/></aggregate></aggregatelist>"#;
const LINK: &[u8] = br#"<link package="base"/>"#;
const RACE_FILE: &str = "concurrent.txt";
const STANDARD_MAPPING: Mapping<'static> = (
    "Upstream",
    Some("standard"),
    Some("standard"),
    Some(true),
    Some(true),
);

#[tokio::test]
async fn copy_authorizes_the_pinned_manifest_not_current_head() -> anyhow::Result<()> {
    let f = Fixture::start().await?;
    let (source, input) = aggregate_source(&f).await?;
    let input_id = f.package_id(&input).await?;
    let target = address("Destination", "copy");
    let target_meta = project_meta(vec![repository("standard", vec![])]);
    f.project(&target.project, &target_meta).await?;
    let later = f
        .service
        .upload_file(
            &source.project,
            &source.package,
            upload(
                &"_aggregate".parse()?,
                UploadTarget::Commit,
                commit(&f.user),
            ),
            body([LATER_MANIFEST]),
        )
        .await?
        .blob;
    let access = Approval::new(Decision::Allow, |candidate: &CollaborationCandidate<'_>| {
        assert_eq!(candidate.target(), &target);
        assert!(candidate.project_id().is_some());
        assert!(candidate.package_id().is_none());
        assert_eq!(candidate.project_meta(), &target_meta);
        assert_manifest(candidate, MANIFEST);
        assert_eq!(
            candidate
                .read_aggregate(&later.sha256)
                .expect_err("a different committed manifest was not approved")
                .kind,
            SourceErrorKind::NotFound
        );
        assert_input(candidate, &input, "input:flavor", input_id);
        assert_eq!(repository_mappings(candidate), [STANDARD_MAPPING]);
    });
    f.service
        .copy_sources(
            CopyOptions {
                orev: Some("1".parse()?),
                ..copy(&source, &target)
            },
            commit(&f.user),
            &Renderer,
            &access,
        )
        .await?;
    access.assert_checked();
    assert_eq!(
        f.read(&target, "_aggregate", &ReadOptions::default())
            .await?,
        MANIFEST
    );
    assert_eq!(
        f.read(&source, "_aggregate", &ReadOptions::default())
            .await?,
        LATER_MANIFEST
    );
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn branch_authorizes_manifest_against_new_and_updated_project_meta() -> anyhow::Result<()> {
    let f = Fixture::start().await?;
    let (source, input) = aggregate_source(&f).await?;
    let input_id = f.package_id(&input).await?;
    let existing = address("ExistingBranch", "branch");
    let legacy = repository("legacy", vec![]);
    let mut existing_meta = project_meta(vec![legacy.clone()]);
    existing_meta.fields.title = "Existing metadata".into();
    f.project(&existing.project, &existing_meta).await?;
    let inherited = repository(
        "standard",
        vec![path(RepositoryPathKind::Path, "Origin", "standard")],
    );

    for (target, exists) in [(address("NewBranch", "branch"), false), (existing, true)] {
        let repos = if exists {
            vec![inherited.clone(), legacy.clone()]
        } else {
            vec![inherited.clone()]
        };
        let access = Approval::new(Decision::Allow, |candidate: &CollaborationCandidate<'_>| {
            assert_eq!(candidate.target(), &target);
            assert_eq!(candidate.project_id().is_some(), exists);
            assert!(candidate.package_id().is_none());
            let meta = candidate.project_meta();
            assert_repositories(meta, &repos);
            let mut mappings = repository_mappings(candidate).into_iter();
            if exists {
                assert_eq!(meta.fields, existing_meta.fields);
                assert_eq!(
                    mappings.next(),
                    Some((
                        "Upstream",
                        Some("legacy"),
                        Some("legacy"),
                        Some(false),
                        Some(true)
                    ))
                );
            } else {
                assert_eq!(
                    meta.children.people,
                    [PersonSpec {
                        login: f.user.clone(),
                        role: LocalRole::Maintainer,
                    }]
                );
            }
            assert_manifest(candidate, MANIFEST);
            assert_input(candidate, &input, "input:flavor", input_id);
            assert!(mappings.eq([STANDARD_MAPPING]));
        });
        f.service
            .branch_sources(
                BranchOptions {
                    add_repositories: true,
                    ..branch_to(&source, &target)
                },
                commit(&f.user),
                &Renderer,
                &access,
            )
            .await?;
        access.assert_checked();
        assert_repositories(&f.service.project_meta(&target.project).await?, &repos);
        assert_eq!(f.read(&target, "_aggregate", &expanded()).await?, MANIFEST);
    }
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn copy_authorizes_effective_link_manifest_with_destination_defaults() -> anyhow::Result<()> {
    let f = Fixture::start().await?;
    let base = address("Origin", "base");
    let linked = address("Origin", "linked");
    let target = address("Destination", "copy");
    let input = address("Destination", "input");
    f.project(&base.project, &ProjectMetaSpec::default())
        .await?;
    f.project(
        &target.project,
        &project_meta(vec![
            repository("consumer", vec![]),
            repository("producer", vec![]),
        ]),
    )
    .await?;
    for package in [&base, &linked, &input] {
        f.package(package, &PackageMetaSpec::default()).await?;
    }
    f.put(
        &base,
        "_aggregate",
        DESTINATION_MANIFEST,
        UploadTarget::Commit,
    )
    .await?;
    f.put(&input, "input.txt", EARLY, UploadTarget::Commit)
        .await?;
    // An explicit project keeps the raw copy's relative package link on the same base.
    let explicit_link = br#"<link project="Origin" package="base"/>"#;
    f.put(&linked, "_link", explicit_link, UploadTarget::Commit)
        .await?;
    let input_id = f.package_id(&input).await?;
    let access = Approval::new(Decision::Allow, |candidate: &CollaborationCandidate<'_>| {
        assert_manifest(candidate, DESTINATION_MANIFEST);
        assert_input(candidate, &input, "input", input_id);
        assert_eq!(
            repository_mappings(candidate),
            [
                (
                    "Destination",
                    Some("producer"),
                    Some("consumer"),
                    Some(true),
                    Some(true)
                ),
                (
                    "Destination",
                    Some("producer"),
                    Some("producer"),
                    Some(true),
                    Some(true)
                ),
            ]
        );
    });
    f.service
        .copy_sources(copy(&linked, &target), commit(&f.user), &Renderer, &access)
        .await?;
    access.assert_checked();
    assert_eq!(
        f.read(&target, "_link", &ReadOptions::default()).await?,
        explicit_link
    );
    assert_eq!(
        f.read(&target, "_aggregate", &expanded()).await?,
        DESTINATION_MANIFEST
    );
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn copy_asks_for_approval_even_without_an_aggregate() -> anyhow::Result<()> {
    let f = Fixture::start().await?;
    let source = address("Origin", "pkg");
    let target = address("Destination", "copy");
    for project in [&source.project, &target.project] {
        f.project(project, &ProjectMetaSpec::default()).await?;
    }
    f.package(&source, &PackageMetaSpec::default()).await?;
    f.put(&source, "file.txt", EARLY, UploadTarget::Commit)
        .await?;
    let access = Approval::new(Decision::Allow, |candidate: &CollaborationCandidate<'_>| {
        assert_eq!(candidate.target(), &target);
        assert_absent_aggregate(candidate);
    });
    f.service
        .copy_sources(copy(&source, &target), commit(&f.user), &Renderer, &access)
        .await?;
    access.assert_checked();
    assert_eq!(
        f.read(&target, "file.txt", &ReadOptions::default()).await?,
        EARLY
    );
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn denying_aggregate_approval_leaves_existing_target_and_new_targets_untouched()
-> anyhow::Result<()> {
    let f = Fixture::start().await?;
    let (source, _) = aggregate_source(&f).await?;
    let target = address("Destination", "existing");
    f.project(&target.project, &ProjectMetaSpec::default())
        .await?;
    f.package(&target, &PackageMetaSpec::default()).await?;
    f.put(&target, "target.txt", EARLY, UploadTarget::Commit)
        .await?;
    let target_id = f.package_id(&target).await?;
    let history = f.service.history(&target.project, &target.package).await?;
    let metadata = f.project_snapshot(&target.project).await?;
    let before = write_state(&f, Some(target_id)).await?;
    let access = Approval::new(Decision::Deny, |candidate: &CollaborationCandidate<'_>| {
        assert_eq!(candidate.target(), &target);
        assert!(candidate.project_id().is_some());
        assert_eq!(candidate.package_id(), Some(target_id));
        assert_manifest(candidate, MANIFEST);
    });
    assert_denied(
        f.service
            .copy_sources(copy(&source, &target), commit(&f.user), &Renderer, &access)
            .await
            .expect_err("candidate denial must stop replacement"),
    );
    access.assert_checked();
    assert_eq!(f.package_id(&target).await?, target_id);
    assert_eq!(
        f.service.history(&target.project, &target.package).await?,
        history
    );
    assert_eq!(
        f.read(&target, "target.txt", &ReadOptions::default())
            .await?,
        EARLY
    );
    assert_eq!(write_state(&f, Some(target_id)).await?, before);

    for (missing, project_exists) in [
        (address("NewBranch", "branch"), false),
        (address("Destination", "branch"), true),
    ] {
        let access = Approval::new(Decision::Deny, |candidate: &CollaborationCandidate<'_>| {
            assert_eq!(candidate.target(), &missing);
            assert_eq!(candidate.project_id().is_some(), project_exists);
            assert!(candidate.package_id().is_none());
            assert!(!candidate.project_meta().children.repositories.is_empty());
            assert_manifest(candidate, MANIFEST);
        });
        assert_denied(
            f.service
                .branch_sources(
                    BranchOptions {
                        add_repositories: true,
                        ..branch_to(&source, &missing)
                    },
                    commit(&f.user),
                    &Renderer,
                    &access,
                )
                .await
                .expect_err("candidate denial must stop project or package creation"),
        );
        access.assert_checked();
        if project_exists {
            assert_eq!(f.project_snapshot(&target.project).await?, metadata);
            assert!(
                f.service
                    .list_packages(&target.project, Visibility::Live)
                    .await?
                    .iter()
                    .all(|package| package.name != missing.package)
            );
        } else {
            assert_no_project(&f, &missing.project).await;
        }
        assert_eq!(write_state(&f, Some(target_id)).await?, before);
    }
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn branch_conflicts_if_an_aggregate_input_is_replaced_or_its_repository_changes()
-> anyhow::Result<()> {
    let f = Fixture::start().await?;
    let (source, input) = aggregate_source(&f).await?;
    for change in [
        Change::ReplaceInput(&input),
        Change::RemoveRepositories(&input.project),
    ] {
        let input_id = f.package_id(&input).await?;
        let target = address("NewBranch", "branch");
        let access = Approval::new(
            Decision::Change(&f, change, None),
            |candidate: &CollaborationCandidate<'_>| {
                assert_manifest(candidate, MANIFEST);
                assert_input(candidate, &input, "input:flavor", input_id);
                assert_eq!(repository_mappings(candidate), [STANDARD_MAPPING]);
            },
        );
        assert_stale(
            f.service
                .branch_sources(
                    branch_to(&source, &target),
                    commit(&f.user),
                    &Renderer,
                    &access,
                )
                .await
                .expect_err("branch must not apply against changed aggregate inputs"),
        );
        access.assert_checked();
        match change {
            Change::ReplaceInput(_) => assert_ne!(f.package_id(&input).await?, input_id),
            Change::RemoveRepositories(project) => {
                assert!(
                    f.service
                        .project_meta(project)
                        .await?
                        .children
                        .repositories
                        .is_empty()
                );
            }
            _ => unreachable!("only input replacement and repository changes are used"),
        }
        assert_no_project(&f, &target.project).await;
        assert_eq!(&write_state(&f, None).await?, access.after_change());
    }
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn branch_conflicts_if_a_wildcard_aggregate_gains_a_producer() -> anyhow::Result<()> {
    let f = Fixture::start().await?;
    let (source, input) = aggregate_source(&f).await?;
    f.put(
        &source,
        "_aggregate",
        WILDCARD_MANIFEST,
        UploadTarget::Commit,
    )
    .await?;
    let input_id = f.package_id(&input).await?;
    let added = address("Upstream", "added");
    let target = address("NewBranch", "branch");
    let access = Approval::new(
        Decision::Change(&f, Change::CreateInput(&added), None),
        |candidate: &CollaborationCandidate<'_>| {
            assert_manifest(candidate, WILDCARD_MANIFEST);
            assert_input(candidate, &input, "input", input_id);
        },
    );
    assert_stale(
        f.service
            .branch_sources(
                branch_to(&source, &target),
                commit(&f.user),
                &Renderer,
                &access,
            )
            .await
            .expect_err("branch must not introduce a producer absent from its approved wildcard"),
    );
    access.assert_checked();
    assert_eq!(
        f.read(&added, "input.txt", &ReadOptions::default()).await?,
        EARLY
    );
    assert_no_project(&f, &target.project).await;
    assert_eq!(&write_state(&f, None).await?, access.after_change());
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn raw_copy_conflicts_if_the_effective_link_base_changes_during_approval()
-> anyhow::Result<()> {
    let f = Fixture::start().await?;
    let (base, input) = aggregate_source(&f).await?;
    let linked = address("Origin", "linked");
    let target = address("Origin", "copy");
    f.package(&linked, &PackageMetaSpec::default()).await?;
    f.put(&linked, "_link", LINK, UploadTarget::Commit).await?;
    let input_id = f.package_id(&input).await?;
    let access = Approval::new(
        Decision::Change(&f, Change::Put(&base, UploadTarget::Commit), None),
        |candidate: &CollaborationCandidate<'_>| {
            assert_manifest(candidate, MANIFEST);
            assert_input(candidate, &input, "input:flavor", input_id);
        },
    );
    assert_stale(
        f.service
            .copy_sources(copy(&linked, &target), commit(&f.user), &Renderer, &access)
            .await
            .expect_err("a raw link's effective source changed after candidate preparation"),
    );
    access.assert_checked();
    assert_eq!(
        f.read(&base, RACE_FILE, &ReadOptions::default()).await?,
        LATE
    );
    assert!(
        f.service
            .list_packages(&target.project, Visibility::Live)
            .await?
            .iter()
            .all(|package| package.name != target.package)
    );
    assert_eq!(&write_state(&f, None).await?, access.after_change());
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn branch_conflicts_if_target_head_or_upload_changes_during_approval() -> anyhow::Result<()> {
    let f = Fixture::start().await?;
    let (source, _) = aggregate_source(&f).await?;
    for (project, destination) in [
        ("HeadRace", UploadTarget::Commit),
        ("UploadRace", UploadTarget::Upload),
    ] {
        let target = address(project, "branch");
        f.project(&target.project, &ProjectMetaSpec::default())
            .await?;
        f.package(&target, &PackageMetaSpec::default()).await?;
        f.put(&target, "target.txt", EARLY, UploadTarget::Commit)
            .await?;
        let target_id = f.package_id(&target).await?;
        let metadata = f.project_snapshot(&target.project).await?;
        let access = Approval::new(
            Decision::Change(&f, Change::Put(&target, destination), Some(target_id)),
            |candidate: &CollaborationCandidate<'_>| {
                assert_eq!(candidate.target(), &target);
                assert_eq!(candidate.package_id(), Some(target_id));
                assert!(!candidate.project_meta().children.repositories.is_empty());
                assert_manifest(candidate, MANIFEST);
            },
        );
        assert_stale(
            f.service
                .branch_sources(
                    BranchOptions {
                        force: true,
                        add_repositories: true,
                        ..branch_to(&source, &target)
                    },
                    commit(&f.user),
                    &Renderer,
                    &access,
                )
                .await
                .expect_err("branch cannot overwrite a concurrent target write"),
        );
        access.assert_checked();
        assert_eq!(f.package_id(&target).await?, target_id);
        assert_eq!(f.project_snapshot(&target.project).await?, metadata);
        assert_eq!(
            f.read(&target, RACE_FILE, &ReadOptions::default()).await?,
            LATE
        );
        assert_eq!(
            f.read(&target, "target.txt", &ReadOptions::default())
                .await?,
            EARLY
        );
        let history = f.service.history(&target.project, &target.package).await?;
        let uploaded = destination == UploadTarget::Upload;
        assert_eq!(
            history.revisions.last().map(|row| row.rev),
            Some(Rev::new(if uploaded { 1 } else { 2 }))
        );
        let after = access.after_change();
        assert_eq!(after.upload.is_some(), uploaded);
        assert_eq!(&write_state(&f, Some(target_id)).await?, after);
    }
    f.close().await;
    Ok(())
}

async fn aggregate_source(f: &Fixture) -> anyhow::Result<(SourcePackage, SourcePackage)> {
    let source = address("Origin", "base");
    let input = address("Upstream", "input");
    for package in [&source, &input] {
        f.project(
            &package.project,
            &project_meta(vec![repository("standard", vec![])]),
        )
        .await?;
        f.package(package, &PackageMetaSpec::default()).await?;
    }
    f.put(&input, "input.txt", EARLY, UploadTarget::Commit)
        .await?;
    f.put(&source, "_aggregate", MANIFEST, UploadTarget::Commit)
        .await?;
    Ok((source, input))
}

fn expanded() -> ReadOptions {
    ReadOptions {
        expand: true,
        ..ReadOptions::default()
    }
}

fn assert_manifest(candidate: &CollaborationCandidate<'_>, expected: &[u8]) {
    let info = candidate
        .aggregate()
        .expect("a manifest is part of the candidate");
    assert_eq!(info.size, expected.len() as u64);
    assert_eq!(
        candidate
            .read_aggregate(info.sha256)
            .expect("read bound manifest"),
        expected,
    );
}

fn assert_repositories(meta: &ProjectMetaSpec, expected: &[RepositorySpec]) {
    let actual = &meta.children.repositories;
    assert_eq!(actual.len(), expected.len());
    assert!(expected.iter().all(|repo| actual.contains(repo)));
}

fn assert_input(
    candidate: &CollaborationCandidate<'_>,
    input: &SourcePackage,
    selector: &str,
    id: i64,
) {
    assert!(
        candidate
            .inputs()
            .map(|(project, name)| (project.as_str(), name.as_str()))
            .eq([(input.project.as_str(), selector)]),
        "approval did not receive the selected aggregate input name"
    );
    assert!(
        candidate.observations().any(|input_observation| {
            input_observation.project == input.project
                && input_observation.package.as_ref() == Some(&input.package)
                && input_observation.project_id.is_some()
                && input_observation.package_id == Some(id)
                && input_observation.selections.iter().any(|selected| {
                    selected.selector == "latest" && selected.rev == Some(Rev::new(1))
                })
        }),
        "approval did not receive the selected aggregate input revision"
    );
}

type Mapping<'a> = (
    &'a str,
    Option<&'a str>,
    Option<&'a str>,
    Option<bool>,
    Option<bool>,
);

fn repository_mappings<'a>(candidate: &'a CollaborationCandidate<'_>) -> Vec<Mapping<'a>> {
    let mut mappings: Vec<_> = candidate
        .repositories()
        .map(|repo| {
            (
                repo.project.as_str(),
                repo.source.map(|name| name.as_str()),
                repo.target.map(|name| name.as_str()),
                repo.source_exists,
                repo.target_exists,
            )
        })
        .collect();
    mappings.sort_unstable();
    mappings
}

fn assert_denied(error: SourceServiceError) {
    assert_eq!(
        (error.kind, error.code.as_str()),
        (SourceErrorKind::Forbidden, "aggregate_denied")
    );
}

fn assert_stale(error: SourceServiceError) {
    assert_eq!(
        (error.kind, error.code.as_str()),
        (SourceErrorKind::Conflict, "stale_revision")
    );
}

async fn assert_no_project(f: &Fixture, project: &ProjectName) {
    assert_eq!(
        f.service
            .project_meta(project)
            .await
            .expect_err("the unsuccessful mutation published its project")
            .kind,
        SourceErrorKind::NotFound
    );
}

#[derive(Debug, PartialEq, Eq)]
struct WriteState {
    upload: Option<SrcMd5>,
    projects: i64,
    packages: i64,
    revisions: i64,
    trees: i64,
    metadata: i64,
    service_runs: i64,
    events: i64,
}

async fn write_state(f: &Fixture, target_id: Option<i64>) -> anyhow::Result<WriteState> {
    let mut conn = f.db.db().pool().acquire().await?;
    let upload = match target_id {
        Some(id) => PgSources.get_upload(&mut conn, id).await?,
        None => None,
    };
    let (projects, packages, revisions, trees, metadata, service_runs, events) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM projects),
                (SELECT count(*) FROM packages),
                (SELECT count(*) FROM source_revisions),
                (SELECT count(*) FROM source_trees),
                (SELECT count(*) FROM meta_revisions),
                (SELECT count(*) FROM source_service_runs),
                (SELECT count(*) FROM events)",
    )
    .fetch_one(&mut *conn)
    .await?;
    Ok(WriteState {
        upload,
        projects,
        packages,
        revisions,
        trees,
        metadata,
        service_runs,
        events,
    })
}

#[derive(Clone, Copy)]
enum Change<'a> {
    CreateInput(&'a SourcePackage),
    ReplaceInput(&'a SourcePackage),
    RemoveRepositories(&'a ProjectName),
    Put(&'a SourcePackage, UploadTarget),
}

impl Change<'_> {
    async fn apply(self, f: &Fixture) -> anyhow::Result<()> {
        match self {
            Self::CreateInput(input) | Self::ReplaceInput(input) => {
                if matches!(self, Self::ReplaceInput(_)) {
                    f.service
                        .delete_package(&input.project, &input.package)
                        .await?;
                }
                f.package(input, &PackageMetaSpec::default()).await?;
                f.put(input, "input.txt", EARLY, UploadTarget::Commit)
                    .await?;
            }
            Self::RemoveRepositories(project) => {
                let spec = ProjectMetaSpec::default();
                let xml = Renderer.project(project, &spec)?;
                f.service
                    .put_project_meta(project, meta_update(&spec, xml.as_bytes(), &f.user))
                    .await?;
            }
            Self::Put(package, destination) => f.put(package, RACE_FILE, LATE, destination).await?,
        }
        Ok(())
    }
}

enum Decision<'a> {
    Allow,
    Deny,
    Change(&'a Fixture, Change<'a>, Option<i64>),
}

struct Approval<'a, F> {
    inspect: F,
    decision: Decision<'a>,
    checked: AtomicBool,
    after_change: OnceLock<WriteState>,
}

impl<'a, F> Approval<'a, F> {
    fn new(decision: Decision<'a>, inspect: F) -> Self {
        Self {
            inspect,
            decision,
            checked: AtomicBool::new(false),
            after_change: OnceLock::new(),
        }
    }

    fn assert_checked(&self) {
        assert!(
            self.checked.load(Ordering::Relaxed),
            "candidate approval was not called"
        );
    }

    fn after_change(&self) -> &WriteState {
        self.after_change
            .get()
            .expect("callback recorded the concurrent writer's state")
    }
}

impl<F: Sync> ServiceAccess for Approval<'_, F> {
    fn check<'a>(&'a self, _: &'a ProjectName, _: Option<&'a PackageName>) -> SourceFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }
}

impl<F: Fn(&CollaborationCandidate<'_>) + Sync> CollaborationAccess for Approval<'_, F> {
    fn check_target<'a>(&'a self, _: &'a MutationPreview) -> SourceFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }

    fn check_candidate<'a>(
        &'a self,
        candidate: &'a CollaborationCandidate<'_>,
    ) -> SourceFuture<'a, ()> {
        Box::pin(async move {
            assert!(
                !self.checked.swap(true, Ordering::Relaxed),
                "approval must not be retried"
            );
            (self.inspect)(candidate);
            match self.decision {
                Decision::Allow => Ok(()),
                Decision::Deny => Err(SourceServiceError::new(
                    SourceErrorKind::Forbidden,
                    "aggregate_denied",
                    "aggregate denied",
                )),
                Decision::Change(f, change, target_id) => {
                    change.apply(f).await.expect("concurrent writer succeeds");
                    self.after_change
                        .set(
                            write_state(f, target_id)
                                .await
                                .expect("observe only the concurrent write"),
                        )
                        .expect("one concurrent write per approval");
                    Ok(())
                }
            }
        })
    }
}
