use obsr_db::source::meta::FlagSpec;
use obsr_model::types::{FlagKind, FlagState};

use super::*;

struct ProtectedByDefault {
    expected_new_project: bool,
}

impl ServiceAccess for ProtectedByDefault {
    fn check<'a>(&'a self, _: &'a ProjectName, _: Option<&'a PackageName>) -> SourceFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }
}

impl CollaborationAccess for ProtectedByDefault {
    fn protect_new_branch_project(&self) -> bool {
        true
    }

    fn check_target<'a>(&'a self, preview: &'a MutationPreview) -> SourceFuture<'a, ()> {
        Box::pin(async move {
            assert_eq!(preview.project_id.is_none(), self.expected_new_project);
            assert_eq!(preview.new_project_noaccess, self.expected_new_project);
            Ok(())
        })
    }

    fn check_candidate<'a>(
        &'a self,
        candidate: &'a CollaborationCandidate<'_>,
    ) -> SourceFuture<'a, ()> {
        Box::pin(async move {
            assert_absent_aggregate(candidate);
            Ok(())
        })
    }
}

#[tokio::test]
async fn branch_instance_policy_only_protects_new_projects() -> anyhow::Result<()> {
    let f = Fixture::start().await?;
    let source = address("Origin", "pkg");
    let new = address("NewBranchProject", "pkg");
    let existing = address("ExistingBranchProject", "pkg");
    let noaccess = address("ExistingBranchProject", "forbidden");
    f.project(&source.project, &ProjectMetaSpec::default())
        .await?;
    f.project(&existing.project, &ProjectMetaSpec::default())
        .await?;
    f.package(&source, &PackageMetaSpec::default()).await?;
    f.put(&source, "file.txt", EARLY, UploadTarget::Commit)
        .await?;

    let new_result = f
        .service
        .branch_sources(
            branch_to(&source, &new),
            commit(&f.user),
            &Renderer,
            &ProtectedByDefault {
                expected_new_project: true,
            },
        )
        .await?;
    assert_eq!(new_result.target, new);
    assert_eq!(
        f.service.project_meta(&new.project).await?.children.flags,
        [FlagSpec {
            kind: FlagKind::Access,
            state: FlagState::Disable,
            repository: None,
            arch: None,
        }]
    );

    let before = f.project_snapshot(&existing.project).await?;
    let allow_existing = ProtectedByDefault {
        expected_new_project: false,
    };
    f.service
        .branch_sources(
            branch_to(&source, &existing),
            commit(&f.user),
            &Renderer,
            &allow_existing,
        )
        .await?;
    let error = f
        .service
        .branch_sources(
            BranchOptions {
                noaccess: true,
                ..branch_to(&source, &noaccess)
            },
            commit(&f.user),
            &Renderer,
            &allow_existing,
        )
        .await
        .expect_err("explicit noaccess cannot protect an existing project");
    assert_eq!(
        (error.kind, error.code.as_str()),
        (SourceErrorKind::Forbidden, "create_project_no_permission")
    );
    assert_eq!(f.project_snapshot(&existing.project).await?, before);
    assert!(
        f.service
            .list_packages(&existing.project, Visibility::Live)
            .await?
            .iter()
            .all(|package| package.name != noaccess.package)
    );
    f.close().await;
    Ok(())
}

struct CreateProjectAtApproval<'a>(&'a Fixture);

impl ServiceAccess for CreateProjectAtApproval<'_> {
    fn check<'a>(&'a self, _: &'a ProjectName, _: Option<&'a PackageName>) -> SourceFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }
}

impl CollaborationAccess for CreateProjectAtApproval<'_> {
    fn protect_new_branch_project(&self) -> bool {
        true
    }

    fn check_target<'a>(&'a self, preview: &'a MutationPreview) -> SourceFuture<'a, ()> {
        Box::pin(async move {
            assert!(preview.project_id.is_none() && preview.new_project_noaccess);
            self.0
                .project(&preview.target.project, &ProjectMetaSpec::default())
                .await
                .expect("concurrent writer creates the target project");
            Ok(())
        })
    }

    fn check_candidate<'a>(
        &'a self,
        candidate: &'a CollaborationCandidate<'_>,
    ) -> SourceFuture<'a, ()> {
        Box::pin(async move {
            assert_absent_aggregate(candidate);
            Ok(())
        })
    }
}

#[tokio::test]
async fn branch_does_not_switch_from_protected_creation_to_existing_project() -> anyhow::Result<()>
{
    let f = Fixture::start().await?;
    let source = address("Origin", "pkg");
    let target = address("ConcurrentBranchProject", "pkg");
    f.project(&source.project, &ProjectMetaSpec::default())
        .await?;
    f.package(&source, &PackageMetaSpec::default()).await?;
    f.put(&source, "file.txt", EARLY, UploadTarget::Commit)
        .await?;

    let error = f
        .service
        .branch_sources(
            branch_to(&source, &target),
            commit(&f.user),
            &Renderer,
            &CreateProjectAtApproval(&f),
        )
        .await
        .expect_err("target creation changed the protection that was approved");
    assert_eq!(error.kind, SourceErrorKind::Conflict);
    assert_eq!(
        f.service.project_meta(&target.project).await?,
        ProjectMetaSpec::default()
    );
    assert!(
        f.service
            .list_packages(&target.project, Visibility::Live)
            .await?
            .is_empty()
    );
    f.close().await;
    Ok(())
}
