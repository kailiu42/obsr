use obsr_db::build::Target;
use obsr_db::build::binaries::{BinaryRepository, PgBinaries};
use obsr_db::build::jobs::BuildJobState;
use obsr_db::build::prpa_state::{PackageStatus, PgPrpaState, PrpaStateRepository};
use obsr_db::build::scheduling::TargetJob;
use obsr_db::publish::{PgPublishedRepos, PublishInputs, PublishState, PublishedRepoRepository};
use obsr_model::types::{Arch, PackageCode, RepoStateCode, WaitReason};
use obsr_model::xml::result::RepositoryResult;
use sqlx::PgConnection;

use crate::{BackendError, build_targets};

pub(super) fn job(status: &mut PackageStatus, job: &TargetJob) {
    if status.code != PackageCode::Scheduled {
        return;
    }
    match job.state {
        BuildJobState::Scheduled => {
            if let Some(seconds) = job.badhost_wait_seconds {
                status.details = Some(format!(
                    "badhost: all eligible workers cooling down; retry in {seconds}s"
                ));
            } else if let Some(reason) = job.wait_reason {
                let detail = match reason {
                    WaitReason::NoWorker => "no worker available for this architecture",
                    WaitReason::Isolation => "no worker meets the isolation policy",
                    WaitReason::WorkerPool => "no worker available in the required pool",
                    WaitReason::Capabilities => "no worker provides the required capabilities",
                    WaitReason::Capacity => "no worker has enough capacity for this build",
                    WaitReason::Combined => "no worker meets all policy requirements",
                };
                status.details = Some(detail.to_owned());
            }
        }
        BuildJobState::Dispatched => status.code = PackageCode::Dispatching,
        BuildJobState::Building => {
            status.code = PackageCode::Building;
            status.details = job
                .worker_id
                .as_ref()
                .map(|worker| format!("building on {worker}"));
        }
        BuildJobState::Signing => status.code = PackageCode::Signing,
        BuildJobState::Finished | BuildJobState::Done => {
            status.code = PackageCode::Finished;
            status.details = job.result.as_ref().map(ToString::to_string);
        }
        BuildJobState::Cancelled | BuildJobState::Failed => {}
    }
}

pub(super) async fn publication(
    conn: &mut PgConnection,
    repository_id: i64,
    results: &mut [RepositoryResult],
    selected: Option<&Arch>,
) -> Result<(), BackendError> {
    let eligible =
        |row: &RepositoryResult| row.code == Some(RepoStateCode::Finished) && row.details.is_none();
    if !results.iter().any(eligible) {
        return Ok(());
    }
    let Some(row) = PgPublishedRepos.get(conn, repository_id).await? else {
        return Ok(());
    };
    let code = match row.state {
        PublishState::Publishing => RepoStateCode::Publishing,
        PublishState::Failed => RepoStateCode::PublishFailed,
        PublishState::Unpublished => RepoStateCode::Unpublished,
        PublishState::Published => {
            for result in results
                .iter()
                .filter(|r| r.code == Some(RepoStateCode::Finished))
            {
                let target = Target {
                    repository_id,
                    arch: result.arch.clone(),
                };
                if !covered(conn, &target, &row.inputs).await? {
                    return Ok(());
                }
            }
            // An arch filter narrows the response, not the scope of a snapshot.
            if let Some(selected) = selected {
                let first = &results[0];
                let siblings =
                    build_targets::targets(conn, &first.project, Some(&first.repository), None)
                        .await?;
                for (_, sibling) in siblings {
                    if &sibling.arch != selected
                        && PgPrpaState
                            .load(conn, &sibling)
                            .await?
                            .is_some_and(|state| state.content.state == RepoStateCode::Finished)
                        && !covered(conn, &sibling, &row.inputs).await?
                    {
                        return Ok(());
                    }
                }
            }
            RepoStateCode::Published
        }
    };
    for result in results.iter_mut().filter(|r| eligible(r)) {
        result.code = Some(code.clone());
        result.state = Some(code.clone());
        if row.state == PublishState::Failed {
            result.details.clone_from(&row.last_error);
        }
    }
    Ok(())
}

async fn covered(
    conn: &mut PgConnection,
    target: &Target,
    inputs: &PublishInputs,
) -> Result<bool, BackendError> {
    let Some(&input) = inputs.get(&target.arch) else {
        return Ok(false);
    };
    Ok(input >= PgBinaries.full_generation(conn, target).await?)
}
