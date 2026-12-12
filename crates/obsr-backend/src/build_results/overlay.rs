use obsr_db::build::jobs::BuildJobState;
use obsr_db::build::prpa_state::PackageStatus;
use obsr_db::build::scheduling::TargetJob;
use obsr_db::publish::{PublishState, PublishedRepo};
use obsr_model::types::{PackageCode, RepoStateCode};

pub(super) fn job(status: &mut PackageStatus, job: &TargetJob) {
    if status.code != PackageCode::Scheduled {
        return;
    }
    match job.state {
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
        BuildJobState::Scheduled | BuildJobState::Cancelled | BuildJobState::Failed => {}
    }
}

pub(super) fn publication(
    state: &mut RepoStateCode,
    details: &mut Option<String>,
    published: &PublishedRepo,
) {
    if *state != RepoStateCode::Finished {
        return;
    }
    match published.state {
        PublishState::Publishing => *state = RepoStateCode::Publishing,
        PublishState::Published => *state = RepoStateCode::Published,
        PublishState::Failed => {
            *state = RepoStateCode::PublishFailed;
            if let Some(error) = &published.last_error {
                *details = Some(error.clone());
            }
        }
        PublishState::Unpublished => {}
    }
}
