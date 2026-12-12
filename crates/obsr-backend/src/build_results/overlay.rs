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

pub(super) fn publication(published: &PublishedRepo) -> (RepoStateCode, Option<String>) {
    match published.state {
        PublishState::Publishing => (RepoStateCode::Publishing, None),
        PublishState::Published => (RepoStateCode::Published, None),
        PublishState::Failed => (RepoStateCode::PublishFailed, published.last_error.clone()),
        PublishState::Unpublished => (RepoStateCode::Unpublished, None),
    }
}
