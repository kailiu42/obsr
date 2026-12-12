use obsr_db::build::jobs::{JobAttempt, JobLease};
use obsr_model::types::{Attempt, JobId, LeaseId};

/// Decodes a worker token using the same identifier bounds as durable lease writes.
///
/// Returns `None` if any component is zero or exceeds the DB range.
#[must_use]
pub fn from_wire(job: u64, attempt: u32, lease_id: u64) -> Option<JobLease> {
    let token = JobLease {
        job: JobAttempt {
            id: JobId::new(i64::try_from(job).ok()?),
            attempt: Attempt::new(attempt),
        },
        lease_id: LeaseId::new(lease_id),
    };
    valid(token).then_some(token)
}

fn valid(token: JobLease) -> bool {
    token.job.id.get() > 0
        && token.job.attempt.get() > 0
        && token.job.attempt.get() <= i32::MAX as u32
        && token.lease_id.get() > 0
        && token.lease_id.get() <= i64::MAX as u64
}

/// Whether the report presents the full current, valid lease identity.
#[must_use]
pub fn matches(current: JobLease, presented: JobLease) -> bool {
    current == presented && valid(presented)
}
