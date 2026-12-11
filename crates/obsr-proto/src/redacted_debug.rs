use std::fmt;

use crate::worker::v1::{AssignJob, LeaseRenewed};

impl fmt::Debug for AssignJob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AssignJob")
            .field("job_id", &self.job_id)
            .field("attempt", &self.attempt)
            .field("lease_id", &self.lease_id)
            .field("lease_expires_at", &self.lease_expires_at)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for LeaseRenewed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LeaseRenewed")
            .field("job_id", &self.job_id)
            .field("attempt", &self.attempt)
            .field("lease_id", &self.lease_id)
            .field("lease_expires_at", &self.lease_expires_at)
            .finish_non_exhaustive()
    }
}
