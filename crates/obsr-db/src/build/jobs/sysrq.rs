//! Best-effort dispatcher hints for a single running attempt.

use std::fmt;
use std::str::FromStr;

use obsr_model::types::{Attempt, JobId, SysrqKey};
use sqlx::PgConnection;

use super::{BuildError, JobAttempt};
use crate::wakeup::{self, Topic};

/// Dispatcher payload `sysrq:<job_id>:<attempt>:<key>`. Never trim the key:
/// a single space is a valid command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SysrqHint {
    /// The dispatcher must still own this attempt when forwarding the key.
    pub job: JobAttempt,
    /// Validated worker command.
    pub key: SysrqKey,
}

impl SysrqHint {
    fn new(job: JobAttempt, key: SysrqKey) -> Result<Self, BuildError> {
        if job.id.get() <= 0 || job.attempt.get() == 0 {
            return Err(BuildError::InvalidInput);
        }
        Ok(Self { job, key })
    }
}

impl fmt::Display for SysrqHint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "sysrq:{}:{}:{}",
            self.job.id.get(),
            self.job.attempt.get(),
            self.key
        )
    }
}

impl FromStr for SysrqHint {
    type Err = BuildError;

    fn from_str(payload: &str) -> Result<Self, Self::Err> {
        let (id, rest) = payload
            .strip_prefix("sysrq:")
            .and_then(|s| s.split_once(':'))
            .ok_or(BuildError::InvalidInput)?;
        let (attempt, key) = rest.split_once(':').ok_or(BuildError::InvalidInput)?;
        if !id
            .bytes()
            .chain(attempt.bytes())
            .all(|b| b.is_ascii_digit())
        {
            return Err(BuildError::InvalidInput);
        }
        let job = JobAttempt {
            id: JobId::new(id.parse().map_err(|_| BuildError::InvalidInput)?),
            attempt: Attempt::new(attempt.parse().map_err(|_| BuildError::InvalidInput)?),
        };
        Self::new(job, key.parse().map_err(|_| BuildError::InvalidInput)?)
    }
}

/// Notifies listening dispatchers at commit. No delivery or retry is guaranteed.
///
/// # Errors
/// Returns [`BuildError::InvalidInput`] for a nonpositive job ID or a zero
/// attempt, or a database error if the notification cannot be queued.
pub async fn notify_sysrq(
    connection: &mut PgConnection,
    job: JobAttempt,
    key: SysrqKey,
) -> Result<(), BuildError> {
    let hint = SysrqHint::new(job, key)?;
    wakeup::notify(connection, Topic::Dispatch, &hint.to_string()).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_key_and_attempt() {
        for payload in ["sysrq:42:3: ", "sysrq:42:3:c", "sysrq:42:3:0"] {
            let hint: SysrqHint = payload.parse().unwrap();
            assert_eq!(hint.job.id.get(), 42);
            assert_eq!(hint.job.attempt.get(), 3);
            assert_eq!(hint.to_string(), payload);
        }
    }

    #[test]
    fn rejects_malformed_or_unassigned_hints() {
        for payload in [
            "cancel:1:1:c",
            "sysrq:0:1:c",
            "sysrq:-1:1:c",
            "sysrq:9223372036854775808:1:c",
            "sysrq:1:0:c",
            "sysrq:1:-1:c",
            "sysrq:1:+1:c",
            "sysrq:1:4294967296:c",
            "sysrq:1:1",
            "sysrq:1:1:",
            "sysrq:1:1:c:",
            "sysrq:1:1:s",
            "sysrq:1:1:c ",
        ] {
            assert!(
                matches!(payload.parse::<SysrqHint>(), Err(BuildError::InvalidInput)),
                "{payload:?}"
            );
        }
    }
}
