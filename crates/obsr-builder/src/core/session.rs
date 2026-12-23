// SPDX-License-Identifier: GPL-2.0-or-later

use obsr_proto::builder::v1::{Outcome, StopReason};
use thiserror::Error;

/// Whether the caller should launch execution or return the existing state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartDisposition {
    /// First acceptance of this run's verified digest.
    Started,
    /// A retry for the same already-accepted run and digest.
    Duplicate,
}

/// A run transition is invalid in the current state.
#[derive(Debug, Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum SessionError {
    /// Start was retried with a different digest.
    #[error("builder Start digest changed")]
    StartMismatch,
    /// The event is not applicable to the current run.
    #[error("builder event is out of phase")]
    Phase,
    /// A success arrived before full manifest verification.
    #[error("builder success requires manifest verification")]
    UnverifiedSuccess,
    /// A report did not specify a valid outcome.
    #[error("builder outcome is unspecified")]
    InvalidOutcome,
}

#[derive(Debug, Default, Clone, Copy)]
enum Phase {
    #[default]
    Pending,
    Running,
    Verified,
    Terminal(Outcome),
}

/// Bounded state for one already-identified run and its terminal decision.
///
/// The worker still owns lease fencing, cleanup, and result publication.
#[derive(Debug, Default)]
pub struct SessionState {
    digest: Option<[u8; 32]>,
    phase: Phase,
}

impl SessionState {
    /// Accept one previously validated Start; a same-digest retry is idempotent.
    ///
    /// # Errors
    /// Rejects a changed digest or a run canceled before its first Start.
    pub fn start(&mut self, digest: [u8; 32]) -> Result<StartDisposition, SessionError> {
        if let Some(previous) = self.digest {
            if previous == digest {
                return Ok(StartDisposition::Duplicate);
            }
            if !matches!(self.phase, Phase::Terminal(_)) {
                self.phase = Phase::Terminal(Outcome::InfrastructureFailure);
            }
            return Err(SessionError::StartMismatch);
        }
        if !matches!(self.phase, Phase::Pending) {
            return Err(SessionError::Phase);
        }
        self.digest = Some(digest);
        self.phase = Phase::Running;
        Ok(StartDisposition::Started)
    }

    /// Open the success gate only after the caller verifies the complete manifest.
    ///
    /// # Errors
    /// Rejects verification outside the running phase, including duplicates.
    pub fn verified(&mut self) -> Result<(), SessionError> {
        if !matches!(self.phase, Phase::Running) {
            return Err(SessionError::Phase);
        }
        self.phase = Phase::Verified;
        Ok(())
    }

    /// Close the success gate before signaling termination, if not yet terminal.
    pub fn cancel(&mut self, reason: StopReason) -> bool {
        let outcome = match reason {
            StopReason::Canceled | StopReason::LeaseExpired => Outcome::Canceled,
            StopReason::Timeout => Outcome::Timeout,
            StopReason::Unspecified => return false,
        };
        self.terminate(outcome)
    }

    /// Treat a lost protocol connection as an infrastructure failure, even before Start.
    ///
    /// Returns whether this was the first terminal decision.
    pub fn disconnect(&mut self) -> bool {
        self.terminate(Outcome::InfrastructureFailure)
    }

    /// Record the first terminal report; success requires prior verification.
    ///
    /// # Errors
    /// Rejects unknown outcomes, events outside execution, or unverified success.
    pub fn finish(&mut self, outcome: Outcome) -> Result<(), SessionError> {
        if outcome == Outcome::Unspecified {
            return Err(SessionError::InvalidOutcome);
        }
        match self.phase {
            Phase::Running if outcome == Outcome::Success => {
                return Err(SessionError::UnverifiedSuccess);
            }
            Phase::Running | Phase::Verified => {}
            Phase::Pending | Phase::Terminal(_) => return Err(SessionError::Phase),
        }
        self.phase = Phase::Terminal(outcome);
        Ok(())
    }

    /// Return the terminal decision, not evidence that cleanup or publication occurred.
    #[must_use]
    pub const fn outcome(&self) -> Option<Outcome> {
        match self.phase {
            Phase::Terminal(outcome) => Some(outcome),
            Phase::Pending | Phase::Running | Phase::Verified => None,
        }
    }

    fn terminate(&mut self, outcome: Outcome) -> bool {
        if self.outcome().is_some() {
            return false;
        }
        self.phase = Phase::Terminal(outcome);
        true
    }
}
