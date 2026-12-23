//! Pure fencing, timing, and state transitions for worker leases.

mod assignment;
mod backoff;
mod badhost;
mod cancel;
mod credit;
mod reap;
mod renewal;
pub(crate) mod resume;
mod token;

pub use assignment::{Event, PHASE_TRANSITIONS, Phase, db_edges};
pub use backoff::backoff;
pub use badhost::{badhost_deadline, badhost_excluded};
pub use cancel::{merge, model_cancel, model_outcome, outcome_allowed, wire_cancel, wire_outcome};
pub use credit::credit;
pub(crate) use credit::{fits, has_resource_credit, resource_credit};
pub use reap::reap_ready;
pub use renewal::{not_after, renew_due};
pub use token::{from_wire, matches};

#[cfg(test)]
mod state_machine;
#[cfg(kani)]
mod verification;
