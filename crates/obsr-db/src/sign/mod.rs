//! Signing key storage and sharded signing work.

mod followup_reads;
mod followups;
mod keys;
mod outputs;
mod pesign_binding;
mod tasks;

pub use followup_reads::{BuildFollowupRead, PgBuildFollowups};
pub use followups::{
    BuildFollowup, FollowupError, FollowupFile, FollowupManifest, FollowupState,
    PESIGN_REPACKAGE_RECIPE,
};
pub use keys::{
    GlobalKeyInstall, NewSigningKey, PgSigningKeys, PublicSigningKey, SigningKeyError,
    SigningKeyRepository, WrappedSecret,
};
pub use outputs::{SignedFile, SignedFormat, SignedOutputs};
pub use pesign_binding::{PesignBinding, PesignBindingError, PesignSignClaim, PgPesignBindings};
pub use tasks::{
    PgSignTaskQueue, SignBacklog, SignCompletion, SignDeferral, SignDeferred, SignOutcome,
    SignTask, SignTaskError, SignTaskState,
};
