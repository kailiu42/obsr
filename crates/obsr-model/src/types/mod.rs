//! Validated OBS identifiers and shared wire values.

mod enums;
mod hash;
mod name;
mod producer;
mod prpa;
mod resources;
mod rev;
mod sysrq;
mod transfer;

pub use enums::{
    BlockMode, BuildOutcome, FlagKind, FlagState, GlobalRole, LinkedBuildMode, LocalRole,
    PackageCode, ProjectKind, PublishCode, RebuildMode, RepoStateCode, TriggerOperation,
};
pub use hash::{Md5, Sha256, SrcMd5};
pub use name::{
    Arch, FileName, GroupTitle, KNOWN_ARCHS, Login, MultibuildName, NameError, NameKind,
    NameReason, PackageName, ProjectName, RepoName,
};
pub use producer::Producer;
pub use prpa::{Prp, Prpa};
pub use resources::{
    EffectivePolicy, ExecutionClass, FailureClass, FailureResolution, GrantRecord,
    InvalidExecutionClass, InvalidFailureClass, InvalidIsolationPolicy, InvalidWaitReason,
    IsolationPolicy, ProfileSample, ResourceGrant, ResourcePolicy, ResourceProfile,
    ResourceTelemetry, ResourceVector, RetryState, SizingDecision, SizingMode,
    TelemetryLogFeatures, TelemetryMetadata, WaitReason,
};
pub use rev::{
    Attempt, InvalidId, JobId, LeaseId, LinkRev, PublicationGeneration, RepositoryId, Rev, RevSpec,
    TriggerInvocationId, TriggerTokenId, VRev,
};
pub use sysrq::{InvalidSysrqKey, SysrqKey};
pub use transfer::{TransferKind, TransferState};
