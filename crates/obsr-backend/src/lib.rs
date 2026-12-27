//! Domain: `obsr-backend-core`.
//!
//! Owns the facade used by the API to access sources, build control and
//! results, logs, and published repositories. `obsr-storage-client` owns the
//! shared sharded storage, signing, and buildinfo clients.
//!
//! RFC-0001 §§3–4; OBSR-10, OBSR-17, and OBSR-18.

mod backend;
mod build_config;
mod build_control;
mod build_results;
mod build_targets;
mod buildinfo;
pub mod diagnostics;
mod download;
mod logs;
mod published;
mod repository_binaries;
mod signing;
pub mod source;
#[cfg(feature = "testing")]
pub mod testing;
mod worker_components;
mod worker_status;
pub mod yocto;
mod yocto_download;
mod yocto_progress;

pub use backend::{Backend, BackendError, BackendErrorKind};
pub use build_config::BuildConfigs;
pub use build_control::{
    BuildControl, BuildControlAction, BuildControlPlan, BuildControlQuery, ControlExecution,
    ControlReport, ItemOutcome, PlannedItem, PlannedJobState, PlannedTarget,
};
pub use build_results::{BuildResults, ResultQuery};
pub use buildinfo::{
    BuildInfoRequest, BuildInfoService, BuildInfoSubject, MAX_BUILDINFO_UPLOAD_BYTES,
};
pub use download::{
    ByteRange, ContentRange, Download, DownloadBody, ParseRangeError, RepositoryFile,
};
pub use logs::{LiveLog, LogEntry, LogSelect, LogService};
pub use published::{PublishedDownload, PublishedListEntry, PublishedRepos};
pub use repository_binaries::{
    ParseRepositoryVersionError, RepositoryBinaries, RepositoryChange, RepositoryUpload,
    RepositoryUploadOptions, RepositoryUploadSet, RepositoryVersion, UploadStream,
};
pub use signing::{KeyOwner, ProjectKey, PublicKeyInfo, SigningError, SigningKeys};
pub use worker_components::{WorkerComponent, WorkerComponentCrate, WorkerComponentStatus};
pub use worker_status::WorkerStatusService;
pub use yocto_download::YoctoDownloadKey;
pub use yocto_progress::{YoctoProgressSnapshot, YoctoProgressSstate};
