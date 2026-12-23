//! Input and output carried by the layer Job's one-shot archive transfers.

use obsr_model::scm::CommitSha;
use serde::{Deserialize, Serialize};

/// The data needed to fetch one repository in the layer sandbox.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FetchRequest {
    pub(crate) repository: String,
    pub(crate) git_ref: Option<String>,
    pub(crate) current: Option<CommitSha>,
    pub(crate) limits: FetchLimits,
    pub(crate) proxy_url: String,
    pub(crate) proxy_ca: String,
    pub(crate) session_token: String,
    pub(crate) origin_ca: Option<String>,
    pub(crate) rewritten_ssh: bool,
}

/// Expanded tree limits; duplicate file contents still count for each path.
#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FetchLimits {
    pub(crate) max_files: u32,
    pub(crate) max_total_bytes: u64,
    pub(crate) max_file_bytes: u64,
}

/// The sandbox result. A fetched result accompanies `commit`, `manifest.json`, and `blobs`.
#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum FetchResult {
    Unchanged { commit: CommitSha },
    Fetched { commit: CommitSha },
    Failed(FetchFailure),
}

/// Sanitized diagnostic classes, independent of repository and session contents.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum FetchFailure {
    FetchRejected,
    FetchFailed,
    AccessDenied,
    RefNotFound,
    SshUnsupported,
    Submodule,
    Lfs,
    UnsafePath,
    LimitExceeded,
    InvalidResult,
}
