//! One-shot archive protocol between the isolated SCM launcher and the controller.

use obsr_model::{scm::CommitSha, types::Sha256};
use serde::{Deserialize, Serialize};

pub(crate) const RESULT_NAME: &str = "result.json";
pub(crate) const RESULT_BYTES: u64 = 2 * 1024 * 1024;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BridgeRequest {
    /// Original SCM URL, including the ref and bridge options.
    pub(crate) repository: String,
    /// Owning project's original SCM URL for a package bridge invocation.
    pub(crate) projectscmsync: Option<String>,
    pub(crate) scope: BridgeScope,
    pub(crate) max_file_bytes: u64,
    pub(crate) proxy_url: String,
    pub(crate) proxy_ca: String,
    pub(crate) session_token: String,
    pub(crate) origin_ca: Option<String>,
    pub(crate) rewritten_ssh: bool,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum BridgeScope {
    Package,
    Project,
}

/// Only a successful, complete bridge run may publish a `Completed` receipt.
#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum BridgeResult {
    Completed {
        commit: CommitSha,
        files: Vec<BridgeFile>,
    },
    Failed(BridgeFailure),
}

/// A receipt identifies the real basename and exact bytes of each indexed payload.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BridgeFile {
    pub(crate) name: String,
    pub(crate) size: u64,
    pub(crate) sha256: Sha256,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum BridgeFailure {
    FetchRejected,
    FetchFailed,
    AccessDenied,
    RefNotFound,
    SshUnsupported,
    UnsafePath,
    LimitExceeded,
    InvalidResult,
}

/// Names inside the transfer are independent of upstream filenames.
pub(crate) fn payload_name(index: usize) -> String {
    format!("file-{index}")
}
