//! Source revision history as returned by the `_history` endpoint.

use serde::{Deserialize, Serialize};

use crate::types::{Login, Rev, SrcMd5, VRev};

/// Source revisions in the order reported by the server.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename = "revisionlist")]
pub struct RevisionList {
    /// Commit history, oldest first.
    #[serde(rename = "revision", default, skip_serializing_if = "Vec::is_empty")]
    pub revisions: Vec<Revision>,
}

/// A single commit in a package or metadata history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Revision {
    /// Stored commit number.
    #[serde(rename = "@rev")]
    pub rev: Rev,
    /// Per-version check-in counter, not always present in backend metadata history.
    #[serde(rename = "@vrev", skip_serializing_if = "Option::is_none")]
    pub vrev: Option<VRev>,
    /// Checksum of the unexpanded source tree.
    pub srcmd5: SrcMd5,
    /// Source package version recorded for the commit, when available.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Commit time in Unix seconds.
    pub time: u64,
    /// Login of the person who committed this revision.
    pub user: Login,
    /// Commit message, if supplied.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    /// Request whose acceptance created the revision, if applicable.
    #[serde(rename = "requestid", skip_serializing_if = "Option::is_none")]
    pub request_id: Option<u64>,
}
