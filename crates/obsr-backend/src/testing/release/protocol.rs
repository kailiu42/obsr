//! Private pipe protocol shared by the facade and the release fixture executable.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// Seeded package, shard placement, and destinations for a manual Release test.
#[derive(Debug, Deserialize, Serialize)]
#[non_exhaustive]
pub struct ReleaseScenario {
    /// Project containing the built package.
    pub source_project: String,
    /// Base package name in the source and destination projects.
    pub package: String,
    /// Repository containing the successful build.
    pub source_repository: String,
    /// Architecture of the build and both destinations.
    pub arch: String,
    /// Login seeded for the calling test to authorize.
    pub actor: String,
    /// Shard serving the source project's revisions.
    pub source_shard: i64,
    /// Shard serving the source project's binaries.
    pub source_repo_shard: i64,
    /// Peer service token file for connecting the backend facade.
    pub token_path: PathBuf,
    /// Filename of the seeded source blob.
    pub source_file: String,
    /// Blob MD5 (not the source tree checksum).
    pub source_md5: String,
    /// Filename of the RPM imported from the successful build.
    pub binary_file: String,
    /// Configured Release targets, in selector order.
    pub targets: [ReleaseTarget; 2],
}

/// One independently authorized destination of the seeded Release.
#[derive(Debug, Deserialize, Serialize)]
#[non_exhaustive]
pub struct ReleaseTarget {
    /// Destination project.
    pub project: String,
    /// Destination repository.
    pub repository: String,
    /// Destination's source shard.
    pub source_shard: i64,
    /// Destination's repository shard.
    pub repo_shard: i64,
    /// Public signing certificate used by the destination.
    pub signing_public_key: String,
    /// Fingerprint of the destination's signing certificate.
    pub signing_fingerprint: String,
}

/// Identifies the specific claimed attempt whose final receipt is withheld.
#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct ReleasePause {
    /// Durable release operation ID.
    pub transfer_id: i64,
    /// Lease attempt that staged the data.
    pub attempt: i64,
}

#[derive(Deserialize, Serialize)]
pub enum Command {
    Arm,
    Wait,
    Resume(ReleasePause),
    Source(usize),
    Binary(usize),
    Shutdown,
}

#[derive(Deserialize, Serialize)]
pub enum Reply {
    Ready(Box<ReleaseScenario>),
    Armed,
    Paused(ReleasePause),
    Resumed,
    Bytes(Option<Vec<u8>>),
    Stopped,
    Failed(String),
}
