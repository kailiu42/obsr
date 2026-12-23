//! Wire types for publishing ordinary source revisions from SCM bridge results.

use base64::{Engine as _, engine::general_purpose::STANDARD};
use obsr_model::scm::CommitSha;
use obsr_model::types::{FileName, Md5, Sha256};
use serde::{Deserialize, Deserializer, Serialize};
use thiserror::Error;

/// Maximum JSON body size of a bridge result, including base64 and field names.
pub const MAX_SCMSYNC_JSON_BYTES: usize = 32 * 1024 * 1024;
/// Diagnostic used to distinguish invalid filenames from malformed JSON.
pub const UNSAFE_FILENAME_MESSAGE: &str = "unsafe scmsync output filename";

/// Declared identity of a package SCM output in the source blob store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScmsyncFile {
    /// Source tree entry name.
    #[serde(deserialize_with = "filename")]
    pub name: FileName,
    /// OBS content identity used in the source tree digest.
    pub md5: Md5,
    /// Representation identity checked independently of the OBS digest.
    pub sha256: Sha256,
    /// Raw file length, in bytes.
    pub size: u64,
}

fn filename<'de, D: Deserializer<'de>>(deserializer: D) -> Result<FileName, D::Error> {
    String::deserialize(deserializer)?
        .try_into()
        .map_err(|_| serde::de::Error::custom(UNSAFE_FILENAME_MESSAGE))
}

/// Input to package SCM blob negotiation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScmsyncManifest {
    /// The complete package source tree, not just new files.
    pub files: Vec<ScmsyncFile>,
}

/// Result to publish as the package's ordinary committed source tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScmsyncPackage {
    /// Resolved commit of the requested ref, not the last change of a subdirectory.
    pub commit: CommitSha,
    /// Optional bridge `_service_info`, recorded in the revision comment if valid.
    #[serde(default)]
    pub info: Option<String>,
    /// Complete package output, with identities matching the uploaded blobs.
    pub files: Vec<ScmsyncFile>,
}

/// Complete result of a successful project-level bridge run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScmsyncProject {
    /// Resolved commit of the requested ref.
    pub commit: CommitSha,
    /// Include every generated `.xml` even when a package did not change.
    pub files: Vec<ScmsyncOutput>,
}

/// One small file of a project bridge result, validated separately by srcstore.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScmsyncOutput {
    /// Bridge filename, with no implicit normalization of invalid names.
    pub name: String,
    /// File contents in standard padded base64.
    pub data: String,
}

impl ScmsyncOutput {
    /// Encodes one small bridge output for submission.
    #[must_use]
    pub fn from_bytes(name: String, data: &[u8]) -> Self {
        Self {
            name,
            data: STANDARD.encode(data),
        }
    }

    /// Decodes an output, checking the size before allocating the decoded data.
    ///
    /// # Errors
    ///
    /// Returns [`ScmsyncRejection::LimitExceeded`] for oversized data and
    /// [`ScmsyncRejection::InvalidResult`] for malformed base64.
    pub fn decode(&self, max_bytes: usize) -> Result<Vec<u8>, ScmsyncRejection> {
        let encoded = self.data.as_bytes();
        if !encoded.len().is_multiple_of(4) {
            return Err(ScmsyncRejection::InvalidResult);
        }
        let padding = encoded
            .iter()
            .rev()
            .take(2)
            .take_while(|&&byte| byte == b'=')
            .count();
        if encoded.len() / 4 * 3 - padding > max_bytes {
            return Err(ScmsyncRejection::LimitExceeded);
        }
        STANDARD
            .decode(encoded)
            .map_err(|_| ScmsyncRejection::InvalidResult)
    }
}

/// Files the runner must upload before settling the same package source tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScmsyncMissing {
    /// Entry names from the submitted manifest; each name occurs at most once.
    pub missing: Vec<FileName>,
}

/// Stable classifications of bridge results rejected by source storage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Error)]
#[non_exhaustive]
#[serde(rename_all = "snake_case")]
pub enum ScmsyncRejection {
    /// A request or storage limit was exceeded.
    #[error("SCM synchronization output exceeds a limit")]
    LimitExceeded,
    /// An output filename is unsafe or reserved.
    #[error("unsafe SCM synchronization output filename")]
    UnsafePath,
    /// The owning project is locked.
    #[error("project is locked")]
    ProjectLocked,
    /// The package is locked.
    #[error("package is locked")]
    PackageLocked,
    /// The submitted result is malformed or inconsistent with the source.
    #[error("invalid SCM synchronization result")]
    InvalidResult,
    /// Storage could not process the result.
    #[error("SCM synchronization storage operation failed")]
    Storage,
    /// The runner no longer owns this attempt.
    #[error("SCM synchronization lease was lost")]
    LeaseLost,
}

impl ScmsyncRejection {
    /// Returns the v1 error envelope's machine-readable classification.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Self::LimitExceeded => "limit_exceeded",
            Self::UnsafePath => "unsafe_path",
            Self::ProjectLocked => "project_locked",
            Self::PackageLocked => "package_locked",
            Self::InvalidResult => "invalid_result",
            Self::Storage => "storage",
            Self::LeaseLost => "lease_lost",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn project_file_size_uses_decoded_length_even_with_padding() {
        for bytes in [b"".as_slice(), b"1", b"12", b"123"] {
            let file = ScmsyncOutput::from_bytes("_config".to_owned(), bytes);
            assert_eq!(file.decode(bytes.len()).as_deref(), Ok(bytes));
            if !bytes.is_empty() {
                assert_eq!(
                    file.decode(bytes.len() - 1),
                    Err(ScmsyncRejection::LimitExceeded)
                );
            }
        }
        let file = ScmsyncOutput {
            name: "_config".to_owned(),
            data: "a===".to_owned(),
        };
        assert_eq!(file.decode(3), Err(ScmsyncRejection::InvalidResult));
    }
}
