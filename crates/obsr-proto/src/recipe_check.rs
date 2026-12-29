//! Worker protocol support for frozen recipe check policies.

use obsr_model::xml::{self, BuildInfo};
use thiserror::Error;

use crate::worker::v1::{AssignJob, YoctoTask};
use crate::{YOCTO_CAPABILITY, YOCTO_PROTOCOL_REVISION};

/// Recipe formats with a negotiated check-disable policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecipeCheckFormat {
    /// RPM spec.
    Rpm,
    /// Debian source package.
    Debian,
    /// Arch PKGBUILD.
    Arch,
    /// Alpine APKBUILD.
    Alpine,
    /// Yocto execution units.
    Yocto,
}

impl RecipeCheckFormat {
    /// Exact entry in `Hello.capabilities` for a worker that can disable checks
    /// for this format.
    #[must_use]
    pub const fn capability(self) -> &'static str {
        match self {
            Self::Rpm => "recipe-check-v1:rpm",
            Self::Debian => "recipe-check-v1:debian",
            Self::Arch => "recipe-check-v1:arch",
            Self::Alpine => "recipe-check-v1:alpine",
            Self::Yocto => "recipe-check-v1:yocto",
        }
    }

    /// Recognizes an exact check-policy capability, ignoring unrelated entries.
    #[must_use]
    pub fn from_capability(capability: &str) -> Option<Self> {
        [
            Self::Rpm,
            Self::Debian,
            Self::Arch,
            Self::Alpine,
            Self::Yocto,
        ]
        .into_iter()
        .find(|format| format.capability() == capability)
    }
}

/// Tests the additional capability requirement for a frozen ordinary policy.
///
/// Pass the ordinary job's recipe format and test capabilities effective for
/// the current session. This does not replace the usual assignment checks.
#[must_use]
pub fn supports_ordinary(
    format: RecipeCheckFormat,
    check: Option<bool>,
    has_capability: impl Fn(&str) -> bool,
) -> bool {
    check != Some(false) || has_capability(format.capability())
}

/// Tests the session requirements for Yocto. An empty exclusion set needs
/// only the baseline Yocto protocol; a nonempty set also needs check support.
#[must_use]
pub fn supports_yocto(
    revision: u32,
    checks_disabled: bool,
    has_capability: impl Fn(&str) -> bool,
) -> bool {
    revision >= YOCTO_PROTOCOL_REVISION
        && has_capability(YOCTO_CAPABILITY)
        && (!checks_disabled || has_capability(RecipeCheckFormat::Yocto.capability()))
}

/// Check-policy input read from the single payload of an assignment.
#[derive(Debug, PartialEq)]
pub enum AssignmentPayload<'a> {
    /// Ordinary buildinfo. Only an absent check value defaults to enabled.
    Ordinary {
        /// Value frozen in the buildinfo XML.
        check: Option<bool>,
    },
    /// Typed Yocto payload, not yet validated for execution.
    Yocto(&'a YoctoTask),
}

/// An assignment lacks a valid policy payload. No raw payload is retained.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum AssignmentPayloadError {
    /// Neither ordinary nor Yocto payload was present.
    #[error("missing worker assignment payload")]
    Missing,
    /// Both ordinary and Yocto payloads were present.
    #[error("conflicting worker assignment payloads")]
    Conflicting,
    /// The buildinfo could not be decoded.
    #[error("invalid worker assignment buildinfo")]
    InvalidBuildInfo,
}

/// Reads the frozen policy input without rewriting the assignment's XML.
///
/// For a Yocto payload, also call [`crate::yocto::validate_task_for_session`].
///
/// # Errors
///
/// Rejects absent or conflicting payloads and invalid ordinary buildinfo.
pub fn assignment_payload(
    assignment: &AssignJob,
) -> Result<AssignmentPayload<'_>, AssignmentPayloadError> {
    use AssignmentPayloadError as E;

    match (assignment.buildinfo.is_empty(), &assignment.yocto_task) {
        (true, Some(task)) => Ok(AssignmentPayload::Yocto(task)),
        (true, None) => Err(E::Missing),
        (false, Some(_)) => Err(E::Conflicting),
        (false, None) => {
            let xml = str::from_utf8(&assignment.buildinfo).map_err(|_| E::InvalidBuildInfo)?;
            let info: BuildInfo = xml::from_str(xml).map_err(|_| E::InvalidBuildInfo)?;
            Ok(AssignmentPayload::Ordinary { check: info.check })
        }
    }
}
