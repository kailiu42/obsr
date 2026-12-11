//! API operation results and errors, distinct from package build status.

use serde::{Deserialize, Serialize};

use super::serde_helpers::{UnknownXmlElement, without_unknown};

/// Result or error response returned by the OBS API and backend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename = "status")]
pub struct ApiStatus {
    /// Operation status code, such as `ok`, `unknown_package`, or `404`.
    #[serde(rename = "@code")]
    pub code: String,
    /// Backend origin, when supplied.
    #[serde(rename = "@origin", skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
    /// Status children in wire order.
    #[serde(
        rename = "$value",
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "without_unknown"
    )]
    pub items: Vec<StatusItem>,
}

/// Human-facing and machine-readable status details.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum StatusItem {
    /// A short human-readable description.
    Summary(String),
    /// Additional human-readable details.
    Details(String),
    /// A named machine-readable value.
    Data(StatusData),
    /// Exception details when emitted by the service.
    Exception(StatusException),
    #[doc(hidden)]
    #[serde(other, skip_serializing)]
    Unknown,
}

impl UnknownXmlElement for StatusItem {
    fn is_unknown(&self) -> bool {
        matches!(self, Self::Unknown)
    }
}

/// A named value returned with the operation status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusData {
    /// Machine-readable key; endpoints may supply keys not listed in `status.rng`.
    #[serde(rename = "@name")]
    pub name: String,
    /// The value, which may be empty.
    #[serde(rename = "$text", default)]
    pub value: String,
}

/// Exception details carried in some error responses.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct StatusException {
    /// Exception class name.
    #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    /// Exception message.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// Optional stack trace.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backtrace: Option<StatusBacktrace>,
}

/// Exception trace in the service's original line order.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct StatusBacktrace {
    /// Stack trace lines.
    #[serde(rename = "line", default, skip_serializing_if = "Vec::is_empty")]
    pub lines: Vec<String>,
}
