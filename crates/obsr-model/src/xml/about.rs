//! Server and API version information from `/about`.

use serde::{Deserialize, Serialize};

/// About information for an OBS API instance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename = "about")]
pub struct About {
    /// API title.
    pub title: String,
    /// Description of the API.
    pub description: String,
    /// API compatibility revision.
    pub revision: String,
    /// Deployment timestamp in server-defined display format.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_deployment: Option<String>,
    /// Git commit for the deployed API.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub commit: Option<String>,
    /// Available documentation links.
    #[serde(
        rename = "documentation",
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub documentation: Vec<Documentation>,
}

/// A documentation link advertised by `/about`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Documentation {
    /// Media type of the documentation.
    #[serde(rename = "@type", skip_serializing_if = "Option::is_none")]
    pub media_type: Option<String>,
    /// Location of the documentation.
    #[serde(rename = "@url", skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}
