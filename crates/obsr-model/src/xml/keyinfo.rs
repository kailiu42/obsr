//! Public signing keys and certificates returned by a project's key info endpoint.

use serde::{Deserialize, Serialize};

use crate::types::ProjectName;

/// Public signing material for a project, which may inherit its key.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename = "keyinfo")]
pub struct KeyInfo {
    /// Project providing the signing material.
    #[serde(rename = "@project", skip_serializing_if = "Option::is_none")]
    pub project: Option<ProjectName>,
    /// PGP public key and its metadata.
    #[serde(rename = "pubkey", skip_serializing_if = "Option::is_none")]
    pub public_key: Option<PublicKey>,
    /// X.509 certificate and its metadata.
    #[serde(rename = "sslcert", skip_serializing_if = "Option::is_none")]
    pub certificate: Option<SslCertificate>,
}

/// Metadata and ASCII armor for a project's PGP public key.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicKey {
    /// Public key identifier as reported by OBS.
    #[serde(rename = "@keyid", skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
    /// OpenPGP user ID, which is not an OBS login.
    #[serde(rename = "@userid", skip_serializing_if = "Option::is_none")]
    pub user_id: Option<String>,
    /// Public key algorithm.
    #[serde(rename = "@algo", skip_serializing_if = "Option::is_none")]
    pub algorithm: Option<String>,
    /// Curve name, when used by the algorithm.
    #[serde(rename = "@curve", skip_serializing_if = "Option::is_none")]
    pub curve: Option<String>,
    /// Key size in bits.
    #[serde(rename = "@keysize", skip_serializing_if = "Option::is_none")]
    pub key_size: Option<u64>,
    /// Unix time at which the key expires.
    #[serde(rename = "@expires", skip_serializing_if = "Option::is_none")]
    pub expires: Option<i64>,
    /// Key fingerprint in the display format supplied by the server.
    #[serde(rename = "@fingerprint", skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    /// ASCII-armored public key, including its line breaks.
    #[serde(rename = "$text", skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
}

/// Metadata and PEM text for a project's X.509 certificate.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SslCertificate {
    /// Hexadecimal certificate serial number.
    #[serde(rename = "@serial", skip_serializing_if = "Option::is_none")]
    pub serial: Option<String>,
    /// Certificate issuer; the backend may omit a self-signed certificate's issuer.
    #[serde(rename = "@issuer", skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    /// Certificate subject.
    #[serde(rename = "@subject", skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    /// Public key algorithm.
    #[serde(rename = "@algo", skip_serializing_if = "Option::is_none")]
    pub algorithm: Option<String>,
    /// Curve name, when used by the algorithm.
    #[serde(rename = "@curve", skip_serializing_if = "Option::is_none")]
    pub curve: Option<String>,
    /// Key size in bits.
    #[serde(rename = "@keysize", skip_serializing_if = "Option::is_none")]
    pub key_size: Option<u64>,
    /// Unix time at which the certificate becomes valid.
    #[serde(rename = "@begins", skip_serializing_if = "Option::is_none")]
    pub begins: Option<i64>,
    /// Unix time at which the certificate expires.
    #[serde(rename = "@expires", skip_serializing_if = "Option::is_none")]
    pub expires: Option<i64>,
    /// Certificate fingerprint in the display format supplied by the server.
    #[serde(rename = "@fingerprint", skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    /// Identifier of the public key.
    #[serde(rename = "@keyid", skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
    /// PEM certificate, including its line breaks.
    #[serde(rename = "$text", skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
}
