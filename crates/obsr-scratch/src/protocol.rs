//! Wire types for the RFC-0006 §6.1 scratch v1 control plane.

use std::{borrow::Cow, fmt, str::FromStr};

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

/// An opaque v1 identifier encoded as exactly 32 lowercase hexadecimal digits.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Id([u8; 16]);

impl Id {
    /// Generate an independent identifier using the operating system RNG.
    pub fn new_random() -> Self {
        Self(*uuid::Uuid::new_v4().as_bytes())
    }
}

impl fmt::Display for Id {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl FromStr for Id {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self, Error> {
        if !lower_hex(value, 32) {
            return Err(Error::Invalid);
        }
        let mut bytes = [0; 16];
        hex::decode_to_slice(value, &mut bytes).map_err(|_| Error::Invalid)?;
        Ok(Self(bytes))
    }
}

impl Serialize for Id {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Id {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Cow::<'_, str>::deserialize(deserializer)?
            .parse()
            .map_err(de::Error::custom)
    }
}

/// A v1 integer encoded as an unsigned canonical decimal string.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Bytes(pub u64);

impl Serialize for Bytes {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for Bytes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = Cow::<'_, str>::deserialize(deserializer)?;
        if value.is_empty()
            || value.len() > 1 && value.starts_with('0')
            || !value.bytes().all(|c| c.is_ascii_digit())
        {
            return Err(de::Error::custom(Error::Invalid));
        }
        value.parse().map(Self).map_err(de::Error::custom)
    }
}

fn lower_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

/// Verify the canonical spelling of a SHA-256 profile digest.
pub fn valid_digest(value: &str) -> bool {
    value
        .strip_prefix("sha256:")
        .is_some_and(|hex| lower_hex(hex, 64))
}

/// Per-attempt volumes, ordered by their position in v1 evidence responses.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub enum Role {
    /// Build workspace.
    D,
    /// Fetched inputs.
    I,
    /// Staged outputs.
    A,
}

impl Role {
    /// The v1 evidence order.
    pub const ALL: [Self; 3] = [Self::D, Self::I, Self::A];

    /// The container mount root assigned to this role.
    pub const fn destination(self) -> &'static str {
        match self {
            Self::D => "/work",
            Self::I => "/input",
            Self::A => "/output",
        }
    }
}

impl fmt::Display for Role {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::D => "D",
            Self::I => "I",
            Self::A => "A",
        })
    }
}

impl FromStr for Role {
    type Err = Error;

    fn from_str(role: &str) -> Result<Self, Error> {
        match role {
            "D" => Ok(Self::D),
            "I" => Ok(Self::I),
            "A" => Ok(Self::A),
            _ => Err(Error::Invalid),
        }
    }
}

/// Parameters authorized by a worker certificate before a Job is created.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Reserve {
    /// Namespace of the future Job.
    pub namespace: String,
    /// Worker owner, independently authorized by TLS identity.
    pub owner: String,
    /// Name of the future Job.
    pub job_name: String,
    /// Stable idempotency key scoped to the worker owner and namespace.
    pub attempt_nonce: Id,
    /// Target Kubernetes Node UID, not just its name.
    #[serde(rename = "nodeUID")]
    pub node_uid: String,
    /// Exact certified RuntimeClass name.
    pub runtime: String,
    /// Certified template and isolation profile.
    pub profile_digest: String,
    /// Allocatable workspace bytes.
    #[serde(rename = "D")]
    pub d: Bytes,
    /// Allocatable input bytes.
    #[serde(rename = "I")]
    pub i: Bytes,
    /// Allocatable staging bytes.
    #[serde(rename = "A")]
    pub a: Bytes,
    /// Absolute Unix seconds after which the attempt is no longer eligible.
    pub expiry: Bytes,
}

impl Reserve {
    /// Return the requested allocatable bytes for a role.
    pub const fn bytes(&self, role: Role) -> u64 {
        match role {
            Role::D => self.d.0,
            Role::I => self.i.0,
            Role::A => self.a.0,
        }
    }
}

/// Register the immutable Kubernetes Job identity.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisterJob {
    /// Kubernetes Job UID returned by the API server.
    #[serde(rename = "jobUID")]
    pub job_uid: String,
}

/// Permit a single start against the independently queried evidence revision.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Release {
    /// Bound Kubernetes Job UID.
    #[serde(rename = "jobUID")]
    pub job_uid: String,
    /// Bound Kubernetes Pod UID.
    #[serde(rename = "podUID")]
    pub pod_uid: String,
    /// Nonce of the current worker attempt.
    pub attempt_nonce: Id,
    /// Immutable revision of the observed mount evidence.
    pub evidence_revision: Id,
}

/// Public v1 error classes; no storage internals or foreign identifiers on the wire.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Error {
    /// Malformed or unsupported request.
    Invalid,
    /// Caller is not authorized for this operation or object.
    Forbidden,
    /// Binding, revision or replay conflicts with the durable record.
    Conflict,
    /// Reservation expired.
    Expired,
    /// A size does not have certified geometry.
    Geometry,
    /// Dedicated storage cannot fit the entire attempt.
    Capacity,
    /// Required state, a trusted dependency or durable I/O is unavailable.
    Unavailable,
}

impl Error {
    /// The HTTP status and stable machine-readable code for this error.
    pub const fn wire(self) -> (u16, &'static str) {
        match self {
            Self::Invalid => (400, "invalid"),
            Self::Forbidden => (403, "forbidden"),
            Self::Conflict => (409, "conflict"),
            Self::Expired => (410, "expired"),
            Self::Geometry => (422, "geometry"),
            Self::Capacity => (507, "capacity"),
            Self::Unavailable => (503, "unavailable"),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.wire().1)
    }
}

impl std::error::Error for Error {}
