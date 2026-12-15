use std::borrow::Borrow;
use std::convert::Infallible;
use std::fmt::{self, Display};
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use super::hash::is_lower_hex;
use super::name::{NameReason, validated_string};

validated_string!(
    /// A wire revision selector: an unsigned decimal string, checksum, or named revision.
    ///
    /// Decimal selectors are not capped at `u64` and leading zeros are retained. Use
    /// [`Rev`] for a stored revision number.
    RevSpec,
    RevSpec,
    validate_rev
);

validated_string!(
    /// A revision selector that also accepts the link-specific spelling `base`.
    LinkRev,
    LinkRev,
    validate_link_rev
);

impl From<RevSpec> for LinkRev {
    fn from(value: RevSpec) -> Self {
        Self(value.into())
    }
}

fn validate_rev(value: &str) -> Result<(), NameReason> {
    if value.is_empty() {
        return Err(NameReason::Empty);
    }
    if matches!(value, "upload" | "build" | "latest" | "repository")
        || is_lower_hex(value, 32)
        || is_lower_hex(value, 40)
        || value.bytes().all(|byte| byte.is_ascii_digit())
    {
        Ok(())
    } else {
        Err(NameReason::InvalidFormat)
    }
}

fn validate_link_rev(value: &str) -> Result<(), NameReason> {
    if value == "base" {
        Ok(())
    } else {
        validate_rev(value)
    }
}

/// A version revision identifier as supplied by the wire, which may be dotted or empty.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct VRev(String);

impl VRev {
    /// Returns the version revision without performing numeric normalization.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<String> for VRev {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl From<VRev> for String {
    fn from(value: VRev) -> Self {
        value.0
    }
}

impl From<&str> for VRev {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

impl FromStr for VRev {
    type Err = Infallible;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Ok(Self::from(value))
    }
}

impl AsRef<str> for VRev {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl Borrow<str> for VRev {
    fn borrow(&self) -> &str {
        self.as_str()
    }
}

impl Display for VRev {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

macro_rules! numeric_id {
    ($(#[$meta:meta])* $ty:ident($inner:ty)) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $ty($inner);

        impl $ty {
            /// Constructs the identifier from its numeric value.
            #[must_use]
            pub const fn new(value: $inner) -> Self {
                Self(value)
            }

            /// Returns the underlying numeric value.
            #[must_use]
            pub const fn get(self) -> $inner {
                self.0
            }
        }

        impl From<$inner> for $ty {
            fn from(value: $inner) -> Self {
                Self::new(value)
            }
        }

        impl From<$ty> for $inner {
            fn from(value: $ty) -> Self {
                value.get()
            }
        }

        impl Display for $ty {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                Display::fmt(&self.get(), f)
            }
        }
    };
}

numeric_id!(
    /// A persisted source revision number, distinct from wire revision selectors.
    Rev(u64)
);

numeric_id!(
    /// A persisted build job ID, not the backend's textual job name or MD5 job token.
    JobId(i64)
);

/// A non-positive value supplied for a positive database identifier or generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("{kind} must be positive, got {value}")]
pub struct InvalidId {
    kind: &'static str,
    value: i64,
}

macro_rules! positive_id {
    ($(#[$meta:meta])* $ty:ident) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(try_from = "i64", into = "i64")]
        pub struct $ty(i64);

        impl $ty {
            /// Returns the positive database value.
            #[must_use]
            pub const fn get(self) -> i64 {
                self.0
            }
        }

        impl TryFrom<i64> for $ty {
            type Error = InvalidId;

            fn try_from(value: i64) -> Result<Self, Self::Error> {
                if value <= 0 {
                    return Err(InvalidId {
                        kind: stringify!($ty),
                        value,
                    });
                }
                Ok(Self(value))
            }
        }

        impl From<$ty> for i64 {
            fn from(value: $ty) -> Self {
                value.get()
            }
        }

        impl Display for $ty {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                Display::fmt(&self.get(), f)
            }
        }
    };
}

positive_id!(
    /// A repository's persistent identity, not reused when its name is reused.
    RepositoryId
);

positive_id!(
    /// The generation of a `published_repos` row, not the repository index generation.
    PublicationGeneration
);

positive_id!(
    /// The persistent identity of an operation trigger token, not its secret value.
    TriggerTokenId
);

positive_id!(
    /// The persistent identity of an accepted operation trigger invocation.
    TriggerInvocationId
);

numeric_id!(
    /// The wire identifier for a particular build job lease generation.
    LeaseId(u64)
);

numeric_id!(
    /// An attempt number for a persisted build job.
    Attempt(u32)
);
