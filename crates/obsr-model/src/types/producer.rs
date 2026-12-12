use std::fmt::{self, Display};
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::name::{MultibuildName, NameError, deserialize_string};

/// The producer of a repository binary: a built package or a repository upload.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Producer {
    /// A source package or one of its build flavors.
    Package(MultibuildName),
    /// An upload directly to the repository, without a source package.
    Volatile,
}

impl Producer {
    /// Reserved identifier for binaries uploaded directly to a repository.
    pub const VOLATILE: &str = "_volatile";

    /// Returns the producer's wire identifier without allocating.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Package(package) => package.as_str(),
            Self::Volatile => Self::VOLATILE,
        }
    }

    /// Returns the build container, if the binary came from a package build.
    #[must_use]
    pub fn as_package(&self) -> Option<&MultibuildName> {
        match self {
            Self::Package(package) => Some(package),
            Self::Volatile => None,
        }
    }
}

impl From<MultibuildName> for Producer {
    fn from(package: MultibuildName) -> Self {
        Self::Package(package)
    }
}

impl FromStr for Producer {
    type Err = NameError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value == Self::VOLATILE {
            Ok(Self::Volatile)
        } else {
            value.parse().map(Self::Package)
        }
    }
}

impl TryFrom<&str> for Producer {
    type Error = NameError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        value.parse()
    }
}

impl TryFrom<String> for Producer {
    type Error = NameError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        if value == Self::VOLATILE {
            Ok(Self::Volatile)
        } else {
            MultibuildName::try_from(value).map(Self::Package)
        }
    }
}

impl Display for Producer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for Producer {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for Producer {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserialize_string(deserializer)
    }
}
