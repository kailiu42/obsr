use std::fmt::{self, Display};
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::name::{
    Arch, NameError, NameKind, NameReason, ProjectName, RepoName, deserialize_string,
};

/// Identifies a repository by the wire key `project/repository`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Prp {
    project: ProjectName,
    repository: RepoName,
}

impl Prp {
    /// Identifies a repository in a validated project.
    #[must_use]
    pub fn new(project: ProjectName, repository: RepoName) -> Self {
        Self {
            project,
            repository,
        }
    }

    /// Returns the project part of the key.
    #[must_use]
    pub fn project(&self) -> &ProjectName {
        &self.project
    }

    /// Returns the repository part of the key.
    #[must_use]
    pub fn repository(&self) -> &RepoName {
        &self.repository
    }

    /// Splits the key without copying its parts.
    #[must_use]
    pub fn into_parts(self) -> (ProjectName, RepoName) {
        (self.project, self.repository)
    }
}

impl Display for Prp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.project, self.repository)
    }
}

impl FromStr for Prp {
    type Err = NameError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let (project, repository) = value
            .split_once('/')
            .ok_or_else(|| NameError::new(NameKind::Prp, value, NameReason::InvalidSeparator))?;
        Ok(Self::new(project.parse()?, repository.parse()?))
    }
}

/// Identifies a build target by the wire key `project/repository/architecture`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Prpa {
    prp: Prp,
    arch: Arch,
}

impl Prpa {
    /// Identifies a build target using validated components.
    #[must_use]
    pub fn new(project: ProjectName, repository: RepoName, arch: Arch) -> Self {
        Self {
            prp: Prp::new(project, repository),
            arch,
        }
    }

    /// Returns the repository key without the architecture component.
    #[must_use]
    pub fn prp(&self) -> &Prp {
        &self.prp
    }

    /// Returns the project part of the key.
    #[must_use]
    pub fn project(&self) -> &ProjectName {
        self.prp.project()
    }

    /// Returns the repository part of the key.
    #[must_use]
    pub fn repository(&self) -> &RepoName {
        self.prp.repository()
    }

    /// Returns the architecture part of the key.
    #[must_use]
    pub fn arch(&self) -> &Arch {
        &self.arch
    }

    /// Splits the key without copying its parts.
    #[must_use]
    pub fn into_parts(self) -> (ProjectName, RepoName, Arch) {
        let (project, repository) = self.prp.into_parts();
        (project, repository, self.arch)
    }
}

impl Display for Prpa {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.prp, self.arch)
    }
}

impl FromStr for Prpa {
    type Err = NameError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let (prp, arch) = value
            .rsplit_once('/')
            .ok_or_else(|| NameError::new(NameKind::Prpa, value, NameReason::InvalidSeparator))?;
        Ok(Self {
            prp: prp.parse()?,
            arch: arch.parse()?,
        })
    }
}

macro_rules! string_key {
    ($ty:ty) => {
        impl TryFrom<&str> for $ty {
            type Error = NameError;

            fn try_from(value: &str) -> Result<Self, Self::Error> {
                value.parse()
            }
        }

        impl TryFrom<String> for $ty {
            type Error = NameError;

            fn try_from(value: String) -> Result<Self, Self::Error> {
                value.parse()
            }
        }

        impl Serialize for $ty {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.collect_str(self)
            }
        }

        impl<'de> Deserialize<'de> for $ty {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                deserialize_string(deserializer)
            }
        }
    };
}

string_key!(Prp);
string_key!(Prpa);
