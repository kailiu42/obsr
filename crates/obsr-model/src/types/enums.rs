use std::fmt::{self, Display};

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::name::deserialize_string;

macro_rules! closed_enum {
    ($(#[$meta:meta])* $ty:ident { $($variant:ident = $wire:literal),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        pub enum $ty {
            $(#[serde(rename = $wire)] $variant,)+
        }

        impl $ty {
            /// Returns the exact spelling used on the wire.
            #[must_use]
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $wire,)+
                }
            }
        }

        impl Display for $ty {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }
    };
}

macro_rules! open_enum {
    ($(#[$meta:meta])* $ty:ident { $($variant:ident = $wire:literal),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum $ty {
            $($variant,)+
            /// An unrecognized wire value, retained verbatim.
            Other(String),
        }

        impl $ty {
            /// Returns the exact spelling used on the wire.
            #[must_use]
            pub fn as_str(&self) -> &str {
                match self {
                    $(Self::$variant => $wire,)+
                    Self::Other(value) => value,
                }
            }

            fn known(value: &str) -> Option<Self> {
                match value {
                    $($wire => Some(Self::$variant),)+
                    _ => None,
                }
            }
        }

        impl From<&str> for $ty {
            fn from(value: &str) -> Self {
                Self::known(value).unwrap_or_else(|| Self::Other(value.to_owned()))
            }
        }

        impl From<String> for $ty {
            fn from(value: String) -> Self {
                Self::known(&value).unwrap_or(Self::Other(value))
            }
        }

        impl Display for $ty {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }

        impl Serialize for $ty {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(self.as_str())
            }
        }

        impl<'de> Deserialize<'de> for $ty {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                deserialize_string(deserializer)
            }
        }
    };
}

closed_enum!(
    /// A role granted on a project or package.
    LocalRole {
        Maintainer = "maintainer",
        Bugowner = "bugowner",
        Reviewer = "reviewer",
        Downloader = "downloader",
        Reader = "reader",
    }
);

open_enum!(
    /// A site-wide role title, including roles defined by the instance.
    GlobalRole {
        Admin = "Admin",
        User = "User",
        Staff = "Staff",
        Moderator = "Moderator",
    }
);

closed_enum!(
    /// The behavior governed by a project or package flag.
    FlagKind {
        Build = "build",
        Publish = "publish",
        Debuginfo = "debuginfo",
        UseForBuild = "useforbuild",
        Check = "check",
        BinaryDownload = "binarydownload",
        SourceAccess = "sourceaccess",
        Access = "access",
        Lock = "lock",
    }
);

closed_enum!(
    /// The setting of a single flag rule.
    FlagState {
        Enable = "enable",
        Disable = "disable",
    }
);

closed_enum!(
    /// The project classification used by maintenance workflows.
    ProjectKind {
        Standard = "standard",
        Maintenance = "maintenance",
        MaintenanceIncident = "maintenance_incident",
        MaintenanceRelease = "maintenance_release",
    }
);

closed_enum!(
    /// How far a change propagates rebuilds to dependent packages.
    RebuildMode {
        Transitive = "transitive",
        Direct = "direct",
        Local = "local",
    }
);

closed_enum!(
    /// The one operation authorized by an operation trigger token.
    TriggerOperation {
        Rebuild = "rebuild",
        Runservice = "runservice",
        Release = "release",
        Scmsync = "scmsync",
    }
);

closed_enum!(
    /// How a repository waits for dependencies before building a package.
    BlockMode {
        All = "all",
        Local = "local",
        Never = "never",
    }
);

closed_enum!(
    /// Which packages inherited through project links a repository builds.
    LinkedBuildMode {
        Off = "off",
        LocalDep = "localdep",
        AllDirect = "alldirect",
        AllDirectOrLocalDep = "alldirect_or_localdep",
        All = "all",
    }
);

open_enum!(
    /// A package build status reported by OBS.
    PackageCode {
        Unresolvable = "unresolvable",
        Succeeded = "succeeded",
        Failed = "failed",
        Broken = "broken",
        Disabled = "disabled",
        Excluded = "excluded",
        Blocked = "blocked",
        Locked = "locked",
        Unknown = "unknown",
        Scheduled = "scheduled",
        Dispatching = "dispatching",
        Building = "building",
        Signing = "signing",
        Finished = "finished",
        Deleting = "deleting",
    }
);

open_enum!(
    /// The combined scheduler and publisher state of a repository.
    RepoStateCode {
        Unknown = "unknown",
        Broken = "broken",
        Scheduling = "scheduling",
        Blocked = "blocked",
        Building = "building",
        Finished = "finished",
        Publishing = "publishing",
        Published = "published",
        Unpublished = "unpublished",
        PublishFailed = "publishfailed",
    }
);

open_enum!(
    /// Status of a repository publication.
    ///
    /// Map publisher states `publishing` to `building`, `published` to
    /// `succeeded`, and `failed` to `failed`. Use `unknown` for `unpublished`
    /// or a missing record: OBS removes `:repoinfo` on unpublish.
    PublishCode {
        Building = "building",
        Succeeded = "succeeded",
        Failed = "failed",
        Unknown = "unknown",
    }
);

open_enum!(
    /// The outcome of a completed build attempt.
    BuildOutcome {
        Succeeded = "succeeded",
        Failed = "failed",
        Unchanged = "unchanged",
        BadHost = "badhost",
        GenBuildReqs = "genbuildreqs",
    }
);
