use std::{ffi::NulError, fmt};

use crate::ffi;

/// The repository data cookie expected by BSSolv package-cache updates.
pub const REPO_COOKIE: &str = "buildservice repo 1.1";

macro_rules! id {
    ($id:ident, $doc:literal) => {
        #[doc = $doc]
        #[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
        #[repr(transparent)]
        pub struct $id(pub(crate) ffi::Id);

        impl $id {
            /// Returns the libsolv number for this pool-local identifier.
            #[must_use]
            pub const fn as_raw(self) -> i32 {
                self.0
            }
        }
    };
}

id!(RepoId, "A repository slot in one [`crate::Pool`].");
id!(PackageId, "A solvable slot in one [`crate::Pool`].");
id!(
    DependencyId,
    "An interned dependency, including relation nodes, in one [`crate::Pool`]."
);

impl PackageId {
    /// The built-in system provider, not owned by a repository.
    pub const SYSTEM: Self = Self(ffi::SYSTEMSOLVABLE as ffi::Id);
}

impl DependencyId {
    /// The libsolv `any` architecture ID used in Debian multiarch relations.
    pub const ARCH_ANY: Self = Self(ffi::ARCH_ANY as ffi::Id);

    /// Whether this ID separates prerequirements from ordinary requirements.
    #[must_use]
    pub fn is_prereq_marker(self) -> bool {
        self.0 == ffi::SOLVABLE_PREREQMARKER as ffi::Id
    }

    /// Whether this ID separates generated file provides from ordinary provides.
    #[must_use]
    pub fn is_file_marker(self) -> bool {
        self.0 == ffi::SOLVABLE_FILEMARKER as ffi::Id
    }
}

/// Native package semantics; also selects the parser for a binary package.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum DistType {
    /// RPM.
    #[default]
    Rpm,
    /// Debian dpkg.
    Deb,
    /// Arch Linux pacman.
    Arch,
    /// Alpine APK.
    Apk,
}

impl DistType {
    pub(crate) fn raw(self) -> i32 {
        match self {
            Self::Rpm => ffi::DISTTYPE_RPM as i32,
            Self::Deb => ffi::DISTTYPE_DEB as i32,
            Self::Arch => ffi::DISTTYPE_ARCH as i32,
            Self::Apk => ffi::DISTTYPE_APK as i32,
        }
    }
}

/// A solvable's dependency list.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DependencyKind {
    /// Capabilities supplied by this solvable.
    Provides,
    /// Required capabilities.
    Requires,
    /// Incompatible capabilities.
    Conflicts,
    /// Packages made obsolete by this solvable.
    Obsoletes,
    /// Strong recommendations.
    Recommends,
    /// Weak recommendations.
    Suggests,
    /// Reverse recommendations.
    Supplements,
    /// Reverse suggestions.
    Enhances,
}

impl DependencyKind {
    pub(crate) fn key(self) -> ffi::Id {
        (match self {
            Self::Provides => ffi::SOLVABLE_PROVIDES,
            Self::Requires => ffi::SOLVABLE_REQUIRES,
            Self::Conflicts => ffi::SOLVABLE_CONFLICTS,
            Self::Obsoletes => ffi::SOLVABLE_OBSOLETES,
            Self::Recommends => ffi::SOLVABLE_RECOMMENDS,
            Self::Suggests => ffi::SOLVABLE_SUGGESTS,
            Self::Supplements => ffi::SOLVABLE_SUPPLEMENTS,
            Self::Enhances => ffi::SOLVABLE_ENHANCES,
        }) as ffi::Id
    }
}

/// All lists used to describe a solvable's dependency relations.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Dependencies<T> {
    /// Capabilities supplied.
    pub provides: T,
    /// Required capabilities.
    pub requires: T,
    /// Incompatible capabilities.
    pub conflicts: T,
    /// Packages made obsolete.
    pub obsoletes: T,
    /// Strong recommendations.
    pub recommends: T,
    /// Weak recommendations.
    pub suggests: T,
    /// Reverse recommendations.
    pub supplements: T,
    /// Reverse suggestions.
    pub enhances: T,
}

/// The comparison or rich operator of a libsolv relation node.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Relation {
    /// Version is greater than the right operand.
    Greater,
    /// Version equals the right operand.
    Equal,
    /// Version is less than the right operand.
    Less,
    /// Version is greater than or equal to the right operand.
    GreaterEqual,
    /// Version is less than or equal to the right operand.
    LessEqual,
    /// Version is not equal to the right operand.
    NotEqual,
    /// All three version comparison bits are set.
    AnyVersion,
    /// Both capabilities must be present.
    And,
    /// At least one capability must be present.
    Or,
    /// One package must provide both operands.
    With,
    /// One package must provide only the left operand.
    Without,
    /// Require the left operand when the right operand is true.
    If,
    /// Require the left operand when the right operand is false.
    Unless,
    /// Branch pair nested in an `if` or `unless` operand.
    Else,
    /// A namespaced dependency.
    Namespace,
    /// Dependency using a particular architecture.
    Arch,
    /// A file conflict.
    FileConflict,
    /// A compatible range.
    Compat,
    /// A package kind filter.
    Kind,
    /// A Debian multiarch annotation.
    Multiarch,
    /// A stored parse error.
    Error,
    /// A Conda relation found in serialized data.
    Conda,
    /// A raw operator unknown to this interface.
    Other(i32),
}

impl Relation {
    /// Maps a libsolv operator or bitwise version flag combination.
    #[must_use]
    pub fn from_flags(flags: i32) -> Self {
        match flags as u32 {
            ffi::REL_GT => Self::Greater,
            ffi::REL_EQ => Self::Equal,
            ffi::REL_LT => Self::Less,
            3 => Self::GreaterEqual,
            5 => Self::NotEqual,
            6 => Self::LessEqual,
            7 => Self::AnyVersion,
            ffi::REL_AND => Self::And,
            ffi::REL_OR => Self::Or,
            ffi::REL_WITH => Self::With,
            ffi::REL_WITHOUT => Self::Without,
            ffi::REL_COND => Self::If,
            ffi::REL_UNLESS => Self::Unless,
            ffi::REL_ELSE => Self::Else,
            ffi::REL_NAMESPACE => Self::Namespace,
            ffi::REL_ARCH => Self::Arch,
            ffi::REL_FILECONFLICT => Self::FileConflict,
            ffi::REL_COMPAT => Self::Compat,
            ffi::REL_KIND => Self::Kind,
            ffi::REL_MULTIARCH => Self::Multiarch,
            ffi::REL_ERROR => Self::Error,
            ffi::REL_CONDA => Self::Conda,
            _ => Self::Other(flags),
        }
    }

    /// Returns the libsolv operator or version flag bits for this relation.
    #[must_use]
    pub fn flags(self) -> i32 {
        let flags = match self {
            Self::Greater => ffi::REL_GT,
            Self::Equal => ffi::REL_EQ,
            Self::Less => ffi::REL_LT,
            Self::GreaterEqual => ffi::REL_GT | ffi::REL_EQ,
            Self::NotEqual => ffi::REL_GT | ffi::REL_LT,
            Self::LessEqual => ffi::REL_LT | ffi::REL_EQ,
            Self::AnyVersion => ffi::REL_GT | ffi::REL_EQ | ffi::REL_LT,
            Self::And => ffi::REL_AND,
            Self::Or => ffi::REL_OR,
            Self::With => ffi::REL_WITH,
            Self::Without => ffi::REL_WITHOUT,
            Self::If => ffi::REL_COND,
            Self::Unless => ffi::REL_UNLESS,
            Self::Else => ffi::REL_ELSE,
            Self::Namespace => ffi::REL_NAMESPACE,
            Self::Arch => ffi::REL_ARCH,
            Self::FileConflict => ffi::REL_FILECONFLICT,
            Self::Compat => ffi::REL_COMPAT,
            Self::Kind => ffi::REL_KIND,
            Self::Multiarch => ffi::REL_MULTIARCH,
            Self::Error => ffi::REL_ERROR,
            Self::Conda => ffi::REL_CONDA,
            Self::Other(flags) => return flags,
        };
        flags as i32
    }
}

/// The shape of an interned dependency.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DependencyParts {
    /// An interned name or version (see [`crate::Pool::dependency_atom`]).
    Atom,
    /// Two pool-local operands and their operator.
    Relation {
        /// The left operand.
        name: DependencyId,
        /// The right operand.
        evr: DependencyId,
        /// The native operator.
        operator: Relation,
    },
}

/// Complete data for an in-memory package, before BSSolv self-provide processing.
#[derive(Clone, Debug, Default)]
pub struct PackageInput<'a> {
    /// Package name.
    pub name: &'a str,
    /// Combined epoch, version, and release.
    pub evr: &'a str,
    /// Native architecture name.
    pub arch: &'a str,
    /// Dependency lists, preserving caller order.
    pub dependencies: Dependencies<&'a [DependencyId]>,
    /// Installable artifact path.
    pub location: Option<&'a str>,
    /// Source package name.
    pub source: Option<&'a str>,
    /// BSSolv build identifier.
    pub build_id: Option<&'a str>,
    /// Hex MD5 package identifier.
    pub header_md5: Option<&'a str>,
    /// Checksum in `algorithm:hex` format.
    pub checksum: Option<&'a str>,
    /// Header checksum in `algorithm:hex` format.
    pub header_id: Option<&'a str>,
    /// Debian multiarch value.
    pub multiarch: Option<&'a str>,
    /// Build Service annotation.
    pub annotation: Option<&'a str>,
    /// Module membership.
    pub modules: &'a [&'a str],
}

/// BSSolv metadata stored on a repository rather than on a package.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RepoMetadata<'a> {
    /// Repository data-format cookie.
    pub cookie: Option<&'a str>,
    /// Download-on-demand base URL.
    pub dod_url: Option<&'a str>,
    /// Download-on-demand cookie.
    pub dod_cookie: Option<&'a str>,
    /// Download-on-demand resources.
    pub dod_resources: Vec<String>,
    /// Whether this is the synthetic external repository.
    pub external: bool,
}

/// An error at the native solver boundary.
#[derive(Debug)]
pub enum Error {
    /// A repository index no longer refers to a live repository.
    InvalidRepo(RepoId),
    /// A solvable index does not name a live package.
    InvalidPackage(PackageId),
    /// A dependency index does not name an atom or relation in this pool.
    InvalidDependency(DependencyId),
    /// The dependency includes a non-UTF-8 atom.
    NonUtf8Dependency(DependencyId),
    /// Text input contained an interior NUL.
    Nul(NulError),
    /// Mandatory package or dependency text was not UTF-8.
    Utf8(std::str::Utf8Error),
    /// The native parser could not read this dependency.
    InvalidDependencyText,
    /// An input did not satisfy a solver invariant.
    InvalidInput(&'static str),
    /// The operation needs an up-to-date provider index.
    MissingProviderIndex,
    /// The repository must be internalized before it can be serialized.
    NotInternalized(RepoId),
    /// libsolv reports a parse or I/O error.
    Native {
        /// The operation that reported the error.
        operation: &'static str,
        /// Native status or `-1` for a failed stream operation.
        code: i32,
        /// Text returned by libsolv.
        message: String,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRepo(id) => write!(f, "invalid repository ID {}", id.0),
            Self::InvalidPackage(id) => write!(f, "invalid package ID {}", id.0),
            Self::InvalidDependency(id) => write!(f, "invalid dependency ID {}", id.0),
            Self::NonUtf8Dependency(id) => write!(f, "non-UTF-8 dependency ID {}", id.0),
            Self::Nul(error) => fmt::Display::fmt(error, f),
            Self::Utf8(error) => fmt::Display::fmt(error, f),
            Self::InvalidDependencyText => f.write_str("invalid dependency text"),
            Self::InvalidInput(message) => f.write_str(message),
            Self::MissingProviderIndex => f.write_str("provider index has not been created"),
            Self::NotInternalized(id) => write!(f, "repository {} is not internalized", id.0),
            Self::Native {
                operation,
                code,
                message,
            } => {
                write!(f, "{operation} failed ({code}): {message}")
            }
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Nul(error) => Some(error),
            Self::Utf8(error) => Some(error),
            _ => None,
        }
    }
}

impl From<NulError> for Error {
    fn from(error: NulError) -> Self {
        Self::Nul(error)
    }
}

impl From<std::str::Utf8Error> for Error {
    fn from(error: std::str::Utf8Error) -> Self {
        Self::Utf8(error)
    }
}

#[cfg(test)]
mod tests {
    use super::{Relation, ffi};
    use Relation::*;

    #[test]
    fn known_relation_flags_round_trip() {
        for (relation, flags) in [
            (Greater, ffi::REL_GT),
            (Equal, ffi::REL_EQ),
            (Less, ffi::REL_LT),
            (GreaterEqual, ffi::REL_GT | ffi::REL_EQ),
            (LessEqual, ffi::REL_LT | ffi::REL_EQ),
            (NotEqual, ffi::REL_GT | ffi::REL_LT),
            (AnyVersion, ffi::REL_GT | ffi::REL_EQ | ffi::REL_LT),
            (And, ffi::REL_AND),
            (Or, ffi::REL_OR),
            (With, ffi::REL_WITH),
            (Without, ffi::REL_WITHOUT),
            (If, ffi::REL_COND),
            (Unless, ffi::REL_UNLESS),
            (Else, ffi::REL_ELSE),
            (Namespace, ffi::REL_NAMESPACE),
            (Arch, ffi::REL_ARCH),
            (FileConflict, ffi::REL_FILECONFLICT),
            (Compat, ffi::REL_COMPAT),
            (Kind, ffi::REL_KIND),
            (Multiarch, ffi::REL_MULTIARCH),
            (Error, ffi::REL_ERROR),
            (Conda, ffi::REL_CONDA),
        ] {
            assert_eq!(relation.flags(), flags as i32, "{relation:?}");
            assert_eq!(
                Relation::from_flags(flags as i32),
                relation,
                "flags {flags}"
            );
        }
    }

    #[test]
    fn unknown_relation_flags_round_trip_without_losing_bits() {
        for flags in [0, -1, i32::MIN, i32::MAX] {
            let relation = Relation::from_flags(flags);
            assert_eq!(relation, Other(flags));
            assert_eq!(relation.flags(), flags);
        }
    }
}
