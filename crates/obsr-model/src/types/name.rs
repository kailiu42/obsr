use std::fmt::{self, Display};
use std::marker::PhantomData;

use serde::Deserializer;
use serde::de::{self, Visitor};

const MAX_IDENTIFIER_LEN: usize = 200;
const MIN_ACCOUNT_LEN: usize = 2;
const MAX_ACCOUNT_LEN: usize = 100;

/// The identifier being parsed when validation failed.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NameKind {
    Project,
    Package,
    Multibuild,
    Repository,
    Architecture,
    Login,
    GroupTitle,
    FileName,
    Md5,
    Sha256,
    SrcMd5,
    RevSpec,
    LinkRev,
    Prp,
    Prpa,
}

impl Display for NameKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Project => "project name",
            Self::Package => "package name",
            Self::Multibuild => "multibuild name",
            Self::Repository => "repository name",
            Self::Architecture => "architecture",
            Self::Login => "login",
            Self::GroupTitle => "group title",
            Self::FileName => "filename",
            Self::Md5 => "MD5",
            Self::Sha256 => "SHA-256",
            Self::SrcMd5 => "source checksum",
            Self::RevSpec => "revision selector",
            Self::LinkRev => "link revision selector",
            Self::Prp => "project/repository",
            Self::Prpa => "project/repository/architecture",
        })
    }
}

/// Why a string did not meet its identifier's syntax.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NameReason {
    Empty,
    Length { min: usize, max: usize },
    InvalidCharacter,
    InvalidPrefix,
    InvalidSeparator,
    InvalidFormat,
    Reserved,
}

impl Display for NameReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("must not be empty"),
            Self::Length { min, max } => write!(f, "length must be between {min} and {max}"),
            Self::InvalidCharacter => f.write_str("contains an invalid character"),
            Self::InvalidPrefix => f.write_str("starts with an invalid character"),
            Self::InvalidSeparator => f.write_str("contains a misplaced separator"),
            Self::InvalidFormat => f.write_str("does not match the expected syntax"),
            Self::Reserved => f.write_str("uses a reserved name"),
        }
    }
}

/// Lossless validation error used at the OBS boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NameError {
    pub kind: NameKind,
    pub value: String,
    pub reason: NameReason,
}

impl NameError {
    pub(super) fn new(kind: NameKind, value: impl Into<String>, reason: NameReason) -> Self {
        Self {
            kind,
            value: value.into(),
            reason,
        }
    }
}

impl Display for NameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid {} {:?}: {}", self.kind, self.value, self.reason)
    }
}

impl std::error::Error for NameError {}

pub(super) fn deserialize_string<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: TryFrom<String> + for<'a> TryFrom<&'a str>,
    <T as TryFrom<String>>::Error: Display,
    for<'a> <T as TryFrom<&'a str>>::Error: Display,
{
    struct StringVisitor<T>(PhantomData<T>);

    impl<T> Visitor<'_> for StringVisitor<T>
    where
        T: TryFrom<String> + for<'a> TryFrom<&'a str>,
        <T as TryFrom<String>>::Error: Display,
        for<'a> <T as TryFrom<&'a str>>::Error: Display,
    {
        type Value = T;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a string")
        }

        fn visit_str<E: de::Error>(self, value: &str) -> Result<T, E> {
            T::try_from(value).map_err(E::custom)
        }

        fn visit_string<E: de::Error>(self, value: String) -> Result<T, E> {
            T::try_from(value).map_err(E::custom)
        }
    }

    deserializer.deserialize_string(StringVisitor(PhantomData))
}

macro_rules! validated_string {
    ($(#[$meta:meta])* $ty:ident, $kind:ident, $validate:expr) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $ty(String);

        impl $ty {
            /// Returns the original wire spelling without allocating.
            #[must_use]
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl TryFrom<String> for $ty {
            type Error = super::name::NameError;

            fn try_from(value: String) -> Result<Self, Self::Error> {
                match ($validate)(&value) {
                    Ok(()) => Ok(Self(value)),
                    Err(reason) => Err(Self::Error::new(super::name::NameKind::$kind, value, reason)),
                }
            }
        }

        impl std::str::FromStr for $ty {
            type Err = super::name::NameError;

            fn from_str(value: &str) -> Result<Self, Self::Err> {
                ($validate)(value)
                    .map_err(|reason| Self::Err::new(super::name::NameKind::$kind, value, reason))?;
                Ok(Self(value.to_owned()))
            }
        }

        impl TryFrom<&str> for $ty {
            type Error = super::name::NameError;

            fn try_from(value: &str) -> Result<Self, Self::Error> {
                value.parse()
            }
        }

        impl From<$ty> for String {
            fn from(value: $ty) -> Self {
                value.0
            }
        }

        impl AsRef<str> for $ty {
            fn as_ref(&self) -> &str {
                self.as_str()
            }
        }

        impl std::borrow::Borrow<str> for $ty {
            fn borrow(&self) -> &str {
                self.as_str()
            }
        }

        impl std::fmt::Display for $ty {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(self.as_str())
            }
        }

        impl serde::Serialize for $ty {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(self.as_str())
            }
        }

        impl<'de> serde::Deserialize<'de> for $ty {
            fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                super::name::deserialize_string(deserializer)
            }
        }
    };
}

pub(super) use validated_string;

validated_string!(
    /// A project identifier accepted by both Rails `Project.valid_name?` and `verify_projid`.
    ///
    /// Rails additionally restricts identifiers to ASCII letters, digits and `-+_.:`.
    ProjectName,
    Project,
    validate_project
);

validated_string!(
    /// A source package identifier, including the generated `_product:x` and `_patchinfo:x`.
    ///
    /// Ordinary packages must start with an ASCII letter or digit, as required by Rails.
    /// An ordinary package with a flavor is a [`MultibuildName`] instead.
    PackageName,
    Package,
    validate_package
);

validated_string!(
    /// A build container identifier: a plain package or `package:flavor`.
    ///
    /// Flavored identifiers follow Rails `allow_multibuild` and the backend's single-flavor
    /// rule. `_project` and `_pattern` cannot have flavors.
    MultibuildName,
    Multibuild,
    validate_multibuild
);

validated_string!(
    /// A repository identifier accepted by both Rails and `verify_repoid`.
    ///
    /// Unlike Rails, the backend rejects names starting with `.` and the name `0`.
    RepoName,
    Repository,
    validate_repository
);

validated_string!(
    /// A syntactically valid architecture, not necessarily listed in [`KNOWN_ARCHS`].
    Arch,
    Architecture,
    validate_arch
);

validated_string!(
    /// A login matching Rails `User` validation, including spaces and permitted punctuation.
    Login,
    Login,
    validate_login
);

validated_string!(
    /// A group title matching Rails `Group` validation.
    GroupTitle,
    GroupTitle,
    validate_group
);

validated_string!(
    /// A single filename following the backend `verify_filename` rules.
    FileName,
    FileName,
    validate_filename
);

/// The `build-arch` values from upstream `obs.rng`, for project meta checks.
pub const KNOWN_ARCHS: &[&str] = &[
    "noarch",
    "aarch64",
    "aarch64_ilp32",
    "armv4l",
    "armv5l",
    "armv6l",
    "armv7l",
    "armv5el",
    "armv6el",
    "armv7el",
    "armv7hl",
    "armv8el",
    "hppa",
    "m68k",
    "i386",
    "i486",
    "i586",
    "i686",
    "athlon",
    "ia64",
    "k1om",
    "loongarch64",
    "mips",
    "mipsel",
    "mips32",
    "mips64",
    "mips64el",
    "ppc",
    "ppc64",
    "ppc64p7",
    "ppc64le",
    "riscv64",
    "s390",
    "s390x",
    "sh4",
    "sparc",
    "sparc64",
    "sparc64v",
    "sparcv8",
    "sparcv9",
    "sparcv9v",
    "x86_64",
    "local",
];

impl ProjectName {
    /// Reports whether the project is in the case-sensitive `home:` namespace.
    #[must_use]
    pub fn is_home(&self) -> bool {
        self.as_str().starts_with("home:")
    }

    /// Returns the nearest syntactically valid parent name without checking existence.
    #[must_use]
    pub fn parent(&self) -> Option<&str> {
        self.parents().next()
    }

    /// Iterates over possible parent names, nearest first, skipping the invalid name `0`.
    pub fn parents(&self) -> impl Iterator<Item = &str> + '_ {
        std::iter::successors(parent(self.as_str()), |&name| parent(name))
    }
}

fn parent(name: &str) -> Option<&str> {
    let (parent, _) = name.rsplit_once(':')?;
    // The only invalid prefix of a validated project name is the special value "0".
    (parent != "0").then_some(parent)
}

fn validate_project(value: &str) -> Result<(), NameReason> {
    bounded(value, 1, MAX_IDENTIFIER_LEN)?;
    if value == "0" {
        return Err(NameReason::Reserved);
    }
    if value.starts_with(['_', '.', ':']) {
        return Err(NameReason::InvalidPrefix);
    }
    if value.ends_with(':')
        || value
            .as_bytes()
            .windows(2)
            .any(|pair| matches!(pair, [b':', b':' | b'_' | b'.']))
    {
        return Err(NameReason::InvalidSeparator);
    }
    characters(value, |byte| package_char(byte) || byte == b':')
}

fn validate_package(value: &str) -> Result<(), NameReason> {
    bounded(value, 1, MAX_IDENTIFIER_LEN)?;
    if matches!(value, "_product" | "_pattern" | "_project" | "_patchinfo") {
        return Ok(());
    }
    if let Some(suffix) = value
        .strip_prefix("_product:")
        .or_else(|| value.strip_prefix("_patchinfo:"))
    {
        return package_label(suffix);
    }
    if value == "0" {
        return Err(NameReason::Reserved);
    }
    package_label(value)
}

fn validate_multibuild(value: &str) -> Result<(), NameReason> {
    bounded(value, 1, MAX_IDENTIFIER_LEN)?;
    let Some((package, flavor)) = value.split_once(':') else {
        return validate_package(value);
    };
    validate_package(package)?;
    if matches!(package, "_project" | "_pattern") {
        return Err(NameReason::InvalidSeparator);
    }
    if matches!(package, "_product" | "_patchinfo") {
        return package_label(flavor);
    }
    if flavor.is_empty() {
        return Err(NameReason::Empty);
    }
    if flavor.starts_with(['_', '.']) {
        return Err(NameReason::InvalidPrefix);
    }
    characters(flavor, package_char)
}

fn package_label(value: &str) -> Result<(), NameReason> {
    let Some(first) = value.bytes().next() else {
        return Err(NameReason::Empty);
    };
    if !first.is_ascii_alphanumeric() {
        return Err(NameReason::InvalidPrefix);
    }
    characters(value, package_char)
}

fn validate_repository(value: &str) -> Result<(), NameReason> {
    bounded(value, 1, MAX_IDENTIFIER_LEN)?;
    if value == "0" {
        return Err(NameReason::Reserved);
    }
    if value.starts_with(['_', '.']) {
        return Err(NameReason::InvalidPrefix);
    }
    characters(value, |byte| path_char(byte) && byte != b':')
}

fn validate_arch(value: &str) -> Result<(), NameReason> {
    bounded(value, 1, MAX_IDENTIFIER_LEN)?;
    if value == "0" {
        return Err(NameReason::Reserved);
    }
    // The Perl backend sees URI-decoded octets; verify_simple allows 0x80..=0xff.
    // verify_arch excludes '.' and ':' even though verify_simple permits them.
    characters(value, |byte| {
        word_char(byte) || b"-+=,%{}@#~^".contains(&byte) || !byte.is_ascii()
    })
}

fn validate_login(value: &str) -> Result<(), NameReason> {
    bounded(value, MIN_ACCOUNT_LEN, MAX_ACCOUNT_LEN)?;
    // Rails validates both the character set and presence (all spaces are blank).
    if value.bytes().all(|byte| byte == b' ') {
        return Err(NameReason::Empty);
    }
    characters(value, |byte| {
        word_char(byte) || b" $^-.#*+&'\"".contains(&byte)
    })
}

fn validate_group(value: &str) -> Result<(), NameReason> {
    bounded(value, MIN_ACCOUNT_LEN, MAX_ACCOUNT_LEN)?;
    characters(value, |byte| word_char(byte) || matches!(byte, b'.' | b'-'))
}

fn validate_filename(value: &str) -> Result<(), NameReason> {
    if value.is_empty() {
        return Err(NameReason::Empty);
    }
    if value.starts_with('.') {
        return Err(NameReason::InvalidPrefix);
    }
    characters(value, path_char)
}

fn bounded(value: &str, min: usize, max: usize) -> Result<(), NameReason> {
    if value.is_empty() {
        return Err(NameReason::Empty);
    }
    if !(min..=max).contains(&value.len()) {
        return Err(NameReason::Length { min, max });
    }
    Ok(())
}

fn characters(value: &str, allowed: impl Fn(u8) -> bool) -> Result<(), NameReason> {
    if value.bytes().all(allowed) {
        Ok(())
    } else {
        Err(NameReason::InvalidCharacter)
    }
}

fn word_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

fn package_char(byte: u8) -> bool {
    word_char(byte) || matches!(byte, b'-' | b'+' | b'.')
}

fn path_char(byte: u8) -> bool {
    // verify_filename and verify_repoid reject slash and ASCII C0, not DEL.
    byte >= b' ' && byte != b'/'
}
