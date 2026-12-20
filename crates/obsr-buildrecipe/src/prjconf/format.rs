use super::combine::trim_space;
use super::{BuildConfig, trim_space_start};
use crate::perl::split_ws;
use crate::preprocess::needed_for_build;

/// A supported combination of recipe, dependency, and repository formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RepositoryFormat {
    /// RPM spec recipes, RPM dependencies, and RPM metadata.
    Rpm,
    /// Debian source recipes, DEB dependencies, and Debian metadata.
    Debian,
    /// PKGBUILD recipes, Arch dependencies, and Arch metadata.
    Arch,
    /// APKBUILD recipes, APK dependencies, and Alpine repository metadata.
    Apk,
}

impl RepositoryFormat {
    /// Canonical project `Type`.
    #[must_use]
    pub const fn recipe(self) -> &'static str {
        match self {
            Self::Rpm => "spec",
            Self::Debian => "dsc",
            Self::Arch => "arch",
            Self::Apk => "apk",
        }
    }

    /// Canonical dependency `Binarytype`.
    #[must_use]
    pub const fn binary(self) -> &'static str {
        match self {
            Self::Rpm => "rpm",
            Self::Debian => "deb",
            Self::Arch => "arch",
            Self::Apk => "apk",
        }
    }

    /// Canonical publication `Repotype`.
    #[must_use]
    pub const fn repository(self) -> &'static str {
        match self {
            Self::Rpm => "rpm-md",
            Self::Debian => "debian",
            Self::Arch => "arch",
            Self::Apk => "apk",
        }
    }

    /// Supported binary package filename suffixes, including the leading dot.
    #[must_use]
    pub const fn binary_suffixes(self) -> &'static [&'static str] {
        match self {
            Self::Rpm => &[".rpm"],
            Self::Debian => &[".deb"],
            Self::Arch => &[".pkg.tar.gz", ".pkg.tar.xz", ".pkg.tar.zst"],
            Self::Apk => &[".apk"],
        }
    }
}

/// Validates the format triplet of a parsed, architecture-specific project config.
///
/// An absent `Repotype` defaults to the format implied by `Binarytype`, except
/// for APK, which requires an explicit `Repotype: apk`.
///
/// # Errors
///
/// Reports missing APK `Repotype` or the offending directive and value when a
/// format is unsupported or conflicts with another directive.
pub fn effective_format(config: &BuildConfig) -> Result<RepositoryFormat, String> {
    validate_formats(
        config.recipe_type.as_slice(),
        config.binarytype.as_slice(),
        // Repository options follow the format name after a colon.
        config
            .repotype
            .iter()
            .map(|value| value.split(|&b| b == b':').next().unwrap_or_default()),
    )
    .map_err(|error| match error {
        FormatError::MissingApkRepository => "APK format requires explicit Repotype: apk".into(),
        FormatError::Unsupported { directive, value } => format!(
            "unsupported {directive}: {:?}",
            String::from_utf8_lossy(value)
        ),
        FormatError::Conflict {
            directive,
            value,
            expected,
        } => format!(
            "conflicting {directive}: {:?} (expected {expected:?})",
            String::from_utf8_lossy(value)
        ),
    })
}

#[derive(Debug)]
pub(super) enum FormatError<'config> {
    MissingApkRepository,
    Unsupported {
        directive: &'static str,
        value: &'config [u8],
    },
    Conflict {
        directive: &'static str,
        value: &'config [u8],
        expected: &'static str,
    },
}

pub(super) fn validate_formats<'config>(
    recipe: &'config [u8],
    binary: &'config [u8],
    repositories: impl IntoIterator<Item = &'config [u8]>,
) -> Result<RepositoryFormat, FormatError<'config>> {
    let recipe_format = match recipe {
        b"spec" => RepositoryFormat::Rpm,
        b"dsc" => RepositoryFormat::Debian,
        b"arch" => RepositoryFormat::Arch,
        b"apk" => RepositoryFormat::Apk,
        _ => {
            return Err(FormatError::Unsupported {
                directive: "Type",
                value: recipe,
            });
        }
    };
    let binary_format = match binary {
        b"rpm" => RepositoryFormat::Rpm,
        b"deb" => RepositoryFormat::Debian,
        b"arch" => RepositoryFormat::Arch,
        b"apk" => RepositoryFormat::Apk,
        _ => {
            return Err(FormatError::Unsupported {
                directive: "Binarytype",
                value: binary,
            });
        }
    };
    if binary_format != recipe_format {
        return Err(FormatError::Conflict {
            directive: "Binarytype",
            value: binary,
            expected: recipe_format.binary(),
        });
    }
    let mut has_repository = false;
    for value in repositories {
        let repository_format = match value {
            b"rpm-md" | b"rpm-md-legacy" => RepositoryFormat::Rpm,
            b"debian" => RepositoryFormat::Debian,
            b"arch" => RepositoryFormat::Arch,
            b"apk" => RepositoryFormat::Apk,
            _ => {
                return Err(FormatError::Unsupported {
                    directive: "Repotype",
                    value,
                });
            }
        };
        if repository_format != binary_format {
            return Err(FormatError::Conflict {
                directive: "Repotype",
                value,
                expected: binary_format.repository(),
            });
        }
        has_repository = true;
    }
    if binary_format == RepositoryFormat::Apk && !has_repository {
        return Err(FormatError::MissingApkRepository);
    }
    Ok(binary_format)
}

/// Normalizes literal aliases and returns the start of any trailing Macros block.
pub(super) fn normalize_recipe_aliases(config: &mut String) -> Option<usize> {
    let mut macro_block = None;
    let mut in_definition = false;
    let mut offset = 0;
    while let Some(line) = config[offset..].split_inclusive('\n').next() {
        let len = line.len();
        let raw = line.strip_suffix('\n').unwrap_or(line).as_bytes();
        let trimmed = trim_space(raw);
        if macro_block.is_some() {
            if trimmed.eq_ignore_ascii_case(b":Macros") {
                macro_block = None;
            }
        } else if trimmed.eq_ignore_ascii_case(b"Macros:") {
            macro_block = Some(offset);
        } else if in_definition {
            if needed_for_build(raw).is_none() {
                in_definition = raw.ends_with(b"\\");
            }
        } else {
            let directive = split_ws(trimmed).next();
            match directive {
                Some(b"%define" | b"%global") => in_definition = raw.ends_with(b"\\"),
                Some(keyword) if keyword.eq_ignore_ascii_case(b"Type:") => {
                    let args = trim_space_start(&trim_space_start(raw)[keyword.len()..]);
                    if split_ws(args).next() == Some(b"deb") {
                        let start = offset + (raw.len() - args.len());
                        // The alias and its replacement have the same byte length.
                        config.replace_range(start..start + b"deb".len(), "dsc");
                    }
                }
                _ => {}
            }
        }
        offset += len;
    }
    macro_block
}
