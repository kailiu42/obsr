use std::fmt::{self, Display};
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use super::{ServiceMode, ServiceStep};
use crate::xml::is_xml_character;

/// An executable in the approved OBS source service image.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceProgram {
    /// Downloads source files declared in package descriptions.
    DownloadFiles,
    /// Verifies a source file's checksum.
    VerifyFile,
    /// Changes a source file's compression.
    Recompress,
    /// Updates package version fields.
    SetVersion,
    /// Extracts files from an archive.
    ExtractFile,
}

impl ServiceProgram {
    /// The complete initial approved program list.
    pub const ALL: [Self; 5] = [
        Self::DownloadFiles,
        Self::VerifyFile,
        Self::Recompress,
        Self::SetVersion,
        Self::ExtractFile,
    ];

    /// The fixed executable's upstream name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::DownloadFiles => "download_files",
            Self::VerifyFile => "verify_file",
            Self::Recompress => "recompress",
            Self::SetVersion => "set_version",
            Self::ExtractFile => "extract_file",
        }
    }

    /// Parameter names, cardinalities and types in the approved upstream subset.
    #[must_use]
    pub const fn parameters(self) -> &'static [ServiceParameterSpec] {
        match self {
            Self::DownloadFiles => DOWNLOAD_FILES,
            Self::VerifyFile => VERIFY_FILE,
            Self::Recompress => RECOMPRESS,
            Self::SetVersion => SET_VERSION,
            Self::ExtractFile => EXTRACT_FILE,
        }
    }
}

impl Display for ServiceProgram {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl FromStr for ServiceProgram {
    type Err = ServiceParameterError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|program| program.name() == value)
            .ok_or(ServiceParameterError::UnsupportedProgram)
    }
}

/// Constraint on a source service parameter occurrence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceValueKind {
    /// One of a fixed list of case-sensitive literals.
    Choice(&'static [&'static str]),
    /// A decimal, non-negative integer in the `u32` range.
    UnsignedInteger,
    /// A checksum with a length determined by the selected verifier.
    Checksum,
    /// A literal source-root filename.
    FileName,
    /// A source-root filename that may contain shell wildcard characters.
    FilePattern,
    /// A literal, relative path identifying an archive member.
    ArchiveMember,
    /// An explicit version token safe for insertion in package metadata.
    Version,
    /// A nonempty single-line string.
    Text,
    /// A single-line Python regular expression, compiled by `set_version`.
    PythonRegex,
}

impl ServiceValueKind {
    fn accepts(self, value: &str, checksum_len: usize) -> bool {
        if value.trim().is_empty()
            || value
                .chars()
                .any(|ch| ch.is_control() || matches!(ch, '\u{fffe}' | '\u{ffff}'))
        {
            return false;
        }

        match self {
            Self::Choice(choices) => choices.contains(&value),
            Self::UnsignedInteger => {
                value.bytes().all(|b| b.is_ascii_digit()) && value.parse::<u32>().is_ok()
            }
            Self::Checksum => {
                value.len() == checksum_len
                    && value
                        .bytes()
                        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            }
            Self::FileName => is_file_name(value),
            Self::FilePattern => safe_component(value) && !value.contains(char::is_whitespace),
            Self::ArchiveMember => {
                value.split('/').all(is_file_name) && !value.contains(char::is_whitespace)
            }
            Self::Version => {
                value
                    .as_bytes()
                    .first()
                    .is_some_and(u8::is_ascii_alphanumeric)
                    && value
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"._:+-~^".contains(&b))
            }
            Self::Text | Self::PythonRegex => !value.starts_with('-'),
        }
    }
}

fn safe_component(value: &str) -> bool {
    !value.is_empty()
        && !value.starts_with('-')
        && !matches!(value, "." | "..")
        && !value.contains(['/', '\\'])
}

fn is_file_name(value: &str) -> bool {
    safe_component(value) && !value.contains(['*', '?', '[', ']'])
}

/// One parameter supported by a fixed service program.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServiceParameterSpec {
    /// The upstream `.service` parameter name.
    pub name: &'static str,
    /// Whether at least one occurrence is required.
    pub required: bool,
    /// Whether duplicate occurrences are accepted in their original order.
    pub repeatable: bool,
    /// Valid values for each occurrence.
    pub kind: ServiceValueKind,
}

use ServiceValueKind::{
    ArchiveMember, Checksum, Choice, FileName, FilePattern, PythonRegex, Text, UnsignedInteger,
    Version,
};

const fn optional(name: &'static str, kind: ServiceValueKind) -> ServiceParameterSpec {
    ServiceParameterSpec {
        name,
        kind,
        required: false,
        repeatable: false,
    }
}

const fn required(name: &'static str, kind: ServiceValueKind) -> ServiceParameterSpec {
    ServiceParameterSpec {
        required: true,
        ..optional(name, kind)
    }
}

// Names and required parameters follow the upstream `.service` descriptors. Repeated
// occurrences are allowed where the executable expressly accumulates the argument.
const ENABLE_DISABLE: ServiceValueKind = Choice(&["enable", "disable"]);
const YES: ServiceValueKind = Choice(&["yes"]);

const DOWNLOAD_FILES: &[ServiceParameterSpec] = &[
    optional("recompress", YES),
    optional("enforceipv4", ENABLE_DISABLE),
    // Do not accept the upstream switch that disables TLS verification.
    optional("sslvalidation", Choice(&["enable"])),
    optional("enforceupstream", YES),
    optional("enforcelocal", YES),
    optional("changesgenerate", ENABLE_DISABLE),
    optional("changesauthor", Text),
    optional("changeslinesmax", UnsignedInteger),
];

const VERIFY_FILE: &[ServiceParameterSpec] = &[
    optional("verifier", Choice(&["sha256", "sha1", "md5"])),
    required("checksum", Checksum),
    required("file", FileName),
];

const RECOMPRESS_FILE: ServiceParameterSpec = ServiceParameterSpec {
    repeatable: true,
    ..required("file", FilePattern)
};
const RECOMPRESS_KEEP: ServiceParameterSpec = optional("keep", Choice(&["enable"]));
const RECOMPRESS: &[ServiceParameterSpec] = &[
    required("compression", Choice(&["none", "gz", "bz2", "xz", "zstd"])),
    RECOMPRESS_FILE,
    RECOMPRESS_KEEP,
];

// Leap/SLFO sources (e.g. glib2) use `zst` in their build-time definitions.
const BUILDTIME_RECOMPRESS: &[ServiceParameterSpec] = &[
    required(
        "compression",
        Choice(&["none", "gz", "bz2", "xz", "zstd", "zst"]),
    ),
    RECOMPRESS_FILE,
    RECOMPRESS_KEEP,
];

// The upstream tar.service descriptor is a build-environment contract, not a
// ServiceProgram. Omitted arguments let tar discover the submitted .obsinfo files.
const BUILDTIME_TAR: &[ServiceParameterSpec] = &[
    optional("obsinfo", FileName),
    optional("subdir", ArchiveMember),
    // A filename component also permits tar's special `_none_` version.
    optional("version", FileName),
    optional("versionprefix", Version),
    optional("filename", FileName),
    optional("extension", FileName),
    optional("package-meta", YES),
];

const SET_VERSION: &[ServiceParameterSpec] = &[
    optional("version", Version),
    optional("basename", Text),
    ServiceParameterSpec {
        repeatable: true,
        ..optional("file", FileName)
    },
    optional("fromfile", FileName),
    optional("regex", PythonRegex),
];

const EXTRACT_FILE: &[ServiceParameterSpec] = &[
    required("archive", FilePattern),
    ServiceParameterSpec {
        repeatable: true,
        ..required("files", ArchiveMember)
    },
    optional("outfilename", FileName),
];

impl ServiceStep {
    pub(super) fn validate_definition(&self) -> Result<(), ServiceParameterError> {
        match (self.program(), self.mode, self.name.as_str()) {
            (Some(ServiceProgram::Recompress), ServiceMode::BuildTime, _) => {
                self.validate_parameters(BUILDTIME_RECOMPRESS, 0)
            }
            (Some(program), _, _) => self.validate_known_program(program),
            (None, ServiceMode::BuildTime, "tar") => self.validate_parameters(BUILDTIME_TAR, 0),
            (None, ServiceMode::Manual | ServiceMode::Disabled | ServiceMode::LocalOnly, _) => {
                self.validate_opaque_parameters()
            }
            (None, _, _) => Err(ServiceParameterError::UnsupportedProgram),
        }
    }

    fn validate_opaque_parameters(&self) -> Result<(), ServiceParameterError> {
        for (index, param) in self.params.iter().enumerate() {
            if param.name == "outdir"
                || !param
                    .name
                    .as_bytes()
                    .first()
                    .is_some_and(u8::is_ascii_alphanumeric)
                || !param
                    .name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            {
                return Err(ServiceParameterError::UnknownParameter {
                    position: index + 1,
                });
            }
            if !param.value.chars().all(is_xml_character) {
                return Err(ServiceParameterError::InvalidXmlValue {
                    position: index + 1,
                });
            }
        }
        Ok(())
    }

    /// Identifies the fixed executable, without revalidating any parameters.
    #[must_use]
    pub fn program(&self) -> Option<ServiceProgram> {
        self.name.as_str().parse().ok()
    }

    /// Validates this invocation against its fixed executable and parameter contract.
    ///
    /// # Errors
    ///
    /// Rejects unsupported programs, unknown parameters, invalid values and invalid cardinality.
    pub fn validate_program(&self) -> Result<ServiceProgram, ServiceParameterError> {
        let program: ServiceProgram = self.name.as_str().parse()?;
        self.validate_known_program(program)?;
        Ok(program)
    }

    fn validate_known_program(&self, program: ServiceProgram) -> Result<(), ServiceParameterError> {
        let checksum_len = if program == ServiceProgram::VerifyFile {
            // Verification arguments may occur in any order; omission means SHA-256.
            match self
                .params
                .iter()
                .find(|p| p.name == "verifier")
                .map(|p| p.value.as_str())
            {
                Some("sha1") => 40,
                Some("md5") => 32,
                _ => 64,
            }
        } else {
            0
        };
        self.validate_parameters(program.parameters(), checksum_len)
    }

    fn validate_parameters(
        &self,
        specs: &[ServiceParameterSpec],
        checksum_len: usize,
    ) -> Result<(), ServiceParameterError> {
        // The largest contract (download_files) has eight distinct parameters.
        let mut seen = [false; DOWNLOAD_FILES.len()];
        for (index, param) in self.params.iter().enumerate() {
            let position = index + 1;
            let Some(spec_index) = specs.iter().position(|spec| spec.name == param.name) else {
                return Err(ServiceParameterError::UnknownParameter { position });
            };
            let spec = &specs[spec_index];
            if seen[spec_index] && !spec.repeatable {
                return Err(ServiceParameterError::Duplicate {
                    position,
                    name: spec.name,
                });
            }
            if !spec.kind.accepts(&param.value, checksum_len) {
                return Err(ServiceParameterError::InvalidValue {
                    position,
                    name: spec.name,
                });
            }
            seen[spec_index] = true;
        }
        for (spec, seen) in specs.iter().zip(seen) {
            if spec.required && !seen {
                return Err(ServiceParameterError::Missing { name: spec.name });
            }
        }
        Ok(())
    }
}

/// A parameter or executable outside the approved service contract, with values redacted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum ServiceParameterError {
    /// This executable is not one of the approved programs.
    #[error("unsupported program")]
    UnsupportedProgram,
    /// The parameter is not approved, including platform-owned `outdir`.
    #[error("unsupported parameter at position {position}")]
    UnknownParameter {
        /// One-based parameter position.
        position: usize,
    },
    /// An opaque parameter contains a character that XML 1.0 cannot represent.
    #[error("invalid XML value for parameter at position {position}")]
    InvalidXmlValue {
        /// One-based parameter position.
        position: usize,
    },
    /// An argument whose descriptor allows one occurrence was repeated.
    #[error("duplicate {name} parameter at position {position}")]
    Duplicate {
        /// One-based parameter position.
        position: usize,
        /// Approved parameter name.
        name: &'static str,
    },
    /// An argument did not meet the parameter's value contract.
    #[error("invalid value for {name} parameter at position {position}")]
    InvalidValue {
        /// One-based parameter position.
        position: usize,
        /// Approved parameter name.
        name: &'static str,
    },
    /// A required argument was not supplied.
    #[error("missing required {name} parameter")]
    Missing {
        /// Approved parameter name.
        name: &'static str,
    },
}
