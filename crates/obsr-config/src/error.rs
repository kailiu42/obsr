use std::fmt::{self, Write as _};
use std::path::PathBuf;

/// The source of a configuration diagnostic, without the rejected value.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConfigSource {
    /// A YAML file and, for a parser error, its one-based location.
    File {
        /// Path of the configuration file (not of a referenced Secret file).
        path: PathBuf,
        /// One-based line number, if available.
        line: Option<u64>,
        /// One-based column number, if available.
        column: Option<u64>,
    },
    /// The name of an environment variable, never its value.
    Env(String),
    /// No file or environment value was supplied for the field.
    Default,
}

impl fmt::Display for ConfigSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::File { path, line, column } => {
                write_visible(f, &path.to_string_lossy())?;
                if let (Some(line), Some(column)) = (line, column) {
                    write!(f, ":{line}:{column}")?;
                }
                Ok(())
            }
            Self::Env(name) => {
                f.write_str("env ")?;
                write_visible(f, name)
            }
            Self::Default => f.write_str("default"),
        }
    }
}

/// One configuration problem, with the field and its source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigIssue {
    path: String,
    source: ConfigSource,
    reason: &'static str,
}

impl ConfigIssue {
    pub(crate) fn new(path: String, source: ConfigSource, reason: &'static str) -> Self {
        Self {
            path,
            source,
            reason,
        }
    }

    /// The configuration path; `.` means the whole document.
    pub fn path(&self) -> &str {
        &self.path
    }

    /// The origin of the value involved in this issue.
    pub fn source(&self) -> &ConfigSource {
        &self.source
    }

    /// The problem, without interpolating user-supplied values.
    pub fn reason(&self) -> &'static str {
        self.reason
    }
}

impl fmt::Display for ConfigIssue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_visible(f, &self.path)?;
        write!(f, " ({}): {}", self.source, self.reason)
    }
}

/// One or more redacted configuration diagnostics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError {
    issues: Vec<ConfigIssue>,
}

impl ConfigError {
    pub(crate) fn single(path: String, source: ConfigSource, reason: &'static str) -> Self {
        Self::new(vec![ConfigIssue::new(path, source, reason)])
    }

    pub(crate) fn new(issues: Vec<ConfigIssue>) -> Self {
        Self { issues }
    }

    /// The problems encountered while loading the configuration.
    pub fn issues(&self) -> &[ConfigIssue] {
        &self.issues
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, issue) in self.issues.iter().enumerate() {
            if index != 0 {
                f.write_char('\n')?;
            }
            write!(f, "{issue}")?;
        }
        Ok(())
    }
}

impl std::error::Error for ConfigError {}

fn write_visible(f: &mut fmt::Formatter<'_>, text: &str) -> fmt::Result {
    for ch in text.chars() {
        if ch.is_control() {
            for escaped in ch.escape_debug() {
                f.write_char(escaped)?;
            }
        } else {
            f.write_char(ch)?;
        }
    }
    Ok(())
}
