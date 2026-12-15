use std::collections::BTreeMap;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use crate::env;
use crate::error::{ConfigError, ConfigIssue, ConfigSource};
use crate::tree::{Node, Origin, Value};
use crate::{ComponentConfig, ValidationIssues};

/// Selects the YAML file layer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum FileSource {
    /// Read `/etc/obsr/<component>.yaml` if it exists.
    #[default]
    Default,
    /// Read this path; a missing file is an error.
    Path(PathBuf),
}

/// Selects the environment layer.
#[derive(Clone, Default, PartialEq, Eq)]
pub enum EnvSource {
    /// Use the process environment's `OBSR__` variables.
    #[default]
    Process,
    /// Use supplied variables without mutating the process environment.
    Vars(Vec<(String, String)>),
    /// Do not apply environment overrides.
    None,
}

impl std::fmt::Debug for EnvSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Process => f.write_str("Process"),
            Self::Vars(_) => f.write_str("Vars(***)"),
            Self::None => f.write_str("None"),
        }
    }
}

/// Selects how referenced secret files are checked.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SecretFiles {
    /// Read and validate the contents of referenced secret files.
    #[default]
    Read,
    /// With [`crate::check`], validate the paths without reading their files.
    PathOnly,
}

/// Sources used to load or check a component configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LoadOptions {
    /// Where to read the YAML file layer.
    pub file: FileSource,
    /// Where to read the environment override layer.
    pub env: EnvSource,
    /// Whether validation reads files containing secrets.
    pub secret_files: SecretFiles,
}

/// Loads and validates a component configuration for use by a service.
///
/// # Errors
///
/// Returns a redacted diagnostic if a source cannot be read, the merged
/// configuration is invalid, or `secret_files` is `PathOnly`. To check
/// configuration without accessing secret files, use [`crate::check`].
pub fn load<T: ComponentConfig>(opts: &LoadOptions) -> Result<T, ConfigError> {
    if opts.secret_files == SecretFiles::PathOnly {
        return Err(ConfigError::single(
            ".".to_owned(),
            ConfigSource::Default,
            "path-only secret validation is only supported by check",
        ));
    }
    load_for_check(opts)
}

pub(crate) fn load_for_check<T: ComponentConfig>(opts: &LoadOptions) -> Result<T, ConfigError> {
    let default_path;
    let (path, required) = match &opts.file {
        FileSource::Default => {
            default_path = PathBuf::from(format!("/etc/obsr/{}.yaml", T::COMPONENT));
            (default_path.as_path(), false)
        }
        FileSource::Path(path) => (path.as_path(), true),
    };
    let file = file_layer(path, required)?;
    let process_vars;
    let vars = match &opts.env {
        EnvSource::Process => {
            process_vars = env::process_vars()?;
            process_vars.as_slice()
        }
        EnvSource::Vars(vars) => vars.as_slice(),
        EnvSource::None => &[],
    };
    let mut tree = match env::build(vars)? {
        Some(env) => file.overlay(env),
        None => file,
    };
    let config: T = tree.deserialize(opts.secret_files)?;
    let mut validation = ValidationIssues {
        secret_files: opts.secret_files,
        ..ValidationIssues::default()
    };
    config.validate(&mut validation);
    if validation.entries.is_empty() {
        return Ok(config);
    }
    Err(ConfigError::new(
        validation
            .entries
            .into_iter()
            .map(|(path, reason)| {
                let source = tree.source_for(&path);
                ConfigIssue::new(path, source, reason)
            })
            .collect(),
    ))
}

fn file_layer(path: &Path, required: bool) -> Result<Node<'_>, ConfigError> {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == ErrorKind::NotFound && !required => {
            return Ok(Node::new(Origin::Default, Value::Map(BTreeMap::new())));
        }
        Err(error) => {
            let reason = match error.kind() {
                ErrorKind::NotFound => "configuration file not found",
                ErrorKind::InvalidData => "configuration file must contain UTF-8 text",
                _ => "could not read configuration file",
            };
            return Err(ConfigError::single(
                ".".to_owned(),
                Origin::File(path).source(),
                reason,
            ));
        }
    };
    let json = parse_yaml(&text).map_err(|error| {
        ConfigError::single(
            ".".to_owned(),
            ConfigSource::File {
                path: path.to_owned(),
                line: error.line,
                column: error.column,
            },
            error.reason,
        )
    })?;
    let origin = Origin::File(path);
    match json {
        serde_json::Value::Null => Ok(Node::new(origin, Value::Map(BTreeMap::new()))),
        serde_json::Value::Object(_) => Ok(Node::from_json(origin, json)),
        _ => Err(ConfigError::single(
            ".".to_owned(),
            origin.source(),
            "expected a mapping",
        )),
    }
}

pub(crate) struct YamlError {
    line: Option<u64>,
    column: Option<u64>,
    pub(crate) reason: &'static str,
}

pub(crate) fn parse_yaml(text: &str) -> Result<serde_json::Value, YamlError> {
    // Keep the default budget and duplicate-key rejection, with no !include resolver.
    let options = serde_saphyr::options! {
        strict_booleans: true,
        reject_unsupported_tags: true,
    };
    serde_saphyr::from_str_with_options(text, options).map_err(|error| {
        use serde_saphyr::Error;

        let location = error.location();
        // Even without the source snippet, upstream messages can contain input.
        let reason = match error.without_snippet() {
            Error::DuplicateMappingKey { .. } => "duplicate YAML mapping key",
            Error::MultipleDocuments { .. } => "expected a single YAML document",
            Error::UnsupportedTag { .. } => "unsupported YAML tag",
            _ => "invalid YAML",
        };
        YamlError {
            line: location.map(|location| location.line()),
            column: location.map(|location| location.column()),
            reason,
        }
    })
}
