use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Output format for tracing events.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum LogFormat {
    /// Use pretty output on a terminal and JSON otherwise.
    #[default]
    Auto,
    /// Write one JSON object per event.
    Json,
    /// Write human-readable output.
    Pretty,
}

/// Process-wide logging settings.
#[derive(Clone, Debug, Default, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct LogConfig {
    /// Format of tracing events.
    #[serde(default)]
    pub format: LogFormat,
    /// Explicit log filter; if absent, use the process logging configuration.
    pub filter: Option<String>,
}
