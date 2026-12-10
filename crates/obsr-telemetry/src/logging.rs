use std::{
    env,
    fmt::{self, Write as _},
    io::{self, IsTerminal, Write as _},
};
use tracing::{Event, Subscriber, subscriber::set_global_default};
use tracing_subscriber::{
    EnvFilter,
    filter::LevelFilter,
    fmt::{
        FmtContext,
        format::{FormatEvent, FormatFields, Writer},
    },
    registry::LookupSpan,
};

use crate::TelemetryError;

/// Output format for tracing events.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LogFormat {
    /// Use pretty output on a terminal and JSON otherwise.
    Auto,
    /// Write one JSON object per event.
    Json,
    /// Write human-readable output.
    Pretty,
}

/// Settings for the process-wide tracing subscriber.
#[derive(Debug)]
pub struct LogOptions {
    /// Service identifier attached to every event.
    pub service: &'static str,
    pub format: LogFormat,
    /// Overrides `RUST_LOG`; when neither is set, the default is `info`.
    pub filter: Option<String>,
}

/// Flushes stderr on drop. The global subscriber remains installed for the process.
#[must_use = "keep the logging guard until service shutdown"]
#[derive(Debug)]
pub struct LogGuard {
    stderr: io::Stderr,
}

impl Drop for LogGuard {
    fn drop(&mut self) {
        let _ = self.stderr.flush();
    }
}

/// Installs the stderr subscriber. Returns an error if configuration is invalid
/// or a global subscriber is already installed.
pub fn init_logging(options: &LogOptions) -> Result<LogGuard, TelemetryError> {
    let from_env;
    let directives = match options.filter.as_deref() {
        Some(explicit) => explicit,
        None => match env::var("RUST_LOG") {
            Ok(value) => {
                from_env = value;
                &from_env
            }
            Err(env::VarError::NotPresent) => "info",
            Err(error) => return Err(TelemetryError::LogEnvironment(error)),
        },
    };
    let filter = EnvFilter::builder()
        .with_default_directive(LevelFilter::INFO.into())
        .parse(directives)
        .map_err(TelemetryError::LogFilter)?;

    let stderr = io::stderr();
    let terminal = stderr.is_terminal();
    let json = match options.format {
        LogFormat::Auto => !terminal,
        LogFormat::Json => true,
        LogFormat::Pretty => false,
    };
    let builder = tracing_subscriber::fmt()
        .with_writer(io::stderr)
        .with_env_filter(filter);
    if json {
        set_global_default(
            builder
                .json()
                .with_ansi(false)
                .event_format(ServiceFormat {
                    inner: tracing_subscriber::fmt::format().json(),
                    service: ServiceField::Json(json_prefix(options.service)),
                })
                .finish(),
        )
    } else {
        set_global_default(
            builder
                .pretty()
                .with_ansi(terminal)
                .event_format(ServiceFormat {
                    inner: tracing_subscriber::fmt::format().pretty(),
                    service: ServiceField::Pretty(options.service),
                })
                .finish(),
        )
    }
    .map_err(TelemetryError::LoggingInstall)?;

    Ok(LogGuard { stderr })
}

enum ServiceField {
    Json(String),
    Pretty(&'static str),
}

struct ServiceFormat<F> {
    inner: F,
    service: ServiceField,
}

impl<S, N, F> FormatEvent<S, N> for ServiceFormat<F>
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
    F: FormatEvent<S, N>,
{
    fn format_event(
        &self,
        ctx: &FmtContext<'_, S, N>,
        mut writer: Writer<'_>,
        event: &Event<'_>,
    ) -> fmt::Result {
        match &self.service {
            ServiceField::Json(prefix) => {
                let mut object = JsonObject {
                    writer,
                    prefix: Some(prefix),
                };
                self.inner
                    .format_event(ctx, Writer::new(&mut object), event)
            }
            ServiceField::Pretty(service) => {
                write!(writer, "[{service:?}] ")?;
                self.inner.format_event(ctx, writer, event)
            }
        }
    }
}

// Insert the field at the opening brace of tracing's JSON object, preserving
// native event fields and span context without copying the formatted event.
struct JsonObject<'a, 'b> {
    writer: Writer<'a>,
    prefix: Option<&'b str>,
}

impl fmt::Write for JsonObject<'_, '_> {
    fn write_str(&mut self, value: &str) -> fmt::Result {
        if value.is_empty() {
            return Ok(());
        }
        if let Some(prefix) = self.prefix.take() {
            let rest = value.strip_prefix('{').ok_or(fmt::Error)?;
            self.writer.write_str(prefix)?;
            return self.writer.write_str(rest);
        }
        self.writer.write_str(value)
    }
}

fn json_prefix(service: &str) -> String {
    let mut prefix = String::with_capacity(service.len() + "{\"service\":\"\",".len());
    prefix.push_str("{\"service\":\"");
    for ch in service.chars() {
        match ch {
            '"' => prefix.push_str("\\\""),
            '\\' => prefix.push_str("\\\\"),
            '\0'..='\u{1f}' => {
                write!(&mut prefix, "\\u{:04x}", u32::from(ch)).expect("writing to a String");
            }
            _ => prefix.push(ch),
        }
    }
    prefix.push_str("\",");
    prefix
}
