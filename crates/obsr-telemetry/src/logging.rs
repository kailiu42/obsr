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
        FmtContext, MakeWriter,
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
    if uses_json(options.format, terminal) {
        set_global_default(json_subscriber(options.service, filter, io::stderr))
    } else {
        set_global_default(
            tracing_subscriber::fmt()
                .with_writer(io::stderr)
                .with_env_filter(filter)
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

fn uses_json(format: LogFormat, terminal: bool) -> bool {
    match format {
        LogFormat::Auto => !terminal,
        LogFormat::Json => true,
        LogFormat::Pretty => false,
    }
}

fn json_subscriber(
    service: &str,
    filter: EnvFilter,
    writer: impl for<'writer> MakeWriter<'writer> + Send + Sync + 'static,
) -> impl Subscriber + Send + Sync + 'static {
    tracing_subscriber::fmt()
        .with_writer(writer)
        .with_env_filter(filter)
        .json()
        .with_ansi(false)
        .event_format(ServiceFormat {
            inner: tracing_subscriber::fmt::format().json(),
            service: ServiceField::Json(json_prefix(service)),
        })
        .finish()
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

#[cfg(test)]
mod tests {
    use std::{
        str,
        sync::{Arc, Mutex},
    };

    use serde_json::Value;
    use tracing::subscriber::with_default;

    use super::*;

    struct BufferWriter(Arc<Mutex<Vec<u8>>>);

    impl<'writer> MakeWriter<'writer> for BufferWriter {
        type Writer = <Mutex<Vec<u8>> as MakeWriter<'writer>>::Writer;

        fn make_writer(&'writer self) -> Self::Writer {
            self.0.make_writer()
        }
    }

    #[test]
    fn json_events_start_with_escaped_service_and_preserve_tracing_context() {
        const SERVICE: &str = "q\"b\\n\nc\u{1}";
        let output = Arc::new(Mutex::new(Vec::new()));
        let filter = EnvFilter::try_new("info").expect("valid info filter");
        let subscriber = json_subscriber(SERVICE, filter, BufferWriter(Arc::clone(&output)));
        with_default(subscriber, || {
            let span = tracing::info_span!("operation", request_id = 7);
            let _entered = span.enter();
            tracing::info!(target: "obsr::test", items = 2, "started");
            tracing::warn!(target: "obsr::test", items = 3, "retried");
        });

        let output = output.lock().expect("log buffer lock not poisoned");
        let output = str::from_utf8(&output).expect("JSON logs are UTF-8");
        let mut lines = output.split_inclusive('\n');
        for (message, items, level) in [("started", 2, "INFO"), ("retried", 3, "WARN")] {
            let line = lines.next().expect("one log line for each tracing event");
            assert!(line.ends_with('\n'), "unterminated line: {line:?}");
            let event: Value = serde_json::from_str(line).expect("each line is valid JSON");
            assert!(line.starts_with("{\"service\":"), "{line}");
            assert!(line.contains(r"c\u0001"), "{line}");
            assert_eq!(event["service"], SERVICE, "{line}");
            assert_eq!(event["fields"]["message"], message, "{line}");
            assert_eq!(event["fields"]["items"], items, "{line}");
            assert_eq!(event["level"], level, "{line}");
            assert_eq!(event["target"], "obsr::test", "{line}");
            assert_eq!(event["span"]["name"], "operation", "{line}");
            assert_eq!(event["span"]["request_id"], 7, "{line}");
            assert_eq!(event["spans"][0], event["span"], "{line}");
        }
        assert!(lines.next().is_none(), "unexpected extra lines: {output:?}");
    }

    #[test]
    fn auto_uses_json_only_for_nonterminal_stderr() {
        assert!(uses_json(LogFormat::Auto, false), "nonterminal stderr");
        assert!(!uses_json(LogFormat::Auto, true), "terminal stderr");
    }

    #[test]
    fn explicit_formats_override_terminal_detection() {
        for terminal in [false, true] {
            assert!(uses_json(LogFormat::Json, terminal), "terminal: {terminal}");
            assert!(
                !uses_json(LogFormat::Pretty, terminal),
                "terminal: {terminal}"
            );
        }
    }

    #[test]
    fn json_object_rejects_a_malformed_first_segment() {
        let mut output = String::new();
        let prefix = json_prefix("test");
        let mut object = JsonObject {
            writer: Writer::new(&mut output),
            prefix: Some(&prefix),
        };

        assert_eq!(object.write_str("not an object"), Err(fmt::Error));
        assert!(output.is_empty(), "malformed segment wrote {output:?}");
    }
}
