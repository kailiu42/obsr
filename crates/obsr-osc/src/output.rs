use std::io::{self, Write};
use std::process::ExitCode;

use anyhow::Error;
use obsr_osc_core::api::ApiError;
use obsr_osc_core::auth::DeviceFlowUi;
use obsr_osc_core::wc::WcError;
use qrcode::QrCode;
use qrcode::render::unicode::Dense1x2;
use url::Url;

use crate::cli::Cli;
use crate::errors::CliError;

pub(crate) fn init_logs(cli: &Cli) {
    let directives = if cli.debug {
        "off,obsr_osc_core=debug"
    } else if cli.http_full_debug {
        "off,obsr_osc_core=warn,obsr_osc_core::api=trace"
    } else if cli.http_debug {
        "off,obsr_osc_core=warn,obsr_osc_core::api=debug"
    } else if cli.verbose && !cli.command.uses_osc_output() {
        "off,obsr_osc_core=info"
    } else {
        "off,obsr_osc_core=warn"
    };
    tracing_subscriber::fmt()
        .with_env_filter(directives)
        .without_time()
        .with_target(false)
        .with_ansi(false)
        .with_writer(io::stderr)
        .init();
}

pub(crate) fn report(error: &Error, traceback: bool, osc_output: bool) -> ExitCode {
    if let Some(cli) = error.downcast_ref::<CliError>() {
        if !cli.message.is_empty() {
            eprintln!("{}", cli.message);
        }
        if cli.code != 2 {
            crate::message::report_backups();
        }
        return ExitCode::from(cli.code);
    }
    let wc = error.downcast_ref::<WcError>();
    if let Some(WcError::ServiceExit(code)) = wc {
        return ExitCode::from(*code);
    }
    let api = error.downcast_ref::<ApiError>().or(match wc {
        Some(WcError::Api(error)) => Some(error),
        _ => None,
    });
    if let Some(http @ ApiError::Http { code, .. }) = api {
        eprintln!("Server returned an error: {http}");
        let context = error.to_string();
        if context != http.to_string() {
            eprintln!("{}", visible(&context));
        }
        if matches!(code.as_u16(), 400 | 403 | 404 | 500)
            && let Some(summary) = http.summary()
        {
            eprintln!("{}", visible(summary));
        }
    } else if matches!(
        wc,
        Some(
            WcError::Io(_)
                | WcError::NotWorkingCopy { .. }
                | WcError::Unversioned(_)
                | WcError::Inconsistent { .. }
        )
    ) {
        eprintln!("{error:#}");
    } else if osc_output {
        eprintln!("*** Error: {error:#}");
    } else {
        eprintln!("osc: {error:#}");
    }
    if traceback {
        eprintln!("{}", std::backtrace::Backtrace::force_capture());
    }
    if osc_output {
        crate::message::report_backups();
    }
    ExitCode::FAILURE
}

pub(crate) struct Terminal {
    pub qr: bool,
}

impl DeviceFlowUi for Terminal {
    fn show(
        &self,
        verification_uri: &Url,
        user_code: &str,
        complete: Option<&Url>,
    ) -> io::Result<()> {
        let mut out = io::stderr().lock();
        writeln!(
            out,
            "Open {verification_uri} and enter code {}",
            visible(user_code)
        )?;
        if let Some(complete) = complete {
            writeln!(out, "Or open {complete}")?;
        }
        if self.qr {
            match QrCode::new(complete.unwrap_or(verification_uri).as_str()) {
                Ok(code) => writeln!(
                    out,
                    "{}",
                    code.render::<Dense1x2>()
                        .dark_color(Dense1x2::Light)
                        .light_color(Dense1x2::Dark)
                        .build()
                )?,
                Err(_) => writeln!(
                    out,
                    "Warning: could not encode the sign-in URL as a QR code"
                )?,
            }
        }
        out.flush()
    }
}

pub(crate) fn visible(text: &str) -> String {
    text.chars()
        .filter(|character| !character.is_control())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::report;
    use obsr_osc_core::wc::WcError;
    use std::process::ExitCode;

    #[test]
    fn local_service_returns_the_program_exit_code() {
        let error = WcError::ServiceExit(255).into();
        assert_eq!(report(&error, false, true), ExitCode::from(255));
    }
}
