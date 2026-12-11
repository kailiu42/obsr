use std::io::{self, Write};
use std::process::ExitCode;

use anyhow::Error;
use obsr_osc_core::api::ApiError;
use obsr_osc_core::auth::DeviceFlowUi;
use qrcode::QrCode;
use qrcode::render::unicode::Dense1x2;
use url::Url;

use crate::cli::Cli;

pub(crate) fn init_logs(cli: &Cli) {
    let directives = if cli.debug {
        "off,obsr_osc_core=debug"
    } else if cli.http_full_debug {
        "off,obsr_osc_core=warn,obsr_osc_core::api=trace"
    } else if cli.http_debug {
        "off,obsr_osc_core=warn,obsr_osc_core::api=debug"
    } else if cli.verbose {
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

pub(crate) fn report(error: &Error, traceback: bool) -> ExitCode {
    if let Some(http @ ApiError::Http { code, .. }) = error.downcast_ref::<ApiError>() {
        eprintln!("Server returned an error: {http}");
        if matches!(code.as_u16(), 400 | 403 | 404 | 500)
            && let Some(summary) = http.summary()
        {
            eprintln!("{}", visible(summary));
        }
    } else {
        eprintln!("osc: {error:#}");
    }
    if traceback {
        eprintln!("{}", std::backtrace::Backtrace::force_capture());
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

fn visible(text: &str) -> String {
    text.chars()
        .filter(|character| !character.is_control())
        .collect()
}
