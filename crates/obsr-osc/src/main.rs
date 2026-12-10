//! Domain: `obsr-osc`.
//!
//! Owns the user-facing `osc` command-line interface.
//!
//! RFC-0001 §§4, 15; OBSR-31 and OBSR-32.

use std::process::ExitCode;

use clap::Parser;

#[derive(Parser)]
#[command(name = "osc", about = "Interact with an OBS server", version)]
struct Cli {}

fn main() -> ExitCode {
    Cli::parse();
    eprintln!("osc: not implemented yet");
    ExitCode::FAILURE
}
