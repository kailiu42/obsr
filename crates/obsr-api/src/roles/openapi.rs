//! Export the browser API contract without connecting to any services.

use std::{
    fs,
    io::{self, Write},
    path::PathBuf,
};

use anyhow::Context;

#[derive(clap::Args)]
pub struct Args {
    /// Write JSON to this file instead of standard output.
    #[arg(long, value_name = "PATH")]
    output: Option<PathBuf>,
}

pub fn run(args: Args) -> anyhow::Result<()> {
    let mut json = obsr_api::ui_openapi().to_pretty_json()?;
    json.push('\n');
    match args.output {
        Some(path) => fs::write(&path, json).with_context(|| format!("write {}", path.display())),
        None => io::stdout()
            .lock()
            .write_all(json.as_bytes())
            .context("write OpenAPI to stdout"),
    }
}
