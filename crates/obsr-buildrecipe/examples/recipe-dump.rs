#[path = "../tests/common/mod.rs"]
mod common;

use std::io::{self, Write};
use std::path::PathBuf;

use anyhow::Result;
use clap::Parser;

use common::Kind;

/// Print a recipe case as canonical JSON without running the Perl oracle.
#[derive(Parser)]
struct Args {
    #[arg(value_enum)]
    kind: Kind,
    /// Directory containing case.toml and its inputs.
    case: PathBuf,
}

fn main() -> Result<()> {
    let args = Args::parse();
    let output = common::dump(args.kind, &args.case)?;
    let mut stdout = io::stdout().lock();
    serde_json::to_writer(&mut stdout, &output)?;
    stdout.write_all(b"\n")?;
    Ok(())
}
