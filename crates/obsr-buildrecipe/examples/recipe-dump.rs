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
    #[arg(
        value_enum,
        required_unless_present = "spec_batch",
        conflicts_with = "spec_batch"
    )]
    kind: Option<Kind>,
    /// Directory containing case.toml and its inputs.
    #[arg(required_unless_present = "spec_batch", conflicts_with = "spec_batch")]
    case: Option<PathBuf>,
    /// Read spec requests as newline-delimited JSON on stdin.
    #[arg(long)]
    spec_batch: bool,
}

fn main() -> Result<()> {
    let args = Args::parse();
    let mut stdout = io::stdout().lock();
    if args.spec_batch {
        return common::spec_batch(io::stdin().lock(), stdout);
    }
    let kind = args.kind.expect("clap requires a kind outside batch mode");
    let case = args.case.expect("clap requires a case outside batch mode");
    let output = common::dump(kind, &case)?;
    serde_json::to_writer(&mut stdout, &output)?;
    stdout.write_all(b"\n")?;
    Ok(())
}
