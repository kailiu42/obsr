//! Replay a JSON workload from stdin and write the comparison as JSON.
//!
//! An optional top-level `params` object overrides the default sizing parameters.
//!
//! From the workspace root, replay the fixed synthetic workload with:
//! `cargo run --locked -p obsr-sizing --example replay < crates/obsr-sizing/examples/replay.json`

use std::io::{self, BufWriter, Write};

use obsr_sizing::{SizingParams, sim};
use serde::Deserialize;

#[derive(Deserialize)]
struct Input {
    #[serde(flatten)]
    workload: sim::Workload,
    #[serde(default)]
    params: SizingParams,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let Input { workload, params } = serde_json::from_reader(io::stdin().lock())?;
    let report = sim::replay(&workload, &params);

    let mut stdout = BufWriter::new(io::stdout().lock());
    serde_json::to_writer_pretty(&mut stdout, &report)?;
    writeln!(stdout)?;
    stdout.flush()?;
    Ok(())
}
