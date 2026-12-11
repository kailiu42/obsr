use std::{io, path::PathBuf};

use anyhow::Result;
use serde::Serialize;

use crate::architecture;

#[derive(Serialize)]
pub(crate) struct Plan {
    schema: u8,
    pub(crate) kani: Kani,
    pub(crate) fuzz: Vec<FuzzTarget>,
    pub(crate) loom: Vec<String>,
}

impl Default for Plan {
    fn default() -> Self {
        Self {
            schema: 1,
            kani: Kani::default(),
            fuzz: Vec::new(),
            loom: Vec::new(),
        }
    }
}

#[derive(Default, Serialize)]
pub(crate) struct Kani {
    pub(crate) pr: Vec<String>,
    pub(crate) nightly: Vec<String>,
}

#[derive(Serialize)]
pub(crate) struct FuzzTarget {
    pub(crate) package: String,
    pub(crate) dir: PathBuf,
    pub(crate) target: String,
}

pub(crate) fn print() -> Result<()> {
    use io::Write;

    let plan = architecture::verification_plan()?;
    let mut output = io::stdout().lock();
    serde_json::to_writer(&mut output, &plan)?;
    writeln!(output)?;
    Ok(())
}
