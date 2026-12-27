use std::{
    collections::BTreeMap,
    io::{self, Write},
};

use anyhow::Result;
use serde::Serialize;

use crate::architecture;

#[derive(Serialize)]
pub(crate) struct ChangePlan<'a> {
    pub(crate) schema: u8,
    pub(crate) images: Vec<&'static str>,
    pub(crate) helm: bool,
    pub(crate) proto: bool,
    pub(crate) kani: bool,
    pub(crate) fuzz: bool,
    pub(crate) release: bool,
    pub(crate) rust_tests: bool,
    pub(crate) reasons: BTreeMap<&'static str, &'a str>,
}

pub(crate) fn print() -> Result<()> {
    let input = io::read_to_string(io::stdin().lock())?;
    let plan = architecture::change_plan(&input)?;
    let mut output = io::stdout().lock();
    serde_json::to_writer(&mut output, &plan)?;
    writeln!(output)?;
    Ok(())
}
