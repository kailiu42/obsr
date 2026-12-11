mod fuzz_inputs;

use std::fs;
use std::path::Path;

use anyhow::{Result, ensure};
use obsr_buildrecipe::macros::{MacroError, MacroTable};

#[test]
fn replay_fuzz_cases() -> Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/regressions");
    for target in [
        "expr",
        "macro_expand",
        "prjconf",
        "rich_dep",
        "verscmp",
        "expand",
    ] {
        let directory = root.join(target);
        let mut samples = fs::read_dir(&directory)?
            .map(|entry| entry.map(|entry| entry.path()))
            .collect::<Result<Vec<_>, _>>()?;
        samples.sort_unstable();
        ensure!(!samples.is_empty(), "no {target} corpus samples");
        for sample in samples {
            fuzz_inputs::run(target, &fs::read(sample)?);
        }
    }
    Ok(())
}

#[test]
fn macro_nesting_does_not_reset_the_global_budget() -> Result<()> {
    let deep = include_bytes!("../oracle/limits/macros/macro-nesting/input.macros");
    let mut table = MacroTable::default();
    assert!(
        matches!(table.expand_line(deep), Err(MacroError::ResourceLimit)),
        "nested expand calls must share the resource budget",
    );
    assert_eq!(
        table.expand_line(b"%{expand:ok}")?.as_slice(),
        b"ok",
        "the budget resets between independent lines",
    );
    Ok(())
}
