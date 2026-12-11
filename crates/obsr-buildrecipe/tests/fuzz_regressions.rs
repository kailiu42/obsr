mod fuzz_inputs;

use std::fs;
use std::path::Path;

use anyhow::{Result, ensure};
use obsr_buildrecipe::macros::{MacroError, MacroTable};
use obsr_buildrecipe::prjconf::read_config;
use obsr_buildrecipe::recipe::RecipeContext;
use obsr_buildrecipe::spec::{SpecError, SpecOptions, SpecParser};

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
        "spec",
        "recipe_dsc",
        "recipe_pkgbuild",
        "recipe_apkbuild",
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

#[test]
fn spec_rejects_oversized_raw_document() {
    let config = read_config(b"x86_64", b"Type: spec");
    let parser = SpecParser::new(&config);
    let header = b"Name: fuzz\nVersion: 1\nRelease: 1\n#";
    let mut input = vec![b'x'; 16 * 1024 * 1024 + 1];
    input[..header.len()].copy_from_slice(header);
    assert!(
        matches!(
            parser.parse(
                &input,
                &RecipeContext::default(),
                SpecOptions::obs_backend()
            ),
            Err(SpecError::ResourceLimit)
        ),
        "even discarded comments count toward the root spec's input limit"
    );
}

#[test]
fn spec_expansion_budget_is_shared_across_lines() -> Result<()> {
    let config = read_config(b"x86_64", b"Type: spec");
    let parser = SpecParser::new(&config);
    let ctx = RecipeContext::default();
    let mut input = b"Name: fuzz\nVersion: 1\nRelease: 1\n".to_vec();
    let line = b"Summary: %{rep x 65536}\n";
    input.extend_from_slice(line);
    let parsed = parser.parse(&input, &ctx, SpecOptions::obs_backend())?;
    assert_eq!(
        parsed.summary.map(|summary| summary.len()),
        Some(65536),
        "one expansion must fit within the per-line limit"
    );

    // Each line can expand on its own, but together they exceed 4 MiB of Lua work.
    let additional_lines = (4 * 1024 * 1024) / 65536;
    input.extend_from_slice(&line.repeat(additional_lines));
    assert!(
        matches!(
            parser.parse(&input, &ctx, SpecOptions::obs_backend()),
            Err(SpecError::ResourceLimit)
        ),
        "individually valid expansions must not bypass the document budget"
    );
    Ok(())
}
