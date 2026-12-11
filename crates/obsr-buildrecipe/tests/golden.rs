mod common;

use std::fs;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use serde_json::Value;

use common::Kind;

#[test]
fn prjconf() -> Result<()> {
    check_kind(Kind::Prjconf, "prjconf")
}

#[test]
fn macros() -> Result<()> {
    check_kind(Kind::Macros, "macros")
}

#[test]
fn expand() -> Result<()> {
    check_kind(Kind::Expand, "expand")
}

#[test]
fn version() -> Result<()> {
    check_kind(Kind::Version, "version")
}

#[test]
fn rich() -> Result<()> {
    check_kind(Kind::Rich, "rich")
}

fn check_kind(kind: Kind, name: &str) -> Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden")
        .join(name);
    let mut entries = fs::read_dir(&root)?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<Result<Vec<_>, _>>()?;
    entries.sort_unstable();
    ensure!(!entries.is_empty(), "{} has no fixtures", root.display());
    for path in entries {
        let expected: Value = serde_json::from_slice(&fs::read(path.join("expected.json"))?)
            .with_context(|| path.display().to_string())?;
        let mut reference = include_str!("../oracle/OBS_BUILD_REF").split_ascii_whitespace();
        assert_eq!(
            expected["obs_build"].as_str(),
            reference.next(),
            "{}",
            path.display()
        );
        assert_eq!(
            expected["commit"].as_str(),
            reference.next(),
            "{}",
            path.display()
        );
        let actual = common::dump(kind, &path)?;
        assert_eq!(&actual, &expected["result"], "{}", path.display());
    }
    Ok(())
}
