//! Parse the input inventory recorded by GNU sha256sum.

use std::collections::{BTreeMap, btree_map::Entry};
use std::fs;
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};

/// SHA-256 digests keyed by canonical paths relative to the input root.
pub(super) type Inventory = BTreeMap<String, String>;

/// Read a complete checksum receipt with unique, safe relative input paths.
pub(super) fn read(path: &Path) -> Result<Inventory> {
    let text = fs::read_to_string(path)
        .with_context(|| format!("read input receipt {}", path.display()))?;
    let mut inventory = Inventory::new();
    for (index, line) in text.split_terminator('\n').enumerate() {
        let (digest, name) = parse_line(line)
            .with_context(|| format!("invalid input receipt {}:{}", path.display(), index + 1))?;
        match inventory.entry(name) {
            Entry::Vacant(entry) => {
                entry.insert(digest.to_ascii_lowercase());
            }
            Entry::Occupied(entry) => bail!(
                "duplicate input receipt path {:?} at {}:{}",
                entry.key(),
                path.display(),
                index + 1
            ),
        }
    }
    ensure!(
        !inventory.is_empty(),
        "empty input receipt {}",
        path.display()
    );
    ensure!(
        ["build.conf", "rpmlist", "recipe"]
            .iter()
            .all(|&name| inventory.contains_key(name))
            && inventory.keys().any(|name| name.starts_with("source/"))
            && inventory.keys().any(|name| name.starts_with("packages/")),
        "incomplete source and dependency inventory in {}",
        path.display()
    );
    Ok(inventory)
}

fn parse_line(line: &str) -> Result<(&str, String)> {
    let (digest, name) = line.split_once(' ').context("missing checksum separator")?;
    ensure!(
        digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "invalid SHA-256 digest"
    );
    let name = name
        .strip_prefix([' ', '*'])
        .context("missing sha256sum text or binary marker")?;
    ensure!(
        !name.starts_with('/')
            && !name.contains('\\')
            && !name.chars().any(char::is_control)
            && !matches!(name.rsplit('/').next(), Some("" | ".")),
        "unsafe relative input path {name:?}"
    );
    let mut canonical = String::with_capacity(name.len());
    for part in name.split('/') {
        match part {
            "" | "." => continue,
            ".." => bail!("unsafe relative input path {name:?}"),
            _ => {
                if !canonical.is_empty() {
                    canonical.push('/');
                }
                canonical.push_str(part);
            }
        }
    }
    Ok((digest, canonical))
}
