//! Flat APT repositories. Only the selected, linked groups feed the indices.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, ensure};
use obsr_model::types::{Arch, Sha256};

mod control;
mod index;
pub(crate) mod sources;

pub(crate) use index::write;

pub(crate) struct Inputs {
    pub(crate) architectures: Vec<Arch>,
    pub(crate) groups: Vec<Group>,
}

/// Selection already verified these sizes and digests against the linked files.
pub(crate) struct Group {
    pub(crate) target: String,
    pub(crate) size: u64,
    pub(crate) sha256: Sha256,
    pub(crate) companions: Vec<String>,
}

pub(crate) type Fields = BTreeMap<String, String>;
const MAX_FIELD: usize = 256 * 1024;

/// Parse one Deb822 paragraph. Preserve continuation indentation, including the
/// dot lines in descriptions. A second paragraph would inject an index record.
pub(crate) fn parse(bytes: &[u8]) -> Result<Fields> {
    ensure!(bytes.len() <= 1024 * 1024, "oversized Debian paragraph");
    let text = std::str::from_utf8(bytes)?;
    let mut fields = Fields::new();
    let mut seen = BTreeSet::new();
    let mut current = None;
    let mut ended = false;
    for line in text.lines() {
        if line.is_empty() {
            ended = true;
            continue;
        }
        ensure!(
            !ended && !line.chars().any(|c| c.is_control() && c != '\t'),
            "invalid Debian paragraph"
        );
        let value = if line.starts_with([' ', '\t']) {
            let value: &mut String = current.take().context("orphan Debian continuation")?;
            ensure!(!line.trim().is_empty(), "blank Debian continuation");
            value.push('\n');
            value.push_str(line);
            value
        } else {
            let (key, value) = line
                .split_once(':')
                .context("missing Debian field delimiter")?;
            ensure!(
                key.as_bytes()
                    .first()
                    .is_some_and(u8::is_ascii_alphanumeric)
                    && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    && seen.insert(key.to_ascii_lowercase()),
                "invalid or repeated Debian field: {key}"
            );
            fields
                .entry(key.to_owned())
                .or_insert_with(|| value.trim().to_owned())
        };
        ensure!(value.len() <= MAX_FIELD, "oversized Debian field");
        current = Some(value);
    }
    ensure!(!fields.is_empty(), "empty Debian paragraph");
    Ok(fields)
}

pub(crate) fn field<'a>(fields: &'a Fields, name: &str) -> Result<&'a str> {
    fields
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
        .filter(|value| !value.is_empty())
        .with_context(|| format!("missing Debian field: {name}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_bounded_paragraph_with_folded_values() -> Result<()> {
        let fields = parse(b"Description: summary\r\n details\r\n .\r\n\tmore\r\n")?;
        assert_eq!(
            field(&fields, "description")?,
            "summary\n details\n .\n\tmore"
        );
        for invalid in [
            "X: a\nx: b",
            "X: a\n\nPackage: b",
            "X: a\rPackage: b",
            "X: a\0",
            " orphan",
            "X: a\n \nPackage: b",
        ] {
            assert!(parse(invalid.as_bytes()).is_err(), "{invalid:?}");
        }
        let mut boundary = format!("X: {}", "a".repeat(MAX_FIELD));
        assert_eq!(field(&parse(boundary.as_bytes())?, "X")?.len(), MAX_FIELD);
        boundary.push('a');
        assert!(parse(boundary.as_bytes()).is_err());
        Ok(())
    }
}
