//! Discovery and validation of `_multibuild` in the effective source tree.

use std::collections::HashSet;

use anyhow::{Result, bail, ensure};
use obsr_db::source::revisions::TreeEntry;
use obsr_model::{
    types::{MultibuildName, PackageName},
    xml,
};
use serde::{Deserialize, Serialize};

pub(super) const MAX_MULTIBUILD_BYTES: usize = 1024 * 1024;

/// Validated scheduler package names and the policy for the unflavored build.
#[derive(Debug)]
pub(super) struct Flavors {
    pub(super) names: Vec<MultibuildName>,
    pub(super) build_empty: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(rename = "multibuild")]
struct Multibuild {
    #[serde(rename = "@buildemptyflavor", skip_serializing_if = "Option::is_none")]
    buildemptyflavor: Option<String>,
    #[serde(default)]
    flavor: Vec<String>,
    #[serde(default)]
    package: Vec<String>,
}

/// Prefer the lexicographically last generated output for active service trees.
pub(super) fn find_file(tree: &[TreeEntry], has_service: bool) -> Option<&TreeEntry> {
    service_file(tree, "_multibuild", has_service)
}

pub(crate) fn service_file<'tree>(
    tree: &'tree [TreeEntry],
    filename: &str,
    mut has_service: bool,
) -> Option<&'tree TreeEntry> {
    let mut plain = None;
    let mut generated: Option<&TreeEntry> = None;
    for entry in tree {
        let TreeEntry::File { name, .. } = entry else {
            continue;
        };
        match name.as_str() {
            "_service" => has_service = true,
            name if name == filename => plain = Some(entry),
            name if name
                .strip_prefix("_service:")
                .and_then(|suffix| suffix.rsplit_once(':'))
                .is_some_and(|(_, suffix)| suffix == filename)
                && generated.is_none_or(|previous| previous.name() < name) =>
            {
                generated = Some(entry);
            }
            _ => {}
        }
    }
    if has_service {
        generated.or(plain)
    } else {
        plain
    }
}

/// Ignore an invalid manifest in its entirety without affecting the base package.
pub(super) fn parse(base: &PackageName, bytes: &[u8]) -> Option<Flavors> {
    match parse_manifest(base, bytes) {
        Ok(flavors) => Some(flavors),
        Err(error) => {
            tracing::warn!(package = %base, %error, "ignoring invalid _multibuild");
            None
        }
    }
}

fn parse_manifest(base: &PackageName, bytes: &[u8]) -> Result<Flavors> {
    ensure!(
        bytes.len() <= MAX_MULTIBUILD_BYTES,
        "manifest exceeds {MAX_MULTIBUILD_BYTES} bytes"
    );
    let manifest: Multibuild = xml::from_str_strict(str::from_utf8(bytes)?)?;
    let build_empty = match manifest.buildemptyflavor.as_deref() {
        None | Some("true" | "1") => true,
        Some("false" | "0") => false,
        Some(_) => bail!("buildemptyflavor must be a boolean"),
    };
    ensure!(
        manifest.flavor.is_empty() || manifest.package.is_empty(),
        "manifest contains both flavor and package elements"
    );
    let flavors = if manifest.flavor.is_empty() {
        manifest.package
    } else {
        manifest.flavor
    };
    let mut seen = HashSet::new();
    let mut names = Vec::new();
    for flavor in &flavors {
        if seen.insert(flavor.as_str()) {
            let name = MultibuildName::try_from(format!("{base}:{flavor}"))
                .map_err(|error| anyhow::anyhow!("invalid flavor name: {}", error.reason))?;
            names.push(name);
        }
    }
    Ok(Flavors { names, build_empty })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest(bytes: &[u8]) -> Option<Flavors> {
        parse(&"pkg".parse().expect("valid base package"), bytes)
    }

    fn names(flavors: &Flavors) -> Vec<&str> {
        flavors.names.iter().map(MultibuildName::as_str).collect()
    }

    #[test]
    fn reads_flavors_and_legacy_packages() {
        for bytes in [
            b"<?xml version=\"1.0\"?><multibuild><flavor>extra</flavor></multibuild>".as_slice(),
            b"<multibuild><package>extra</package></multibuild>",
        ] {
            let flavors = manifest(bytes).expect("valid manifest");
            assert_eq!(names(&flavors), ["pkg:extra"]);
            assert!(flavors.build_empty);
        }
    }

    #[test]
    fn rejects_mixed_flavors_and_packages() {
        assert!(
            manifest(b"<multibuild><flavor>x</flavor><package>y</package></multibuild>").is_none()
        );
    }

    #[test]
    fn rejects_entire_manifest_for_an_invalid_flavor() {
        for flavor in ["_x", ".x", "a:b", ""] {
            let input =
                format!("<multibuild><flavor>ok</flavor><flavor>{flavor}</flavor></multibuild>");
            assert!(manifest(input.as_bytes()).is_none(), "flavor {flavor:?}");
        }
        let base: PackageName = "a".repeat(199).parse().expect("valid long base package");
        assert!(parse(&base, b"<multibuild><flavor>x</flavor></multibuild>").is_none());
    }

    #[test]
    fn requires_boolean_buildemptyflavor() {
        for (value, expected) in [("true", true), ("false", false), ("1", true), ("0", false)] {
            let input = format!(
                r#"<multibuild buildemptyflavor="{value}"><flavor>x</flavor></multibuild>"#
            );
            let flavors = manifest(input.as_bytes()).expect("valid buildemptyflavor");
            assert_eq!(flavors.build_empty, expected, "value {value:?}");
            assert_eq!(names(&flavors), ["pkg:x"]);
        }
        assert!(
            manifest(br#"<multibuild buildemptyflavor="yes"><flavor>x</flavor></multibuild>"#)
                .is_none()
        );
    }

    #[test]
    fn deduplicates_flavors_in_declaration_order() {
        let flavors = manifest(
            b"<multibuild><flavor>z</flavor><flavor>a</flavor><flavor>z</flavor></multibuild>",
        )
        .expect("valid manifest");
        assert_eq!(names(&flavors), ["pkg:z", "pkg:a"]);
    }

    #[test]
    fn rejects_malformed_xml() {
        for input in [
            b"<not-multibuild><flavor>x</flavor></not-multibuild>".as_slice(),
            b"<multibuild><flavor>x</flavor>",
            b"<multibuild><flavor>x</flavor></multibuild><",
            b"<multibuild><flavor>x</flavor></multibuild><multibuild/>",
            b"<multibuild><flavor>\xff</flavor></multibuild>",
        ] {
            assert!(manifest(input).is_none(), "input {input:?}");
        }
    }

    #[test]
    fn bounds_manifest_size() {
        let mut bytes = b"<multibuild><flavor>x</flavor></multibuild>".to_vec();
        bytes.resize(MAX_MULTIBUILD_BYTES, b' ');
        let flavors = manifest(&bytes).expect("manifest at the size limit");
        assert_eq!(names(&flavors), ["pkg:x"]);
        bytes.push(b' ');
        assert!(manifest(&bytes).is_none());
    }

    fn file(name: &str) -> TreeEntry {
        TreeEntry::File {
            name: name.parse().expect("valid filename"),
            md5: "0".repeat(32).parse().expect("valid MD5"),
            sha256: "0".repeat(64).parse().expect("valid SHA256"),
            size: 0,
        }
    }

    #[test]
    fn selects_last_service_output_only_when_service_is_present() {
        let tree = [
            file("_multibuild"),
            file("_service:x:_multibuild"),
            file("_service:a:_multibuild"),
            file("_service:_multibuild"),
            file("_service:z:other"),
            file("_service"),
        ];
        assert_eq!(find_file(&tree, false), Some(&tree[1]));
        assert_eq!(find_file(&tree[..5], false), Some(&tree[0]));
        assert_eq!(find_file(&tree[1..5], false), None);
        assert_eq!(
            find_file(&[tree[0].clone(), tree[5].clone()], false),
            Some(&tree[0])
        );
    }
}
