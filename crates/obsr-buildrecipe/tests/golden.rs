mod common;

use std::fs;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::{Value, json};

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
fn spec() -> Result<()> {
    check_kind(Kind::Spec, "spec")
}

#[test]
fn recipe() -> Result<()> {
    check_kind(Kind::Recipe, "recipe")
}

#[test]
fn spec_batch_keeps_config_and_package_context_separate() -> Result<()> {
    let configs = |choice| vec![STANDARD.encode(format!("Macros:\n%choice {choice}\n:Macros\n"))];
    let spec = concat!(
        "Name: @OBS_PACKAGE@\n",
        "BuildRequires: %{choice}\n",
        "%include /package/path/package.inc\n",
        "%include too-large.inc\n",
    );
    let input = STANDARD.encode(spec);
    let request = |id, set, package, dependency| {
        json!({
            "id": id, "input": input, "config_set": set, "arches": ["x86_64"],
            "obspackage": package, "profiles": ["backend"],
            "includes": {"package.inc": STANDARD.encode(format!("BuildRequires: {dependency}\n"))},
        })
    };
    let mut first = request("one", "one", "one", "extra-one");
    let mut oversized = b"BuildRequires: oversized-include-must-not-be-parsed\n".to_vec();
    oversized.resize(100_001, b' ');
    first["includes"]["too-large.inc"] = json!(STANDARD.encode(oversized));
    let requests = [
        json!({"config_set": "one", "configs": configs("first")}),
        json!({"config_set": "two", "configs": configs("second")}),
        first,
        request("missing", "missing", "unused", "unused"),
        request("two", "two", "two", "extra-two"),
        request("again", "one", "again", "extra-again"),
    ];
    let input = requests
        .iter()
        .map(|line| format!("{line}\n"))
        .collect::<String>();
    let mut output = Vec::new();
    common::spec_batch(input.as_bytes(), &mut output)?;
    let mut responses = serde_json::Deserializer::from_slice(&output)
        .into_iter::<Value>()
        .collect::<Result<Vec<_>, _>>()?;
    for (index, dependency) in [(0, "extra-one"), (2, "extra-two"), (3, "extra-again")] {
        let response = responses[index]
            .as_object_mut()
            .context("expected object response")?;
        let usage = response
            .remove("usage")
            .context("expected resource usage")?;
        assert_eq!(usage["input_bytes"], spec.len());
        assert_eq!(
            usage["include_bytes"],
            "BuildRequires: \n".len() + dependency.len()
        );
        assert_eq!(usage["line_steps"], 5);
    }
    let expected = |id: &str, choice: &str, extra: &str| {
        json!({"id": id, "result": {"x86_64": {"backend": {
            "result": {"name": id.as_bytes(), "subpacks": [id.as_bytes()],
                       "deps": [choice.as_bytes(), extra.as_bytes()]},
            "warnings": [],
        }}}})
    };
    assert_eq!(
        responses,
        [
            expected("one", "first", "extra-one"),
            json!({"id": "missing", "error": "invalid spec case request"}),
            expected("two", "second", "extra-two"),
            expected("again", "first", "extra-again"),
        ]
    );
    Ok(())
}

#[test]
fn spec_batch_uses_include_manifest_even_when_large_files_are_not_sent() -> Result<()> {
    let shadowed = b"BuildRequires: shadowed-tool\n";
    let provided = b"BuildRequires: service-tool\n";
    let request = json!({
        "id": "manifest",
        "arches": ["x86_64"],
        "input": STANDARD.encode(concat!(
            "Name: manifest\n",
            "%include shadowed.inc\n",
            "%include provided.inc\n",
        )),
        "configs": [],
        "include_sizes": {
            "_service": 100_001,
            "_service:fetch:shadowed.inc": 100_001,
            "_service:fetch:provided.inc": provided.len(),
            "shadowed.inc": shadowed.len(),
        },
        "includes": {
            "_service:fetch:provided.inc": STANDARD.encode(provided),
            "shadowed.inc": STANDARD.encode(shadowed),
        },
    });
    let input = format!("{request}\n");
    let mut output = Vec::new();
    common::spec_batch(input.as_bytes(), &mut output)?;
    let mut response: Value = serde_json::from_slice(&output)?;
    let usage = response
        .as_object_mut()
        .and_then(|response| response.remove("usage"))
        .context("expected resource usage")?;
    assert_eq!(usage["include_bytes"], provided.len());
    assert_eq!(
        response,
        json!({"id": "manifest", "result": {"x86_64": {"default": {
            "result": {"name": b"manifest", "subpacks": [b"manifest"], "deps": [b"service-tool"]},
            "warnings": [],
        }}}})
    );
    Ok(())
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
