//! Shared input and output contract for golden tests, `recipe-dump` and
//! `recipe-gen-diff`.
#![allow(dead_code, reason = "each target uses a different subset")]

use std::fs;
use std::path::{Component, Path};

use anyhow::{Context, Result, ensure};
use bstr::BString;
use obsr_buildrecipe::deps::{RichDep, parse_rich_dep, testcase_format};
use obsr_buildrecipe::expand::{BuildExpander, ExpandRequest, IntrepoOptions, MemRepo};
use obsr_buildrecipe::macros::{ExpansionBudget, MacroError, MacroTable};
use obsr_buildrecipe::prjconf::{combine_configs, read_config};
use obsr_buildrecipe::version::{self, VersionMode};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[derive(
    Clone,
    Copy,
    Debug,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    clap::ValueEnum,
    Deserialize,
    Serialize,
)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Kind {
    Prjconf,
    Macros,
    Expand,
    Version,
    Rich,
}

impl Kind {
    pub(crate) const ALL: [Self; 5] = [
        Self::Prjconf,
        Self::Macros,
        Self::Expand,
        Self::Version,
        Self::Rich,
    ];

    /// The directory and oracle name of this kind.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Prjconf => "prjconf",
            Self::Macros => "macros",
            Self::Expand => "expand",
            Self::Version => "version",
            Self::Rich => "rich",
        }
    }

    /// The case-relative file holding the main input.
    pub(crate) fn input_name(self) -> &'static str {
        match self {
            Self::Prjconf => "input.conf",
            Self::Macros => "input.macros",
            Self::Expand => "input.repo",
            Self::Version | Self::Rich => "input.txt",
        }
    }
}

/// The `case.toml` manifest; see `oracle/CANONICAL.md`.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Case {
    pub(crate) arches: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) configs: Vec<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) probe_macros: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) requests: Vec<Vec<String>>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) extract_native: bool,
}

/// A case manifest with its main input and its config layers, in order.
#[derive(Clone, Debug)]
pub(crate) struct LoadedCase {
    pub(crate) case: Case,
    pub(crate) input: Vec<u8>,
    pub(crate) layers: Vec<Vec<u8>>,
}

/// Reads `case.toml` and the files it names from a case directory.
pub(crate) fn load(kind: Kind, path: &Path) -> Result<LoadedCase> {
    let manifest = path.join("case.toml");
    let text = fs::read_to_string(&manifest).with_context(|| manifest.display().to_string())?;
    let case: Case = toml::from_str(&text).with_context(|| manifest.display().to_string())?;
    let input = read(path, kind.input_name())?;
    let layers = case
        .configs
        .iter()
        .map(|layer| read(path, layer))
        .collect::<Result<Vec<_>>>()?;
    Ok(LoadedCase {
        case,
        input,
        layers,
    })
}

pub(crate) fn dump(kind: Kind, path: &Path) -> Result<Value> {
    let loaded = load(kind, path)?;
    evaluate(kind, &loaded.case, &loaded.input, &loaded.layers)
        .with_context(|| path.display().to_string())
}

/// Computes the canonical output of one case without touching the file system.
pub(crate) fn evaluate(kind: Kind, case: &Case, input: &[u8], layers: &[Vec<u8>]) -> Result<Value> {
    ensure!(!case.arches.is_empty(), "no arches");
    let mut parts: Vec<_> = layers.iter().map(Vec::as_slice).collect();
    let combined;
    let input = if matches!(kind, Kind::Prjconf) && !layers.is_empty() {
        parts.push(input);
        combined = combine_configs(&parts);
        combined.as_slice()
    } else {
        input
    };
    let mut arches = serde_json::Map::new();
    for arch in &case.arches {
        let value = match kind {
            Kind::Prjconf => {
                let config = read_config(arch.as_bytes(), input);
                let mut value = json!({"config": config});
                if case.probe_macros {
                    let table = MacroTable::from_definitions(&config.macros);
                    let mut probes = serde_json::Map::new();
                    let mut line = Vec::new();
                    for name in table.plain_names() {
                        // Keep definitions created by a macro local to that probe.
                        line.clear();
                        line.extend_from_slice(b"%{");
                        line.extend_from_slice(name);
                        line.push(b'}');
                        let name = std::str::from_utf8(name).context("invalid macro name")?;
                        let result = table.clone().expand_line(&line);
                        probes.insert(name.to_owned(), macro_outcome(result));
                    }
                    value["probes"] = Value::Object(probes);
                }
                value
            }
            Kind::Macros => {
                let conf = read_config(arch.as_bytes(), b"");
                let mut table = MacroTable::from_definitions(&conf.macros);
                let mut budget = ExpansionBudget::for_document(input.len());
                let lines = input.split_inclusive(|&c| c == b'\n').map(|line| {
                    let line = line.strip_suffix(b"\n").unwrap_or(line);
                    macro_outcome(table.expand_line_with_budget(line, &mut budget))
                });
                json!({"lines": lines.collect::<Vec<_>>()})
            }
            Kind::Expand => {
                let config_input = combine_configs(&parts);
                let config = read_config(arch.as_bytes(), &config_input);
                let repo = MemRepo::parse(
                    input,
                    IntrepoOptions {
                        no_file_deps: config.fileprovides.is_empty()
                            && config
                                .expandflag(b"keepfilerequires")
                                .is_none_or(|flag| !flag.is_truthy()),
                        ..Default::default()
                    },
                );
                let mut expander = BuildExpander::new(&config, &repo);
                let mut outputs = Vec::with_capacity(case.requests.len());
                for args in &case.requests {
                    let mut request = ExpandRequest::from_args(args);
                    request.extract_native = case.extract_native;
                    let output = match expander.expand(&request) {
                        Ok(result) => json!({
                            "packages": bytes_list(&result.packages),
                            "native": bytes_list(&result.native),
                        }),
                        Err(error) => json!({"diagnostics": bytes_list(&error.diagnostics)}),
                    };
                    outputs.push(output);
                }
                json!({"requests": outputs})
            }
            Kind::Version => {
                let comparisons = lines(input)
                    .map(|line| {
                        let tab = line
                            .iter()
                            .position(|&b| b == b'\t')
                            .context("version line without a tab")?;
                        let (left, right) = (&line[..tab], &line[tab + 1..]);
                        Ok(json!({
                            "rpm": sign(version::rpm(left, right, VersionMode::Full)),
                            "rpm_dependency": sign(version::rpm(left, right, VersionMode::Dependency)),
                            "deb": sign(version::deb(left, right)),
                            "apk": sign(version::apk(left, right)),
                        }))
                    })
                    .collect::<Result<Vec<_>>>()?;
                json!({"comparisons": comparisons})
            }
            Kind::Rich => {
                let deps = lines(input).map(|line| {
                    json!({
                        "tree": parse_rich_dep(line).as_ref().map(rich_tree),
                        "testcase": raw(&testcase_format(line)),
                    })
                });
                json!({"deps": deps.collect::<Vec<_>>()})
            }
        };
        ensure!(
            arches.insert(arch.clone(), value).is_none(),
            "duplicate arch {arch}"
        );
    }
    Ok(Value::Object(arches))
}

fn read(case_path: &Path, name: &str) -> Result<Vec<u8>> {
    let relative = Path::new(name);
    ensure!(
        relative
            .components()
            .all(|part| matches!(part, Component::Normal(_))),
        "invalid case-relative path {name:?}"
    );
    let path = case_path.join(relative);
    fs::read(&path).with_context(|| path.display().to_string())
}

fn bytes_list(bytes: &[BString]) -> Vec<&[u8]> {
    bytes.iter().map(AsRef::as_ref).collect()
}

fn macro_outcome(result: Result<BString, MacroError>) -> Value {
    match result {
        Ok(output) => json!({"output": <BString as AsRef<[u8]>>::as_ref(&output)}),
        Err(error) => json!({"error": error.to_string().as_bytes()}),
    }
}

/// LF-separated lines; a final LF does not start another line.
fn lines(input: &[u8]) -> impl Iterator<Item = &[u8]> {
    input
        .split_inclusive(|&c| c == b'\n')
        .map(|line| line.strip_suffix(b"\n").unwrap_or(line))
}

fn sign(order: std::cmp::Ordering) -> i8 {
    order as i8
}

fn rich_tree(dep: &RichDep) -> Value {
    let (op, args): (&str, Vec<&RichDep>) = match dep {
        RichDep::Atom(atom) => return json!({"atom": raw(atom)}),
        RichDep::And(a, b) => ("and", vec![a, b]),
        RichDep::Or(a, b) => ("or", vec![a, b]),
        RichDep::With(a, b) => ("with", vec![a, b]),
        RichDep::Without(a, b) => ("without", vec![a, b]),
        RichDep::If {
            then,
            condition,
            otherwise,
        } => (
            "if",
            [Some(then), Some(condition), otherwise.as_ref()]
                .into_iter()
                .flatten()
                .map(AsRef::as_ref)
                .collect(),
        ),
        RichDep::Unless {
            then,
            condition,
            otherwise,
        } => (
            "unless",
            [Some(then), Some(condition), otherwise.as_ref()]
                .into_iter()
                .flatten()
                .map(AsRef::as_ref)
                .collect(),
        ),
        _ => unreachable!("unknown rich dependency operator"),
    };
    json!({"op": op, "args": args.into_iter().map(rich_tree).collect::<Vec<_>>()})
}

fn raw(bytes: &BString) -> &[u8] {
    bytes.as_slice()
}
