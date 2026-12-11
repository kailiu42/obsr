//! Shared input and output contract for golden tests and `recipe-dump`.

use std::fs;
use std::path::{Component, Path};

use anyhow::{Context, Result, ensure};
use bstr::BString;
use obsr_buildrecipe::expand::{BuildExpander, ExpandRequest, IntrepoOptions, MemRepo};
use obsr_buildrecipe::macros::{ExpansionBudget, MacroError, MacroTable};
use obsr_buildrecipe::prjconf::{combine_configs, read_config};
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Clone, Copy, Debug, clap::ValueEnum)]
pub(crate) enum Kind {
    Prjconf,
    Macros,
    Expand,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Case {
    arches: Vec<String>,
    #[serde(default)]
    configs: Vec<String>,
    #[serde(default)]
    probe_macros: bool,
    #[serde(default)]
    requests: Vec<Vec<String>>,
    #[serde(default)]
    extract_native: bool,
}

pub(crate) fn dump(kind: Kind, path: &Path) -> Result<Value> {
    let manifest = path.join("case.toml");
    let text = fs::read_to_string(&manifest).with_context(|| manifest.display().to_string())?;
    let case: Case = toml::from_str(&text).with_context(|| manifest.display().to_string())?;
    ensure!(
        !case.arches.is_empty(),
        "no arches in {}",
        manifest.display()
    );
    let input_name = match kind {
        Kind::Prjconf => "input.conf",
        Kind::Macros => "input.macros",
        Kind::Expand => "input.repo",
    };
    let input = read(path, input_name)?;
    let layers = case
        .configs
        .iter()
        .map(|layer| read(path, layer))
        .collect::<Result<Vec<_>>>()?;
    let mut parts: Vec<_> = layers.iter().map(Vec::as_slice).collect();
    let combined;
    let input = if matches!(kind, Kind::Prjconf) && !layers.is_empty() {
        parts.push(&input);
        combined = combine_configs(&parts);
        combined.as_slice()
    } else {
        input.as_slice()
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
        };
        ensure!(
            arches.insert(arch.clone(), value).is_none(),
            "duplicate arch {arch} in {}",
            manifest.display(),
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
