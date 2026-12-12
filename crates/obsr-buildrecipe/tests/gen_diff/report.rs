//! `report.md`, `report.json` and one golden-style case directory per group.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bstr::BStr;
use serde::Serialize;
use serde_json::Value;

use super::generate::Target;
use super::{Example, Summary};
use crate::common::Kind;
use crate::oracle_diff::byte_string;

/// Writes the report files under `out`, replacing earlier `cases/`.
pub(crate) fn write(out: &Path, summary: &Summary) -> Result<()> {
    fs::create_dir_all(out)?;
    let cases = out.join("cases");
    if cases.exists() {
        fs::remove_dir_all(&cases)?;
    }
    for (number, group) in summary.groups.iter().enumerate() {
        let example = group
            .minimized
            .as_ref()
            .map_or(&group.original, |minimized| &minimized.example);
        export(
            &cases.join(format!("{}-{number}", group.kind.name())),
            group.kind,
            example,
        )?;
    }
    fs::write(
        out.join("report.json"),
        serde_json::to_string_pretty(summary)? + "\n",
    )?;
    fs::write(out.join("report.md"), markdown(summary))?;
    Ok(())
}

/// A case directory that `regen-golden.sh` accepts after moving it to
/// `tests/golden/<kind>/`, plus both outputs.
fn export(directory: &Path, target: Target, example: &Example) -> Result<()> {
    fs::create_dir_all(directory)?;
    let generated = &example.generated;
    let case = &generated.case;
    let (input_name, manifest) = match target.kind() {
        Kind::Recipe => {
            let input = case
                .recipe_path
                .as_deref()
                .context("generated recipe is missing its input filename")?;
            let manifest = toml::to_string(&RecipeManifest {
                arches: &case.arches,
                configs: &case.configs,
                input,
            })?;
            (input, manifest)
        }
        Kind::Spec => {
            let spec = case
                .spec
                .as_ref()
                .context("generated spec is missing its request")?;
            let includes = spec
                .includes
                .iter()
                .enumerate()
                .map(|(index, (name, bytes))| {
                    let file = format!("include{index}.inc");
                    fs::write(directory.join(&file), bytes)?;
                    Ok((name.as_str(), file))
                })
                .collect::<Result<_>>()?;
            let manifest = toml::to_string(&SpecManifest {
                arches: &case.arches,
                configs: &case.configs,
                profiles: (!spec.profiles.is_empty()).then_some(&spec.profiles),
                recipe_name: spec.recipe_name.as_deref(),
                obspackage: spec.obspackage.as_deref(),
                buildflavor: spec.buildflavor.as_deref(),
                includes,
            })?;
            (Kind::Spec.input_name(), manifest)
        }
        kind => (kind.input_name(), toml::to_string(case)?),
    };
    fs::write(directory.join("case.toml"), manifest)?;
    fs::write(directory.join(input_name), &generated.input)?;
    for (name, layer) in case.configs.iter().zip(&generated.layers) {
        fs::write(directory.join(name), layer)?;
    }
    fs::write(
        directory.join("perl.json"),
        serde_json::to_string(&example.perl)? + "\n",
    )?;
    fs::write(
        directory.join("rust.json"),
        serde_json::to_string(&example.rust)? + "\n",
    )?;
    Ok(())
}

#[derive(Serialize)]
struct RecipeManifest<'case> {
    arches: &'case [String],
    configs: &'case [String],
    input: &'case str,
}

#[derive(Serialize)]
struct SpecManifest<'case> {
    arches: &'case [String],
    configs: &'case [String],
    #[serde(skip_serializing_if = "Option::is_none")]
    profiles: Option<&'case [String]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    recipe_name: Option<&'case str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    obspackage: Option<&'case str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    buildflavor: Option<&'case str>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    includes: BTreeMap<&'case str, String>,
}

fn markdown(summary: &Summary) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# Recipe generative differences\n");
    let _ = writeln!(out, "- Seed: `{}`", summary.seed);
    let _ = writeln!(out, "- obs-build: `{}`", summary.obs_build);
    if let Some(replay) = &summary.replay {
        let _ = writeln!(out, "- Replay: `{replay}`");
    }
    if let Some(injection) = summary.injection {
        let _ = writeln!(out, "- Injected difference: `{injection:?}`");
    }
    let seconds: Vec<_> = summary
        .seconds
        .iter()
        .map(|(phase, seconds)| format!("{phase} {seconds:.1}s"))
        .collect();
    let _ = writeln!(out, "- Time: {}", seconds.join(", "));
    if summary.time_budget_exhausted {
        let _ = writeln!(out, "- The time budget ended generation early.");
    }
    let _ = writeln!(
        out,
        "\n| Target | Requested | Completed | Same | Known | Tracked | New | Oracle failures |\n|---|---:|---:|---:|---:|---:|---:|---:|"
    );
    for kind in &summary.kinds {
        let _ = writeln!(
            out,
            "| {} | {} | {} | {} | {} | {} | {} | {} |",
            kind.kind.name(),
            kind.requested,
            kind.completed,
            kind.same,
            kind.known,
            kind.tracked,
            kind.new,
            kind.oracle_failures
        );
    }
    if !summary.infrastructure.is_empty() {
        let _ = writeln!(out, "\n## Infrastructure problems\n");
        for problem in &summary.infrastructure {
            let _ = writeln!(out, "- {problem}");
        }
    }
    if !summary.rules.is_empty() {
        let _ = writeln!(out, "\n## Registered differences\n");
        for (rule, count) in &summary.rules {
            let _ = writeln!(out, "- `{rule}`: {count} fields");
        }
    }
    if !summary.oracle_failure_samples.is_empty() {
        let _ = writeln!(out, "\n## Oracle failures\n");
        for failure in &summary.oracle_failure_samples {
            let _ = writeln!(
                out,
                "- `{}:{}`: {}",
                failure.kind.name(),
                failure.index,
                failure.reason
            );
        }
    }
    if !summary.groups.is_empty() {
        let _ = writeln!(out, "\n## New differences\n");
    }
    for (number, group) in summary.groups.iter().enumerate() {
        let _ = writeln!(
            out,
            "### `{}`\n\n- Inputs: {}, first `{}:{}`\n- Replay: `{}`\n- Case: `cases/{}-{number}/`",
            group.signature,
            group.count,
            group.kind.name(),
            group.original.index,
            group.replay,
            group.kind.name(),
        );
        let example = match &group.minimized {
            Some(minimized) => {
                let _ = writeln!(
                    out,
                    "- Minimized in {} steps; a new oracle process {}",
                    minimized.iterations,
                    if minimized.fresh_process_agrees {
                        "agrees"
                    } else {
                        "DISAGREES"
                    }
                );
                &minimized.example
            }
            None => {
                let _ = writeln!(out, "- Not minimized (per-target limit)");
                &group.original
            }
        };
        write_example(&mut out, example);
    }
    if summary.unreported_groups > 0 {
        let _ = writeln!(
            out,
            "\n{} more inputs with new signatures are not listed.",
            summary.unreported_groups
        );
    }
    out
}

fn write_example(out: &mut String, example: &Example) {
    let generated = &example.generated;
    let _ = writeln!(
        out,
        "- Input: `{:?}` (base64 `{}`)",
        BStr::new(&generated.input),
        STANDARD.encode(&generated.input)
    );
    for (name, layer) in generated.case.configs.iter().zip(&generated.layers) {
        let _ = writeln!(
            out,
            "- Layer `{name}`: `{:?}` (base64 `{}`)",
            BStr::new(layer),
            STANDARD.encode(layer)
        );
    }
    if generated.case.probe_macros {
        let _ = writeln!(out, "- Macro probes enabled");
    }
    for field in example
        .differences
        .iter()
        .filter(|field| field.rule.is_none())
        .take(5)
    {
        let _ = writeln!(
            out,
            "- `{}`\n  - Perl: `{}`\n  - Rust: `{}`",
            field.pointer,
            render(field.perl.as_ref()),
            render(field.rust.as_ref()),
        );
    }
    let _ = writeln!(out);
}

/// Shows byte strings as escaped text and other values as JSON.
fn render(value: Option<&Value>) -> String {
    match value {
        None => "(absent)".to_owned(),
        Some(Value::Array(values)) if byte_string(values) => {
            let bytes: Vec<u8> = values
                .iter()
                .filter_map(|byte| byte.as_u64().and_then(|byte| u8::try_from(byte).ok()))
                .collect();
            format!("{:?}", BStr::new(&bytes))
        }
        Some(value) => {
            let text = value.to_string();
            if text.chars().count() > 400 {
                text.chars().take(400).chain(['…']).collect()
            } else {
                text
            }
        }
    }
}
