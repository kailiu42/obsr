//! Shared input and output contract for golden tests, `recipe-dump` and
//! `recipe-gen-diff`.
#![allow(dead_code, reason = "each target uses a different subset")]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{BufRead, Write};
use std::path::Path;

use anyhow::{Context, Result, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use bstr::BString;
use obsr_buildrecipe::deps::{RichDep, parse_rich_dep, testcase_format};
use obsr_buildrecipe::expand::{BuildExpander, ExpandRequest, IntrepoOptions, MemRepo};
use obsr_buildrecipe::macros::{ExpansionBudget, MacroError, MacroTable};
use obsr_buildrecipe::prjconf::{BuildConfig, combine_configs, read_config};
use obsr_buildrecipe::recipe::{
    PackageIncludes, RecipeContext, RecipeError, RecipeInfo, RecipeType, RecipeUsage, apk, arch,
    deb,
};
use obsr_buildrecipe::spec::{SpecError, SpecOptions, SpecParser, SpecUsage};
use obsr_buildrecipe::version::{self, VersionMode};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

const BINARY_VERSIONS_INPUT: &str = "input.versions";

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
    Spec,
    Recipe,
}

impl Kind {
    /// The kinds supported by the generic oracle batch protocol.
    pub(crate) const BATCH: [Self; 7] = [
        Self::Prjconf,
        Self::Macros,
        Self::Expand,
        Self::Version,
        Self::Rich,
        Self::Spec,
        Self::Recipe,
    ];

    /// The directory and oracle name of this kind.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Prjconf => "prjconf",
            Self::Macros => "macros",
            Self::Expand => "expand",
            Self::Version => "version",
            Self::Rich => "rich",
            Self::Spec => "spec",
            Self::Recipe => "recipe",
        }
    }

    /// The default main input file for kinds that do not require a name in the manifest.
    pub(crate) fn input_name(self) -> &'static str {
        match self {
            Self::Prjconf => "input.conf",
            Self::Macros => "input.macros",
            Self::Expand => "input.repo",
            Self::Version | Self::Rich => "input.txt",
            Self::Spec => "input.spec",
            Self::Recipe => unreachable!("recipe input names come from the case manifest"),
        }
    }
}

/// A generic batch case manifest; see `oracle/CANONICAL.md`.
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
    /// A version case uses binary types when loaded from `input.versions`.
    #[serde(skip)]
    pub(crate) binary_versions: bool,
    /// The case-relative filename used to select a recipe parser.
    #[serde(skip)]
    pub(crate) recipe_path: Option<String>,
    #[serde(skip)]
    pub(crate) spec: Option<SpecRequest>,
}

/// Spec metadata after include files have been read from the case directory.
#[derive(Clone, Debug, Default)]
pub(crate) struct SpecRequest {
    /// An empty list selects the default profile.
    pub(crate) profiles: Vec<String>,
    pub(crate) recipe_name: Option<String>,
    pub(crate) obspackage: Option<String>,
    pub(crate) buildflavor: Option<String>,
    pub(crate) includes: BTreeMap<String, BString>,
}

/// A case manifest with its main input and its config layers, in order.
#[derive(Clone, Debug)]
pub(crate) struct LoadedCase {
    pub(crate) case: Case,
    pub(crate) input: Vec<u8>,
    pub(crate) layers: Vec<Vec<u8>>,
}

/// Reads one batch request; recipe manifests with multiple inputs use `dump`.
pub(crate) fn load(kind: Kind, path: &Path) -> Result<LoadedCase> {
    match kind {
        Kind::Spec => return load_spec_manifest(path),
        Kind::Recipe => return load_recipe_manifest(path, read_manifest(path)?),
        _ => {}
    }
    let mut case: Case = read_manifest(path)?;
    case.binary_versions =
        kind == Kind::Version && path.join(BINARY_VERSIONS_INPUT).try_exists()?;
    let input = read(
        path,
        if case.binary_versions {
            BINARY_VERSIONS_INPUT
        } else {
            kind.input_name()
        },
    )?;
    let layers = read_layers(path, &case.configs)?;
    Ok(LoadedCase {
        case,
        input,
        layers,
    })
}

pub(crate) fn dump(kind: Kind, path: &Path) -> Result<Value> {
    match kind {
        Kind::Spec => dump_spec_manifest(path),
        Kind::Recipe => dump_recipe_manifest(path, RecipeBatchOutput::Canonical),
        _ => {
            let loaded = load(kind, path)?;
            evaluate(kind, &loaded.case, &loaded.input, &loaded.layers)
        }
    }
    .with_context(|| path.display().to_string())
}

/// Computes the canonical batch output without file I/O.
pub(crate) fn evaluate(kind: Kind, case: &Case, input: &[u8], layers: &[Vec<u8>]) -> Result<Value> {
    if kind == Kind::Spec {
        return match evaluate_spec(case, input, layers) {
            Err(error) if error.is::<SpecError>() => Ok(json!({"error": error.to_string()})),
            result => result,
        };
    }
    ensure!(!case.arches.is_empty(), "no arches");
    let combined;
    let config_input = match kind {
        Kind::Prjconf if layers.is_empty() => input,
        Kind::Prjconf | Kind::Expand | Kind::Recipe => {
            let mut parts: Vec<_> = layers.iter().map(Vec::as_slice).collect();
            if kind == Kind::Prjconf {
                parts.push(input);
            }
            combined = combine_configs(&parts);
            combined.as_slice()
        }
        _ => b"",
    };
    let mut arches = Map::new();
    for arch in &case.arches {
        let value = match kind {
            Kind::Prjconf => {
                let config = read_config(arch.as_bytes(), config_input);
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
                let config = read_config(arch.as_bytes(), config_input);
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
            Kind::Version if case.binary_versions => {
                let results = lines(input)
                    .map(|line| {
                        let mut fields = line.splitn(3, |&c| c == b'\t');
                        let (Some(binarytype), Some(left), Some(right)) =
                            (fields.next(), fields.next(), fields.next())
                        else {
                            anyhow::bail!("invalid version line {line:?}");
                        };
                        Ok(sign(version::for_binarytype(binarytype, left, right)))
                    })
                    .collect::<Result<Vec<_>>>()?;
                json!({"results": results})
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
            Kind::Recipe => {
                let name = case.recipe_path.as_deref().context("missing recipe path")?;
                let config = read_config(arch.as_bytes(), config_input);
                recipe_outcome(&config, name, input, None)?
            }
            Kind::Spec => unreachable!("spec evaluates all architectures together"),
        };
        ensure!(
            arches.insert(arch.clone(), value).is_none(),
            "duplicate arch {arch}"
        );
    }
    Ok(Value::Object(arches))
}

fn read_manifest<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T> {
    let manifest = path.join("case.toml");
    let text = fs::read_to_string(&manifest).with_context(|| manifest.display().to_string())?;
    toml::from_str(&text).with_context(|| manifest.display().to_string())
}

fn read_layers(path: &Path, configs: &[String]) -> Result<Vec<Vec<u8>>> {
    configs.iter().map(|layer| read(path, layer)).collect()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RecipeManifest {
    arches: Vec<String>,
    #[serde(default)]
    configs: Vec<String>,
    input: Option<String>,
    #[serde(default)]
    recipes: Vec<String>,
}

fn load_recipe_manifest(path: &Path, manifest: RecipeManifest) -> Result<LoadedCase> {
    ensure!(
        manifest.recipes.is_empty(),
        "a batch request needs a single recipe input"
    );
    let name = manifest
        .input
        .context("recipe cases need either input or recipes")?;
    let input = read(path, &name)?;
    let layers = read_layers(path, &manifest.configs)?;
    Ok(LoadedCase {
        case: Case {
            arches: manifest.arches,
            configs: manifest.configs,
            recipe_path: Some(name),
            ..Case::default()
        },
        input,
        layers,
    })
}

enum RecipeBatchOutput {
    Canonical,
    Measured,
}

struct RecipeBatchMeasurements {
    usage: Vec<RecipeUsage>,
    resource_limits: Vec<usize>,
}

/// Dumps a recipe case with Rust measurements for multi-recipe manifests only.
pub(crate) fn dump_recipe_measured(path: &Path) -> Result<Value> {
    dump_recipe_manifest(path, RecipeBatchOutput::Measured)
        .with_context(|| path.display().to_string())
}

fn dump_recipe_manifest(path: &Path, output: RecipeBatchOutput) -> Result<Value> {
    let case: RecipeManifest = read_manifest(path)?;
    if case.recipes.is_empty() {
        let loaded = load_recipe_manifest(path, case)?;
        return evaluate(Kind::Recipe, &loaded.case, &loaded.input, &loaded.layers);
    }
    ensure!(!case.arches.is_empty(), "no arches");
    ensure!(
        case.input.is_none(),
        "recipe cases need either input or recipes"
    );
    let names = &case.recipes;
    let inputs = names
        .iter()
        .map(|name| read(path, name))
        .collect::<Result<Vec<_>>>()?;
    let layers = read_layers(path, &case.configs)?;
    let parts: Vec<_> = layers.iter().map(Vec::as_slice).collect();
    let config_input = combine_configs(&parts);
    let mut measurements =
        matches!(output, RecipeBatchOutput::Measured).then(|| RecipeBatchMeasurements {
            usage: vec![RecipeUsage::default(); names.len()],
            resource_limits: vec![0; names.len()],
        });
    let mut arches = Map::new();
    for arch in &case.arches {
        let config = read_config(arch.as_bytes(), &config_input);
        let mut outcomes = Vec::with_capacity(names.len());
        for (index, (name, input)) in names.iter().zip(&inputs).enumerate() {
            let measurement = measurements
                .as_mut()
                .map(|m| (&mut m.usage[index], &mut m.resource_limits[index]));
            outcomes.push(recipe_outcome(&config, name, input, measurement)?);
        }
        let mut value = Map::new();
        value.insert("recipes".to_owned(), Value::Array(outcomes));
        let value = Value::Object(value);
        ensure!(
            arches.insert(arch.clone(), value).is_none(),
            "duplicate arch {arch}"
        );
    }
    let result = Value::Object(arches);
    if let Some(RecipeBatchMeasurements {
        usage,
        resource_limits,
    }) = measurements
    {
        let mut envelope = Map::new();
        envelope.insert("result".to_owned(), result);
        envelope.insert("usage".to_owned(), serde_json::to_value(usage)?);
        envelope.insert(
            "resource_limits".to_owned(),
            serde_json::to_value(resource_limits)?,
        );
        Ok(Value::Object(envelope))
    } else {
        Ok(result)
    }
}

fn recipe_outcome(
    config: &BuildConfig,
    name: &str,
    input: &[u8],
    measurement: Option<(&mut RecipeUsage, &mut usize)>,
) -> Result<Value> {
    let (buildtype, parse): (_, fn(&BuildConfig, &[u8]) -> _) =
        match RecipeType::from_recipe_name(name.as_bytes()) {
            Some(RecipeType::Dsc) => ("dsc", deb::parse_measured),
            Some(RecipeType::Arch) => ("arch", arch::parse_measured),
            Some(RecipeType::Apk) => ("apk", apk::parse_measured),
            _ => anyhow::bail!("{name} is not a dsc, PKGBUILD, or APKBUILD recipe"),
        };
    let (result, sample) = parse(config, input);
    if let Some((usage, resource_limits)) = measurement {
        usage.accumulate_max(sample);
        if matches!(result, Err(RecipeError::ResourceLimit)) {
            *resource_limits += 1;
        }
    }
    Ok(match result {
        Ok(info) => json!({"buildtype": buildtype, "result": canonical_recipe(&info)}),
        Err(RecipeError::Malformed(_)) => json!({"buildtype": buildtype, "died": true}),
        Err(error) => json!({"buildtype": buildtype, "error": error.to_string()}),
    })
}

/// Canonical form of a dsc, PKGBUILD, or APKBUILD result; see `oracle/CANONICAL.md`.
fn canonical_recipe(info: &RecipeInfo) -> Value {
    let mut result = Map::new();
    for (key, value) in [
        ("name", &info.name),
        ("version", &info.version),
        ("release", &info.release),
    ] {
        if let Some(value) = value {
            result.insert(key.to_owned(), json!(value.as_slice()));
        }
    }
    result.insert("deps".to_owned(), json!(bytes_list(&info.deps)));
    if let Some(exclarch) = &info.exclarch {
        result.insert("exclarch".to_owned(), json!(bytes_list(exclarch)));
    }
    if !info.subpacks.is_empty() {
        // An APKBUILD without `pkgname` yields an undefined main package.
        let subpacks: Vec<Value> = info
            .subpacks
            .iter()
            .enumerate()
            .map(|(index, name)| {
                if index == 0 && info.name.is_none() {
                    Value::Null
                } else {
                    json!(name.as_slice())
                }
            })
            .collect();
        result.insert("subpacks".to_owned(), Value::Array(subpacks));
    }
    for (key, sources) in &info.source_lists {
        let key = std::str::from_utf8(key).expect("PKGBUILD source variables are ASCII");
        result.insert(key.to_owned(), json!(bytes_list(sources)));
    }
    if !info.remote_assets.is_empty() {
        let assets: Vec<Map<String, Value>> = info
            .remote_assets
            .iter()
            .map(|asset| {
                [
                    ("url", &asset.url),
                    ("digest", &asset.digest),
                    ("file", &asset.file),
                    ("finalfile", &asset.finalfile),
                ]
                .into_iter()
                .filter_map(|(key, value)| {
                    Some((key.to_owned(), json!(value.as_ref()?.as_slice())))
                })
                .collect()
            })
            .collect();
        result.insert("remoteassets".to_owned(), json!(assets));
    }
    Value::Object(result)
}

fn read(case_path: &Path, name: &str) -> Result<Vec<u8>> {
    ensure!(package_path(name), "invalid case-relative path {name:?}");
    let root = case_path.canonicalize()?;
    let path = root.join(name);
    let path = path
        .canonicalize()
        .with_context(|| path.display().to_string())?;
    ensure!(
        path.starts_with(root),
        "path escapes case directory: {name:?}"
    );
    fs::read(&path).with_context(|| path.display().to_string())
}

fn package_path(name: &str) -> bool {
    !name.contains(['\\', '\0']) && name.split('/').all(|part| !matches!(part, "" | "." | ".."))
}

fn package_filename(name: &str) -> bool {
    !name.contains(['/', '\0']) && !matches!(name, "" | "." | "..")
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SpecManifest {
    arches: Vec<String>,
    #[serde(default)]
    configs: Vec<String>,
    input: Option<String>,
    profiles: Option<Vec<SpecProfile>>,
    #[serde(default)]
    includes: BTreeMap<String, String>,
    recipe_name: Option<String>,
    obspackage: Option<String>,
    buildflavor: Option<String>,
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum SpecProfile {
    Default,
    Backend,
    Full,
    Description,
    Conflicts,
    UnfilteredPrereqs,
}

impl SpecProfile {
    const ALL: [Self; 6] = [
        Self::Default,
        Self::Backend,
        Self::Full,
        Self::Description,
        Self::Conflicts,
        Self::UnfilteredPrereqs,
    ];

    fn from_name(name: &str) -> Result<Self> {
        Self::ALL
            .into_iter()
            .find(|profile| profile.name() == name)
            .with_context(|| format!("unknown spec profile {name:?}"))
    }

    fn name(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Backend => "backend",
            Self::Full => "full",
            Self::Description => "description",
            Self::Conflicts => "conflicts",
            Self::UnfilteredPrereqs => "unfiltered-prereqs",
        }
    }

    fn options(self) -> SpecOptions {
        let mut options = SpecOptions::obs_build();
        options.unfiltered_prereqs =
            matches!(self, Self::Backend | Self::Full | Self::UnfilteredPrereqs);
        options.conflict_deps = matches!(self, Self::Backend | Self::Full | Self::Conflicts);
        options.with_description = matches!(self, Self::Description | Self::Full);
        options
    }
}

struct SpecInput<'case> {
    input: &'case [u8],
    arches: &'case [String],
    profiles: &'case [SpecProfile],
    includes: &'case BTreeMap<String, BString>,
    include_sizes: Option<&'case BTreeMap<String, u64>>,
    recipe_name: Option<&'case str>,
    obspackage: Option<&'case str>,
    buildflavor: Option<&'case str>,
}

struct SpecConfigs {
    input: BString,
    arches: BTreeMap<String, BuildConfig>,
}

impl SpecConfigs {
    fn new(layers: &[Vec<u8>]) -> Self {
        let parts: Vec<_> = layers.iter().map(Vec::as_slice).collect();
        Self {
            input: combine_configs(&parts),
            arches: BTreeMap::new(),
        }
    }

    fn get(&mut self, arch: &str) -> &BuildConfig {
        if !self.arches.contains_key(arch) {
            let config = read_config(arch.as_bytes(), &self.input);
            self.arches.insert(arch.to_owned(), config);
        }
        &self.arches[arch]
    }
}

fn load_spec_manifest(path: &Path) -> Result<LoadedCase> {
    let case: SpecManifest = read_manifest(path)?;
    let profiles = if let Some(profiles) = case.profiles {
        ensure!(!profiles.is_empty(), "invalid spec case request");
        profiles
            .into_iter()
            .map(|profile| profile.name().to_owned())
            .collect()
    } else {
        Vec::new()
    };
    let input = read(
        path,
        case.input.as_deref().unwrap_or(Kind::Spec.input_name()),
    )?;
    let layers = read_layers(path, &case.configs)?;
    let mut includes = BTreeMap::new();
    for (name, file) in case.includes {
        ensure!(package_filename(&name), "invalid include filename {name:?}");
        includes.insert(name, read(path, &file)?.into());
    }
    Ok(LoadedCase {
        case: Case {
            arches: case.arches,
            configs: case.configs,
            spec: Some(SpecRequest {
                profiles,
                includes,
                recipe_name: case.recipe_name,
                obspackage: case.obspackage,
                buildflavor: case.buildflavor,
            }),
            ..Case::default()
        },
        input,
        layers,
    })
}

fn dump_spec_manifest(path: &Path) -> Result<Value> {
    let loaded = load_spec_manifest(path)?;
    evaluate_spec(&loaded.case, &loaded.input, &loaded.layers)
}

fn evaluate_spec(case: &Case, input: &[u8], layers: &[Vec<u8>]) -> Result<Value> {
    let default = SpecRequest::default();
    let spec = case.spec.as_ref().unwrap_or(&default);
    let parsed_profiles;
    let profiles = if spec.profiles.is_empty() {
        &[SpecProfile::Default]
    } else {
        parsed_profiles = spec
            .profiles
            .iter()
            .map(|profile| SpecProfile::from_name(profile))
            .collect::<Result<Vec<_>>>()?;
        parsed_profiles.as_slice()
    };
    dump_spec(
        SpecInput {
            input,
            arches: &case.arches,
            profiles,
            includes: &spec.includes,
            include_sizes: None,
            recipe_name: spec.recipe_name.as_deref(),
            obspackage: spec.obspackage.as_deref(),
            buildflavor: spec.buildflavor.as_deref(),
        },
        &mut SpecConfigs::new(layers),
        None,
    )
}

fn dump_spec(
    case: SpecInput<'_>,
    configs: &mut SpecConfigs,
    mut usage: Option<&mut SpecUsage>,
) -> Result<Value> {
    ensure!(
        !case.arches.is_empty() && !case.profiles.is_empty(),
        "invalid spec case request"
    );
    let mut profiles = BTreeSet::new();
    for &profile in case.profiles {
        let name = profile.name();
        ensure!(profiles.insert(name), "duplicate profile {name}");
    }
    let mut arches = Map::new();
    let load = |name: &[u8]| case.includes.get(std::str::from_utf8(name).ok()?).cloned();
    let includes = match case.include_sizes {
        Some(sizes) => PackageIncludes::new(
            sizes.iter().map(|(name, &size)| (name.as_bytes(), size)),
            load,
        ),
        None => PackageIncludes::new(
            case.includes
                .iter()
                .map(|(name, content)| (name.as_bytes(), content.len() as u64)),
            load,
        ),
    };
    let context = RecipeContext {
        recipe_name: case.recipe_name.map(str::as_bytes),
        obs_package: case.obspackage.map(str::as_bytes),
        build_flavor: case.buildflavor.map(str::as_bytes),
        includes: Some(&includes),
    };
    for arch in case.arches {
        ensure!(!arches.contains_key(arch), "duplicate arch {arch}");
        let parser = SpecParser::new(configs.get(arch));
        let mut results = Map::new();
        for &profile in case.profiles {
            let options = profile.options();
            let spec = if let Some(usage) = usage.as_deref_mut() {
                let (result, sample) = parser.parse_measured(case.input, &context, options);
                usage.accumulate_max(sample);
                result
            } else {
                parser.parse(case.input, &context, options)
            }?;
            results.insert(profile.name().to_owned(), canonical_spec(&spec));
        }
        arches.insert(arch.clone(), Value::Object(results));
    }
    Ok(Value::Object(arches))
}

fn canonical_spec(spec: &RecipeInfo) -> Value {
    let mut result = Map::new();
    for (key, value) in [
        ("name", &spec.name),
        ("epoch", &spec.epoch),
        ("version", &spec.version),
        ("release", &spec.release),
        ("disttag", &spec.disttag),
        ("url", &spec.url),
        ("summary", &spec.summary),
        ("description", &spec.description),
        ("buildtarget", &spec.build_target),
        ("bcntsynctag", &spec.bcnt_sync_tag),
    ] {
        if let Some(value) = value {
            result.insert(key.to_owned(), json!(value.as_slice()));
        }
    }
    for (key, values) in [
        ("prereqs", &spec.prereqs),
        ("onlynative", &spec.onlynative),
        ("alsonative", &spec.alsonative),
        ("buildconstraint", &spec.build_constraints),
        ("moveassets", &spec.move_assets),
        ("dirassets", &spec.dir_assets),
    ] {
        if !values.is_empty() {
            result.insert(key.to_owned(), json!(bytes_list(values)));
        }
    }
    for (key, values) in [("exclarch", &spec.exclarch), ("badarch", &spec.badarch)] {
        if let Some(values) = values {
            result.insert(key.to_owned(), json!(bytes_list(values)));
        }
    }
    for (key, yes) in [
        ("configdependent", spec.config_dependent),
        ("multiversion", spec.multiversion),
        ("nativebuild", spec.native_build),
        ("nouseforbuild", spec.no_use_for_build),
    ] {
        if yes {
            result.insert(key.to_owned(), json!(1));
        }
    }
    result.insert("deps".to_owned(), json!(bytes_list(&spec.deps)));
    result.insert("subpacks".to_owned(), json!(bytes_list(&spec.subpacks)));
    for (key, value) in spec.sources.iter().chain(&spec.patches) {
        // These maps only have parser-generated ASCII tag names.
        let key =
            std::str::from_utf8(key.as_slice()).expect("spec source and patch tags are ASCII");
        result.insert(key.to_owned(), json!(value.as_slice()));
    }
    for (index, value) in &spec.urls {
        result.insert(format!("url{index}"), json!(value.as_slice()));
    }
    for (index, icons) in &spec.icons {
        let key = if *index == 0 {
            "icon".to_owned()
        } else {
            format!("icon{index}")
        };
        result.insert(key, json!(bytes_list(icons)));
    }
    if !spec.remote_assets.is_empty() {
        let assets: Vec<Map<String, Value>> = spec
            .remote_assets
            .iter()
            .map(|asset| {
                [
                    ("url", &asset.url),
                    ("digest", &asset.digest),
                    ("file", &asset.file),
                    ("finalfile", &asset.finalfile),
                ]
                .into_iter()
                .filter_map(|(key, value)| {
                    Some((key.to_owned(), json!(value.as_ref()?.as_slice())))
                })
                .collect()
            })
            .collect();
        result.insert("remoteassets".to_owned(), json!(assets));
    }
    let mut profile = json!({"result": result, "warnings": bytes_list(&spec.diagnostics)});
    if spec.suppressed_diagnostics != 0 {
        profile["warnings_suppressed"] = json!(spec.suppressed_diagnostics);
    }
    profile
}

const SPEC_CONFIG_CACHE_SIZE: usize = 16;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigSet {
    config_set: String,
    configs: Vec<String>,
}

#[derive(Deserialize)]
struct WireSpecCase {
    input: String,
    arches: Vec<String>,
    configs: Option<Vec<String>>,
    config_set: Option<String>,
    profiles: Option<Vec<SpecProfile>>,
    includes: Option<BTreeMap<String, String>>,
    include_sizes: Option<BTreeMap<String, u64>>,
    recipe_name: Option<String>,
    obspackage: Option<String>,
    buildflavor: Option<String>,
}

#[derive(Default)]
struct BatchConfigs {
    registered: BTreeMap<String, SpecConfigs>,
    inline: BTreeMap<Vec<String>, SpecConfigs>,
}

impl BatchConfigs {
    fn register(&mut self, set: ConfigSet) -> Result<()> {
        ensure!(
            self.registered.len() < SPEC_CONFIG_CACHE_SIZE
                && !self.registered.contains_key(&set.config_set),
            "invalid spec config set declaration"
        );
        self.registered
            .insert(set.config_set, decode_configs(&set.configs)?);
        Ok(())
    }

    fn get(&mut self, configs: Option<Vec<String>>, set: Option<&str>) -> Result<&mut SpecConfigs> {
        match (configs, set) {
            (None, Some(set)) => self
                .registered
                .get_mut(set)
                .context("invalid spec case request"),
            (Some(configs), None) => {
                if self.inline.len() >= SPEC_CONFIG_CACHE_SIZE
                    && !self.inline.contains_key(&configs)
                {
                    self.inline.clear();
                }
                let entry = match self.inline.entry(configs) {
                    std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
                    std::collections::btree_map::Entry::Vacant(entry) => {
                        let parsed = decode_configs(entry.key())?;
                        entry.insert(parsed)
                    }
                };
                Ok(entry)
            }
            _ => anyhow::bail!("invalid spec case request"),
        }
    }
}

fn decode_bytes(input: &str) -> Result<Vec<u8>> {
    STANDARD
        .decode(input)
        .map_err(|_| anyhow::anyhow!("invalid spec case request"))
}

fn decode_configs(configs: &[String]) -> Result<SpecConfigs> {
    let layers = configs
        .iter()
        .map(|layer| decode_bytes(layer))
        .collect::<Result<Vec<_>>>()?;
    Ok(SpecConfigs::new(&layers))
}

fn dump_wire_spec(row: Value, configs: &mut BatchConfigs, usage: &mut SpecUsage) -> Result<Value> {
    ensure!(
        row.get("timeout_seconds").is_none_or(|value| value
            .as_u64()
            .is_some_and(|seconds| (1..=600).contains(&seconds))),
        "invalid spec case request"
    );
    let case: WireSpecCase =
        serde_json::from_value(row).map_err(|_| anyhow::anyhow!("invalid spec case request"))?;
    let input = decode_bytes(&case.input)?;
    let mut includes = BTreeMap::new();
    for (name, content) in case.includes.unwrap_or_default() {
        ensure!(package_filename(&name), "invalid spec case request");
        includes.insert(name, decode_bytes(&content)?.into());
    }
    if let Some(sizes) = &case.include_sizes {
        ensure!(
            sizes.keys().all(|name| package_filename(name)),
            "invalid spec case request"
        );
    }
    dump_spec(
        SpecInput {
            input: &input,
            arches: &case.arches,
            profiles: case.profiles.as_deref().unwrap_or(&[SpecProfile::Default]),
            includes: &includes,
            include_sizes: case.include_sizes.as_ref(),
            recipe_name: case.recipe_name.as_deref(),
            obspackage: case.obspackage.as_deref(),
            buildflavor: case.buildflavor.as_deref(),
        },
        configs.get(case.configs, case.config_set.as_deref())?,
        Some(usage),
    )
}

pub(crate) fn spec_batch(mut input: impl BufRead, mut output: impl Write) -> Result<()> {
    let mut configs = BatchConfigs::default();
    let mut line = Vec::new();
    while input.read_until(b'\n', &mut line)? != 0 {
        let row: Value = serde_json::from_slice(&line).unwrap_or(Value::Null);
        if row.get("id").is_none() && row.get("config_set").is_some() {
            configs.register(
                serde_json::from_value(row).context("invalid spec config set declaration")?,
            )?;
        } else {
            let id = row.get("id").and_then(Value::as_str).map(str::to_owned);
            let mut usage = SpecUsage::default();
            let result = match &id {
                Some(_) => dump_wire_spec(row, &mut configs, &mut usage),
                None => Err(anyhow::anyhow!("invalid spec case request")),
            };
            let response = match result {
                Ok(result) => json!({"id": id, "result": result, "usage": usage}),
                Err(error) if error.is::<SpecError>() => {
                    json!({"id": id, "error": error.to_string(), "usage": usage})
                }
                Err(error) => json!({"id": id, "error": error.to_string()}),
            };
            serde_json::to_writer(&mut output, &response)?;
            output.write_all(b"\n")?;
            output.flush()?;
        }
        line.clear();
    }
    Ok(())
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
