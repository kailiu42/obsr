use std::{
    collections::{BTreeMap, BTreeSet, btree_map::Entry},
    fmt, fs,
    marker::PhantomData,
    path::Path,
};

use anyhow::{Context as _, Result, ensure};
use serde::{
    Deserialize, Deserializer,
    de::{self, MapAccess, Visitor},
};

const CONTRACT: &str = "crates/obsr-mcp/contracts/v1";
const COVERAGE: &str = "crates/obsr-compat-qa/mcp/coverage.toml";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    version: u32,
    rfc: String,
    #[serde(deserialize_with = "unique_map")]
    api: BTreeMap<String, Operation>,
    #[serde(deserialize_with = "unique_map")]
    openapi: BTreeMap<String, Operation>,
    #[serde(deserialize_with = "unique_map")]
    variants: BTreeMap<String, Operation>,
    #[serde(deserialize_with = "unique_map")]
    diagnostics: BTreeMap<String, Operation>,
    #[serde(deserialize_with = "unique_map")]
    mcp_native: BTreeMap<String, Operation>,
    #[serde(deserialize_with = "unique_map")]
    web_queries: BTreeMap<String, Vec<String>>,
    #[serde(deserialize_with = "unique_map")]
    web_selectors: BTreeMap<String, Vec<String>>,
    #[serde(deserialize_with = "unique_map")]
    osc: BTreeMap<String, Osc>,
}

fn unique_map<'de, D, T>(deserializer: D) -> std::result::Result<BTreeMap<String, T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct Unique<T>(PhantomData<T>);

    impl<'de, T: Deserialize<'de>> Visitor<'de> for Unique<T> {
        type Value = BTreeMap<String, T>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("an object with unique keys")
        }

        fn visit_map<M: MapAccess<'de>>(
            self,
            mut map: M,
        ) -> std::result::Result<Self::Value, M::Error> {
            let mut entries = BTreeMap::new();
            while let Some(key) = map.next_key::<String>()? {
                match entries.entry(key) {
                    Entry::Vacant(entry) => entry.insert(map.next_value()?),
                    Entry::Occupied(entry) => {
                        return Err(de::Error::custom(format!(
                            "duplicate manifest key {:?}",
                            entry.key()
                        )));
                    }
                };
            }
            Ok(entries)
        }
    }

    deserializer.deserialize_map(Unique(PhantomData))
}

#[derive(Deserialize)]
struct Operation {
    availability: Option<String>,
    exclusion: Option<String>,
    tool: Option<String>,
    action: Option<String>,
    effect: Option<Effect>,
    audiences: Option<Vec<String>>,
    permission: Option<String>,
    adapter_method: Option<String>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "lowercase")]
enum Effect {
    Read,
    Write,
    Evaluate,
}

impl Effect {
    fn audiences(self) -> &'static [&'static str] {
        match self {
            Self::Read => &["ro", "rw"],
            Self::Write | Self::Evaluate => &["rw"],
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum Gate {
    Authenticated,
    Admin,
    DevAdmin,
}

#[derive(Deserialize)]
struct Osc {
    #[serde(default)]
    routes: Vec<String>,
    #[serde(default)]
    selectors: Vec<String>,
    exclusion: Option<String>,
    excluded_variants: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Coverage {
    // References to required scenarios, not results from executing them.
    actions: BTreeMap<String, Cases>,
    exclusions: Vec<Exclusion>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Cases {
    positive: String,
    negative: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Exclusion {
    reason: String,
    // An entry in operations.json that documents this rationale.
    #[serde(rename = "ref")]
    reference: String,
    entries: Vec<String>,
}

#[derive(Default)]
struct Inventory {
    tools: BTreeMap<String, BTreeMap<String, (Effect, Gate)>>,
    diff: Vec<String>,
}

pub(super) fn run(root: &Path, report: &Path) -> Result<()> {
    let diff = match load(root) {
        Ok(inventory) => inventory.diff,
        Err(error) => vec![format!("{error:#}")],
    };
    if let Some(parent) = report.parent().filter(|path| !path.as_os_str().is_empty()) {
        fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
    }
    let mut json = serde_json::to_string_pretty(&diff)?;
    json.push('\n');
    fs::write(report, json).with_context(|| format!("write {}", report.display()))?;
    ensure!(
        diff.is_empty(),
        "MCP inventory has {} difference(s); see {}",
        diff.len(),
        report.display()
    );
    Ok(())
}

pub(super) fn expected_actions(
    root: &Path,
    read_only: bool,
    admin: bool,
    dev: bool,
) -> Result<BTreeMap<String, BTreeSet<String>>> {
    let inventory = load(root)?;
    ensure!(
        inventory.diff.is_empty(),
        "MCP inventory differs: {}",
        inventory.diff.join("; ")
    );
    let gate = match (admin, dev) {
        (false, _) => Gate::Authenticated,
        (true, false) => Gate::Admin,
        (true, true) => Gate::DevAdmin,
    };
    let mut expected = BTreeMap::new();
    for (tool, actions) in inventory.tools {
        // Discoverability is at tool level, including stricter actions in visible tools.
        if actions
            .values()
            .any(|&(effect, required)| (!read_only || effect == Effect::Read) && required <= gate)
        {
            expected.insert(tool, actions.into_keys().collect());
        }
    }
    Ok(expected)
}

fn load(root: &Path) -> Result<Inventory> {
    let contract = root.join(CONTRACT);
    let operations = contract.join("operations.json");
    let coverage = root.join(COVERAGE);
    let manifest = serde_json::from_slice(
        &fs::read(&operations).with_context(|| format!("read {}", operations.display()))?,
    )
    .with_context(|| format!("parse {}", operations.display()))?;
    let coverage = toml::from_str(
        &fs::read_to_string(&coverage).with_context(|| format!("read {}", coverage.display()))?,
    )
    .with_context(|| format!("parse {}", coverage.display()))?;
    let reads = contract.join("reads.tsv");
    let writes = contract.join("writes.tsv");
    reconcile(
        &manifest,
        &coverage,
        &fs::read_to_string(&reads).with_context(|| format!("read {}", reads.display()))?,
        &fs::read_to_string(&writes).with_context(|| format!("read {}", writes.display()))?,
    )
}

fn reconcile(
    manifest: &Manifest,
    coverage: &Coverage,
    reads: &str,
    writes: &str,
) -> Result<Inventory> {
    let mut inventory = Inventory::default();
    ensure!(
        manifest.version == 1 && manifest.rfc == "RFC-0007 v2",
        "unexpected MCP operations contract version: {} ({})",
        manifest.version,
        manifest.rfc,
    );
    let mut excluded = BTreeMap::new();
    for (section, rows) in [
        ("api", &manifest.api),
        ("openapi", &manifest.openapi),
        ("variants", &manifest.variants),
        ("diagnostics", &manifest.diagnostics),
        ("mcp_native", &manifest.mcp_native),
    ] {
        for (key, row) in rows {
            let id = format!("{section}:{key}");
            if let Some(reason) = &row.exclusion {
                if reason.trim().is_empty()
                    || !matches!(row.availability.as_deref(), None | Some("excluded"))
                    || row.tool.is_some()
                    || row.action.is_some()
                    || row.effect.is_some()
                    || row.audiences.is_some()
                    || row.permission.is_some()
                {
                    inventory
                        .diff
                        .push(format!("{id}: invalid or ambiguous exclusion"));
                }
                excluded.insert(id, reason.as_str());
            } else if let Err(error) = collect_action(&mut inventory, row, key) {
                inventory.diff.push(format!("{id}: {error}"));
            }
        }
    }
    for key in manifest.variants.keys() {
        if let Some(parent) = selector_route(key)
            && !has_route(manifest, parent)
        {
            inventory
                .diff
                .push(format!("variants:{key}: unknown route {parent}"));
        }
    }
    for (caller, routes) in &manifest.web_queries {
        check_routes(&mut inventory.diff, manifest, caller, routes);
    }
    for (caller, selectors) in &manifest.web_selectors {
        if let Some(routes) = manifest.web_queries.get(caller) {
            check_selectors(&mut inventory.diff, manifest, caller, routes, selectors);
        } else {
            inventory
                .diff
                .push(format!("{caller}: Web selectors have no query"));
        }
    }
    for (caller, row) in &manifest.osc {
        if let Some(reason) = &row.exclusion {
            if reason.trim().is_empty()
                || !row.routes.is_empty()
                || !row.selectors.is_empty()
                || row.excluded_variants.is_some()
            {
                inventory
                    .diff
                    .push(format!("{caller}: invalid or ambiguous osc exclusion"));
            }
            excluded.insert(format!("osc:{caller}"), reason.as_str());
        } else {
            check_routes(&mut inventory.diff, manifest, caller, &row.routes);
            if !row.selectors.is_empty() {
                check_selectors(
                    &mut inventory.diff,
                    manifest,
                    caller,
                    &row.routes,
                    &row.selectors,
                );
            }
            if let Some(reason) = &row.excluded_variants {
                let mapped_exclusion = row.routes.iter().any(|route| {
                    manifest
                        .api
                        .get(route)
                        .is_some_and(|item| item.exclusion.is_some())
                }) || row.selectors.iter().any(|selector| {
                    manifest
                        .variants
                        .get(selector)
                        .is_some_and(|item| item.exclusion.is_some())
                });
                if reason.trim().is_empty() || !mapped_exclusion {
                    inventory.diff.push(format!(
                        "{caller}: osc variant rationale has no matching exclusion"
                    ));
                }
                excluded.insert(format!("osc_excluded_variants:{caller}"), reason.as_str());
            }
        }
    }

    let mut dispatch = BTreeMap::new();
    check_dispatch(&mut inventory.diff, &mut dispatch, reads, true);
    check_dispatch(&mut inventory.diff, &mut dispatch, writes, false);
    let mut missing_cases: BTreeSet<_> = coverage.actions.keys().map(String::as_str).collect();
    for (tool, actions) in &inventory.tools {
        for (action, &(effect, _)) in actions {
            let id = format!("{tool}.{action}");
            if !missing_cases.remove(id.as_str()) {
                inventory
                    .diff
                    .push(format!("{id}: missing required coverage cases"));
            }
            match dispatch.remove(&(tool.as_str(), action.as_str())) {
                None => inventory.diff.push(format!("{id}: missing dispatch row")),
                Some(kind) if kind != effect => {
                    inventory.diff.push(format!(
                        "{id}: dispatch effect {kind:?} disagrees with {effect:?}"
                    ));
                }
                Some(_) => {}
            }
        }
    }
    for (tool, action) in dispatch.into_keys() {
        inventory.diff.push(format!(
            "{tool}.{action}: dispatch row has no exposed operation"
        ));
    }
    for id in missing_cases {
        inventory.diff.push(format!("{id}: stale action coverage"));
    }
    let mut ids = BTreeSet::new();
    for (action, cases) in &coverage.actions {
        for (polarity, id) in [("positive", &cases.positive), ("negative", &cases.negative)] {
            if id.is_empty()
                || !id
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
                || !ids.insert(id)
            {
                inventory.diff.push(format!(
                    "{action}: invalid or duplicate {polarity} case ID {id:?}"
                ));
            }
        }
    }
    check_exclusions(&mut inventory.diff, &excluded, &coverage.exclusions);
    Ok(inventory)
}

fn collect_action(inventory: &mut Inventory, row: &Operation, route: &str) -> Result<()> {
    ensure!(
        row.availability.as_deref() == Some("exposed"),
        "unclassified or unsupported availability {:?}",
        row.availability
    );
    let tool = row.tool.as_deref().context("missing tool")?;
    let action = row.action.as_deref().context("missing action")?;
    let effect = row.effect.context("missing effect")?;
    let permission = row
        .permission
        .as_deref()
        .filter(|value| !value.trim().is_empty())
        .context("missing permission")?;
    ensure!(
        identifier(tool) && identifier(action),
        "invalid tool or action ID"
    );
    let expected_tool = match effect {
        Effect::Read => tool.starts_with("obsr_") && tool.ends_with("_read"),
        Effect::Write => tool.starts_with("obsr_") && tool.ends_with("_write"),
        Effect::Evaluate => tool == "obsr_build_evaluate",
    };
    ensure!(
        expected_tool,
        "tool {tool} conflicts with {effect:?} effect"
    );
    ensure!(
        row.audiences
            .as_deref()
            .is_some_and(|audiences| audiences == effect.audiences()),
        "audiences {:?} disagree with {effect:?} effect",
        row.audiences
    );
    let (method, _) = route.split_once(' ').context("missing route method")?;
    if effect == Effect::Read {
        ensure!(
            matches!(
                row.adapter_method.as_deref().unwrap_or(method),
                "GET" | "HEAD"
            ),
            "read operation has no GET/HEAD route or adapter",
        );
    }
    if effect == Effect::Evaluate {
        ensure!(method == "POST", "evaluate operation requires POST");
    }
    let gate = match permission {
        "instance_admin_dev_grant_and_source_readiness" => Gate::DevAdmin,
        "instance_admin" => Gate::Admin,
        _ => Gate::Authenticated,
    };
    let Some(actions) = inventory.tools.get_mut(tool) else {
        inventory.tools.insert(
            tool.into(),
            BTreeMap::from([(action.into(), (effect, gate))]),
        );
        return Ok(());
    };
    if let Some((found, current_gate)) = actions.get_mut(action) {
        ensure!(
            *found == effect,
            "aliases for {tool}.{action} disagree on effect"
        );
        *current_gate = (*current_gate).min(gate);
    } else {
        actions.insert(action.into(), (effect, gate));
    }
    Ok(())
}

fn identifier(value: &str) -> bool {
    value.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

fn has_route(manifest: &Manifest, route: &str) -> bool {
    manifest.api.contains_key(route) || manifest.openapi.contains_key(route)
}

fn selector_route(selector: &str) -> Option<&str> {
    let (_, rest) = selector.split_once(' ')?;
    let (route, _) = rest.split_once(' ')?;
    Some(&selector[..selector.len() - rest.len() + route.len()])
}

fn check_routes(diff: &mut Vec<String>, manifest: &Manifest, caller: &str, routes: &[String]) {
    if routes.is_empty() {
        diff.push(format!("{caller}: missing route mappings"));
    }
    let mut seen = BTreeSet::new();
    for route in routes {
        if !seen.insert(route) || !has_route(manifest, route) {
            diff.push(format!("{caller}: unknown or duplicate route {route}"));
        }
    }
}

fn check_selectors(
    diff: &mut Vec<String>,
    manifest: &Manifest,
    caller: &str,
    routes: &[String],
    selectors: &[String],
) {
    if selectors.is_empty() {
        diff.push(format!("{caller}: missing selector mappings"));
    }
    let mut seen = BTreeSet::new();
    for selector in selectors {
        if !seen.insert(selector) || !manifest.variants.contains_key(selector) {
            diff.push(format!(
                "{caller}: unknown or duplicate selector {selector}"
            ));
        }
        if !selector_route(selector)
            .is_some_and(|route| routes.iter().any(|candidate| candidate == route))
        {
            diff.push(format!(
                "{caller}: selector {selector} has no matching route mapping"
            ));
        }
    }
}

fn check_dispatch<'a>(
    diff: &mut Vec<String>,
    dispatch: &mut BTreeMap<(&'a str, &'a str), Effect>,
    tsv: &'a str,
    read: bool,
) {
    let file = if read { "reads.tsv" } else { "writes.tsv" };
    for (index, line) in tsv.lines().enumerate() {
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.split('\t');
        let columns = std::array::from_fn(|_| fields.next());
        let effect = match (read, columns) {
            (
                true,
                [
                    Some(tool),
                    Some(action),
                    Some("page" | "download" | "dynamic" | "native"),
                    Some(target),
                    Some(_),
                    None,
                    None,
                    None,
                ],
            ) if !target.is_empty() => Some((tool, action, Effect::Read)),
            (
                false,
                [
                    Some(tool),
                    Some(action),
                    Some(kind),
                    Some(_),
                    Some(_),
                    Some(_),
                    Some(target),
                    Some(_),
                ],
            ) if !target.is_empty() && fields.next().is_none() => match kind {
                "create" | "replace" | "delete" | "command" | "upload" => {
                    Some((tool, action, Effect::Write))
                }
                "evaluate" => Some((tool, action, Effect::Evaluate)),
                _ => None,
            },
            _ => None,
        };
        if let Some((tool, action, effect)) = effect {
            if dispatch.insert((tool, action), effect).is_some() {
                diff.push(format!(
                    "{file}:{}: duplicate dispatch action {tool}.{action}",
                    index + 1
                ));
            }
        } else {
            diff.push(format!("{file}:{}: invalid dispatch row", index + 1));
        }
    }
}

fn check_exclusions(
    diff: &mut Vec<String>,
    expected: &BTreeMap<String, &str>,
    groups: &[Exclusion],
) {
    let mut covered = BTreeSet::new();
    for group in groups {
        if group.reason.trim().is_empty()
            || expected.get(&group.reference) != Some(&group.reason.as_str())
            || !group.entries.contains(&group.reference)
        {
            diff.push(format!(
                "{:?}: missing or stale exclusion rationale/ref",
                group.reference
            ));
        }
        for id in &group.entries {
            if !covered.insert(id) || expected.get(id) != Some(&group.reason.as_str()) {
                diff.push(format!("{id}: duplicate or stale exclusion coverage"));
            }
        }
    }
    for id in expected.keys() {
        if !covered.contains(id) {
            diff.push(format!("{id}: missing exclusion coverage"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    const READS: &str = "obsr_instance_read\tabout\tpage\t/about\t\n";
    const COVERAGE_DATA: &str = r#"
        [[exclusions]]
        reason = "Browser session only."
        ref = "openapi:GET /ui-api/v1/session"
        entries = ["openapi:GET /ui-api/v1/session"]

        [actions]
        "obsr_instance_read.about" = { positive = "about-equivalence", negative = "about-invalid-parameters" }
    "#;

    fn contract() -> Value {
        json!({
            "version": 1,
            "rfc": "RFC-0007 v2",
            "api": {
                "GET /about": {
                    "availability": "exposed", "tool": "obsr_instance_read",
                    "action": "about", "effect": "read", "audiences": ["ro", "rw"],
                    "permission": "authenticated_principal"
                }
            },
            "openapi": { "GET /ui-api/v1/session": { "exclusion": "Browser session only." } },
            "variants": {},
            "diagnostics": {},
            "mcp_native": {},
            "web_queries": { "web.ts": ["GET /ui-api/v1/session"] },
            "web_selectors": {},
            "osc": { "about": { "routes": ["GET /about"] } }
        })
    }

    fn fixture(
        root: &Path,
        manifest: &Value,
        coverage: &str,
        reads: &str,
        writes: &str,
    ) -> Result<()> {
        let contract = root.join(CONTRACT);
        let coverage_file = root.join(COVERAGE);
        fs::create_dir_all(&contract)?;
        fs::create_dir_all(
            coverage_file
                .parent()
                .context("missing coverage directory")?,
        )?;
        fs::write(
            contract.join("operations.json"),
            serde_json::to_vec(manifest)?,
        )?;
        fs::write(contract.join("reads.tsv"), reads)?;
        fs::write(contract.join("writes.tsv"), writes)?;
        fs::write(coverage_file, coverage)?;
        Ok(())
    }

    #[test]
    fn inventory_reports_action_additions_and_removals() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let root = directory.path();
        let report = root.join("nested/inventory-diff.json");
        let mut manifest = contract();
        fixture(root, &manifest, COVERAGE_DATA, READS, "")?;
        run(root, &report)?;
        assert_eq!(fs::read_to_string(&report)?, "[]\n");

        manifest["api"]["GET /about"]["action"] = json!("version");
        fixture(root, &manifest, COVERAGE_DATA, READS, "")?;
        assert!(run(root, &report).is_err());
        let diff: Vec<String> = serde_json::from_slice(&fs::read(report)?)?;
        assert!(
            diff.iter()
                .any(|line| line == "obsr_instance_read.version: missing required coverage cases")
        );
        assert!(
            diff.iter()
                .any(|line| line == "obsr_instance_read.about: stale action coverage")
        );
        assert!(
            diff.iter()
                .any(|line| line
                    == "obsr_instance_read.about: dispatch row has no exposed operation")
        );
        Ok(())
    }

    #[test]
    fn inventory_rejects_adapter_required_even_if_covered() -> Result<()> {
        let mut input = contract();
        input["api"]["GET /about"]["availability"] = json!("adapter_required");
        let inventory = reconcile(
            &serde_json::from_value(input)?,
            &toml::from_str(COVERAGE_DATA)?,
            READS,
            "",
        )?;
        assert!(
            inventory
                .diff
                .iter()
                .any(|line| line.contains("unsupported availability Some(\"adapter_required\")"))
        );
        Ok(())
    }

    #[test]
    fn inventory_rejects_stale_links_and_blank_rationale() -> Result<()> {
        let mut input = contract();
        input["openapi"]["GET /ui-api/v1/session"]["exclusion"] = json!(" ");
        input["web_queries"]["web.ts"] = json!(["GET /stale"]);
        input["osc"]["about"]["selectors"] = json!(["GET /about view=missing"]);
        let cases = COVERAGE_DATA.replace("GET /ui-api/v1/session\"", "GET /ui-api/v1/stale\"");
        let inventory = reconcile(
            &serde_json::from_value(input)?,
            &toml::from_str(&cases)?,
            READS,
            "",
        )?;
        for reason in [
            "invalid or ambiguous exclusion",
            "missing or stale exclusion rationale/ref",
            "missing exclusion coverage",
            "unknown or duplicate selector GET /about view=missing",
            "unknown or duplicate route GET /stale",
        ] {
            assert!(
                inventory.diff.iter().any(|line| line.contains(reason)),
                "{reason}: {:?}",
                inventory.diff
            );
        }
        Ok(())
    }

    #[test]
    fn inventory_checks_audiences_and_cross_checks_dispatch_effect() -> Result<()> {
        let mut input = contract();
        input["openapi"]["GET /ui-api/v1/about"] = input["api"]["GET /about"].clone();
        input["openapi"]["GET /ui-api/v1/about"]["audiences"] = json!(["rw"]);
        let wrong_table = "obsr_instance_read\tabout\treplace\tnone\tnone\tjson\t/about\t-\n";
        let inventory = reconcile(
            &serde_json::from_value(input)?,
            &toml::from_str(COVERAGE_DATA)?,
            "",
            wrong_table,
        )?;
        assert!(
            inventory
                .diff
                .iter()
                .any(|line| line.contains("audiences Some([\"rw\"]) disagree with Read effect"))
        );
        assert!(
            inventory
                .diff
                .iter()
                .any(|line| line.contains("dispatch effect Write disagrees with Read"))
        );
        Ok(())
    }

    #[test]
    fn inventory_rejects_duplicate_manifest_entries() {
        let manifest = r#"{"api":{"GET /about":{},"GET /about":{"exclusion":"duplicate"}}}"#;
        match serde_json::from_str::<Manifest>(manifest) {
            Err(error) => assert!(error.to_string().contains("duplicate manifest key")),
            Ok(_) => panic!("duplicate route accepted"),
        }
    }
}
