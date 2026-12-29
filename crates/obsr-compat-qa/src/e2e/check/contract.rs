use std::{collections::BTreeSet, path::Path};

use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{Matrix, read_json};

const VECTORS: &str = include_str!("../../../e2e/check/contract/rules.txt");
const PROJECT: &str = "/ui-api/v1/projects/{project}";
const KINDS: [&str; 5] = ["build", "publish", "useforbuild", "debuginfo", "check"];

#[derive(Deserialize, PartialEq, Debug)]
struct Reply {
    status: u16,
    etag: Option<String>,
    content_type: Option<String>,
    body: String,
}

impl Reply {
    fn ok(&self) -> Result<()> {
        ensure!(self.status == 200, "expected HTTP 200, got {}", self.status);
        Ok(())
    }

    fn tag(&self) -> Result<&str> {
        let tag = self.etag.as_deref().context("missing ETag")?;
        ensure!(
            tag.strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .is_some_and(|s| !s.is_empty() && !s.contains('"')),
            "not a strong ETag"
        );
        Ok(tag)
    }

    fn json(&self) -> Result<Value> {
        serde_json::from_str(&self.body).context("invalid response JSON")
    }

    fn problem(&self, status: u16, code: Option<&str>) -> Result<()> {
        ensure!(
            self.status == status,
            "expected HTTP {status}, got {}",
            self.status
        );
        ensure!(
            self.content_type.as_deref() == Some("application/problem+json"),
            "expected problem+json"
        );
        let body = self.json()?;
        ensure!(body["status"] == status, "incorrect problem status");
        if let Some(code) = code {
            ensure!(body["code"] == code, "expected problem code {code}");
        }
        Ok(())
    }
}

#[derive(Deserialize, PartialEq, Debug)]
struct Snapshot {
    xml: Reply,
    flags: Reply,
    pg: Vec<Value>,
}

impl Snapshot {
    fn verify(&self, root: &str, expected: &Value) -> Result<()> {
        self.xml.ok()?;
        self.flags.ok()?;
        ensure!(
            self.xml.tag()? == self.flags.tag()?,
            "XML/JSON ETags differ"
        );
        ensure!(
            self.flags.json()? == json!({"flags": expected}),
            "unexpected JSON flags"
        );
        ensure!(
            xml_flags(&self.xml.body, root)? == *expected,
            "unexpected XML flags or order"
        );
        ensure!(
            self.pg.as_slice()
                == expected
                    .as_array()
                    .context("expected flags array")?
                    .as_slice(),
            "unexpected stored flags or order"
        );
        Ok(())
    }
}

fn xml_flags(body: &str, root: &str) -> Result<Value> {
    let doc = roxmltree::Document::parse(body)?;
    let element = doc.root_element();
    ensure!(element.has_tag_name(root), "unexpected metadata XML root");
    let mut seen = BTreeSet::new();
    let mut flags = Vec::new();
    for node in element.children().filter(roxmltree::Node::is_element) {
        let name = node.tag_name().name();
        if root != "check" && !KINDS.contains(&name) {
            continue;
        }
        let kind = if root == "check" { root } else { name };
        let rules = if root == "check" {
            vec![node]
        } else {
            ensure!(seen.insert(name), "duplicate XML flag section {name}");
            node.children()
                .filter(roxmltree::Node::is_element)
                .collect()
        };
        for rule in rules {
            let state = rule.tag_name().name();
            ensure!(
                matches!(state, "enable" | "disable"),
                "unexpected XML rule {state}"
            );
            ensure!(
                rule.attributes()
                    .all(|attr| matches!(attr.name(), "repository" | "arch"))
                    && !rule.children().any(|child| child.is_element()),
                "unexpected XML rule attributes or children"
            );
            flags.push(json!({"kind":kind,"state":state,
                "repository":rule.attribute("repository"),"arch":rule.attribute("arch")}));
        }
    }
    Ok(Value::Array(flags))
}

fn rule(code: &str) -> Result<(&'static str, Option<&'static str>, Option<&'static str>)> {
    let state = match code.as_bytes().first() {
        Some(b'e') => "enable",
        Some(b'd') => "disable",
        _ => bail!("bad fixture rule {code}"),
    };
    let (repository, arch) = match code.as_bytes().get(1..) {
        Some(b"g") => (None, None),
        Some(b"r") => (Some("zeta"), None),
        Some(b"a") => (None, Some("x86_64")),
        Some(b"t") => (Some("zeta"), Some("x86_64")),
        _ => bail!("bad fixture scope {code}"),
    };
    Ok((state, repository, arch))
}

fn flags(codes: &str) -> Result<Value> {
    if codes == "-" {
        return Ok(json!([]));
    }
    codes
        .split(',')
        .map(|code| {
            let (state, repository, arch) = rule(code)?;
            Ok(json!({"kind":"check","state":state,"repository":repository,"arch":arch}))
        })
        .collect::<Result<Vec<_>>>()
        .map(Value::Array)
}

fn resolve_fixture(code: &str) -> Result<Value> {
    let source = match code.as_bytes().first() {
        Some(b'p') => "project",
        Some(b'k') => "package",
        Some(b'n') => "default",
        _ => bail!("bad fixture source {code}"),
    };
    let (state, repository, arch) = rule(&code[1..])?;
    Ok(json!({"state":state,"source":source,"repository":repository,"arch":arch}))
}

#[derive(Deserialize)]
struct Command {
    status: i32,
    stdout: String,
}

impl Command {
    fn success(&self) -> Result<()> {
        ensure!(self.status == 0, "command exited with {}", self.status);
        Ok(())
    }
}

fn osc_effective(command: &Command, expected: &Value) -> Result<()> {
    command.success()?;
    let scope = match (expected["repository"].as_str(), expected["arch"].as_str()) {
        (Some(repo), Some(arch)) => format!("repo={repo} arch={arch}"),
        (Some(repo), None) => format!("repo={repo}"),
        (None, Some(arch)) => format!("arch={arch}"),
        (None, None) => "global".to_owned(),
    };
    let expected = format!(
        "effective: {} ({}, {scope})",
        expected["state"].as_str().context("fixture state")?,
        expected["source"].as_str().context("fixture source")?
    );
    let mut reported = command
        .stdout
        .lines()
        .filter(|line| line.starts_with("effective:"));
    ensure!(
        reported.next() == Some(expected.as_str()) && reported.next().is_none(),
        "unexpected osc resolution, expected {expected}"
    );
    Ok(())
}

#[derive(Deserialize)]
struct Vector {
    id: String,
    project: Snapshot,
    package: Snapshot,
    baseline: Reply,
    osc: Command,
}

fn baseline(response: &Reply) -> Result<Value> {
    response.ok()?;
    let value = response.json()?;
    ensure!(
        value["version"]
            .as_str()
            .is_some_and(|version| !version.is_empty()),
        "missing project baseline version"
    );
    Ok(value)
}

fn verify_vector(observation: &Vector, fixture: &[&str; 6]) -> Result<()> {
    let [id, target, project, package, inherited, effective] = *fixture;
    ensure!(observation.id == id, "wrong rule vector: expected {id}");
    observation.project.verify("project", &flags(project)?)?;
    observation.package.verify("package", &flags(package)?)?;
    let value = baseline(&observation.baseline)?;
    let targets = value["targets"].as_array().context("baseline targets")?;
    let target_order: Vec<_> = targets
        .iter()
        .map(|t| (t["repository"].as_str(), t["arch"].as_str()))
        .collect();
    ensure!(
        target_order
            == [
                (Some("zeta"), Some("x86_64")),
                (Some("alpha"), Some("aarch64"))
            ],
        "baseline lost or reordered declared targets"
    );
    let index = usize::from(target == "a/y");
    ensure!(
        targets[index]["check"] == resolve_fixture(inherited)?,
        "incorrect project provenance"
    );
    if id.starts_with("maintenance-") {
        let config = json!({"state":"enable","source":"config","repository":null,"arch":null});
        ensure!(
            targets[index]["debuginfo"] == config,
            "maintenance control did not read the effective prjconf"
        );
        let xml = roxmltree::Document::parse(&observation.project.xml.body)?;
        ensure!(
            xml.root_element().attribute("kind") == Some("maintenance"),
            "not a maintenance project"
        );
    }
    osc_effective(&observation.osc, &resolve_fixture(effective)?)
}

#[derive(Deserialize)]
struct Rejection {
    response: Reply,
    after: Snapshot,
}

#[derive(Deserialize)]
struct Edit {
    scope: String,
    initial: Snapshot,
    roles_write: Reply,
    stale: Rejection,
    roles_after: Snapshot,
    flags_write: Reply,
    current: Snapshot,
    roles_read: Reply,
    stale_roles: Reply,
    invalid_xml: Rejection,
    reverse_duplicate_xml: Rejection,
    invalid_json: Rejection,
    unauthorized: Rejection,
    csrf: Rejection,
    legacy: Rejection,
    legacy_unchanged: Reply,
    missing_match: Rejection,
    locked_before: Snapshot,
    locked: Rejection,
    cleared: Snapshot,
    before_unconditioned: Snapshot,
    unconditioned: Snapshot,
    osc_set: Command,
    osc_meta: Command,
    osc_after: Snapshot,
    osc_unset: Command,
    osc_cleared: Snapshot,
}

fn verify_edit(edit: &Edit, scope: &str, maintainer: &str, reader: &str) -> Result<()> {
    ensure!(edit.scope == scope, "expected {scope} edit evidence");
    let build = json!({"kind":"build","state":"disable","repository":"zeta","arch":null});
    let build_only = json!([build]);
    let enabled = flags("dt,ea")?;
    let combined = json!([build, enabled[0], enabled[1]]);
    edit.initial.verify(scope, &build_only)?;
    edit.roles_write.ok()?;
    edit.roles_after.verify(scope, &build_only)?;
    let roles = json!({"users":[{"login":maintainer,"role":"maintainer"},
        {"login":reader,"role":"reader"}],"groups":[]});
    ensure!(
        edit.roles_write.json()? == roles,
        "noncanonical role ordering"
    );
    ensure!(
        edit.initial.xml.tag()? != edit.roles_after.xml.tag()?
            && edit.roles_after.xml.tag()? == edit.roles_write.tag()?,
        "role edit did not advance the shared ETag"
    );
    edit.flags_write.ok()?;
    edit.current.verify(scope, &combined)?;
    edit.roles_read.ok()?;
    ensure!(
        edit.current.xml.tag()? != edit.roles_after.xml.tag()?
            && edit.current.xml.tag()? == edit.flags_write.tag()?
            && edit.current.xml.tag()? == edit.roles_read.tag()?
            && edit.flags_write.json()? == edit.current.flags.json()?
            && edit.roles_read.json()? == roles,
        "flags write lost a role or failed to update its tag"
    );
    let xml = roxmltree::Document::parse(&edit.current.xml.body)?;
    let bindings: Vec<_> = xml
        .root_element()
        .children()
        .filter(|node| node.has_tag_name("person"))
        .map(|node| (node.attribute("userid"), node.attribute("role")))
        .collect();
    ensure!(
        bindings
            == [
                (Some(maintainer), Some("maintainer")),
                (Some(reader), Some("reader"))
            ],
        "XML role preservation/order differs"
    );

    edit.stale_roles.problem(412, Some("precondition_failed"))?;
    edit.legacy_unchanged.ok()?;
    ensure!(
        edit.legacy_unchanged.tag()? == edit.current.xml.tag()?
            && edit.legacy_unchanged.json()? == edit.current.flags.json()?,
        "legacy no-op changed document"
    );
    let denied = match scope {
        "project" => "change_project_no_permission",
        "package" => "update_project_not_authorized",
        _ => bail!("unexpected edit scope {scope}"),
    };
    for (rejection, unchanged, status, code) in [
        (
            &edit.stale,
            &edit.roles_after,
            412,
            Some("precondition_failed"),
        ),
        (&edit.invalid_json, &edit.current, 400, None),
        (&edit.unauthorized, &edit.current, 403, Some(denied)),
        (&edit.csrf, &edit.current, 403, Some("csrf_failed")),
        (
            &edit.legacy,
            &edit.current,
            409,
            Some("flag_schema_outdated"),
        ),
        (
            &edit.missing_match,
            &edit.current,
            428,
            Some("precondition_required"),
        ),
        (&edit.locked, &edit.locked_before, 403, Some(denied)),
    ] {
        rejection.response.problem(status, code)?;
        if status == 412 {
            ensure!(
                rejection.response.tag()? == unchanged.xml.tag()?,
                "wrong stale ETag"
            );
        }
        ensure!(
            &rejection.after == unchanged,
            "HTTP {status} rejection modified metadata"
        );
    }
    for invalid in [&edit.invalid_xml, &edit.reverse_duplicate_xml] {
        ensure!(
            invalid.response.status == 400 && invalid.after == edit.current,
            "conflicting XML scopes were accepted or not rejected atomically"
        );
        let problem = roxmltree::Document::parse(&invalid.response.body)?;
        ensure!(
            problem.root_element().has_tag_name("status")
                && problem.root_element().attribute("code") == Some("validation_failed"),
            "XML duplicate was not rejected as invalid metadata"
        );
    }
    edit.locked_before.verify(scope, &combined)?;
    let xml = roxmltree::Document::parse(&edit.locked_before.xml.body)?;
    ensure!(
        xml.root_element()
            .children()
            .any(|node| node.has_tag_name("lock")
                && node.children().any(|child| child.has_tag_name("enable"))),
        "not locked"
    );
    edit.cleared.verify(scope, &build_only)?;
    edit.osc_set.success()?;
    edit.osc_meta.success()?;
    let set = flags("dt")?;
    let cli_flags = json!([build, set[0]]);
    edit.osc_after.verify(scope, &cli_flags)?;
    ensure!(
        xml_flags(&edit.osc_meta.stdout, scope)? == cli_flags,
        "osc meta failed to read the check rule"
    );
    edit.osc_unset.success()?;
    edit.osc_cleared.verify(scope, &build_only)?;
    edit.before_unconditioned.verify(scope, &combined)?;
    edit.unconditioned.verify(scope, &build_only)?;
    ensure!(
        edit.before_unconditioned.xml.tag()? != edit.unconditioned.xml.tag()?,
        "unconditional XML replacement did not change the tag"
    );
    Ok(())
}

#[derive(Deserialize)]
struct Migration {
    before_xml: Reply,
    after_xml: Reply,
    before_pg: Vec<Value>,
    after_pg: Vec<Value>,
}

#[derive(Deserialize)]
struct Combo {
    names: [String; 2],
    layer: String,
    layer_package: String,
    layer_before: Reply,
    layer_after: Reply,
    origins: [Value; 2],
    before: [Snapshot; 2],
    after_first: [Snapshot; 2],
    after_second: [Snapshot; 2],
    rejected: [Snapshot; 2],
    after_clear: [Snapshot; 2],
    stale: Reply,
    missing: Reply,
}

fn verify_combo(combo: &Combo) -> Result<()> {
    ensure!(
        combo.names[0] != combo.names[1] && combo.names.iter().all(|name| !name.is_empty()),
        "expected two distinct compositions"
    );
    ensure!(
        combo.origins[0] == combo.origins[1]
            && combo.origins[0]
                .as_array()
                .is_some_and(|origin| origin.len() == 3
                    && origin
                        .iter()
                        .all(|item| item.as_str().is_some_and(|s| !s.is_empty()))),
        "compositions do not share the same Layer origin"
    );
    combo.layer_before.ok()?;
    ensure!(
        combo.layer_before.tag()? == combo.layer_after.tag()?
            && combo.layer_before == combo.layer_after,
        "composition rule write changed Layer metadata"
    );
    let layer_xml = roxmltree::Document::parse(&combo.layer_before.body)?;
    ensure!(
        layer_xml.root_element().has_tag_name("package")
            && layer_xml.root_element().attribute("project") == Some(combo.layer.as_str())
            && layer_xml.root_element().attribute("name") == Some(combo.layer_package.as_str())
            && combo.origins[0][0] == combo.layer,
        "Layer metadata witness is not the planned Layer origin"
    );
    let empty = flags("-")?;
    let off = flags("dg")?;
    let on = flags("eg")?;
    for (stage, expected) in [
        (&combo.before, [&empty, &empty]),
        (&combo.after_first, [&off, &empty]),
        (&combo.after_second, [&off, &on]),
        (&combo.after_clear, [&empty, &on]),
    ] {
        for (saved, expected) in stage.iter().zip(expected) {
            saved.verify("check", expected)?;
        }
    }
    ensure!(
        combo.before[1] == combo.after_first[1]
            && combo.after_first[0] == combo.after_second[0]
            && combo.after_second[1] == combo.after_clear[1],
        "composition ETag changed across sibling write"
    );
    ensure!(
        combo.before[0].xml.tag()? != combo.after_first[0].xml.tag()?
            && combo.before[1].xml.tag()? != combo.after_second[1].xml.tag()?,
        "composition ETag did not track its rules"
    );
    combo.stale.problem(412, Some("precondition_failed"))?;
    combo.missing.problem(428, Some("precondition_required"))?;
    ensure!(
        combo.stale.tag()? == combo.after_second[0].xml.tag()?,
        "wrong composition stale tag"
    );
    ensure!(
        combo.rejected == combo.after_second,
        "rejected composition write modified metadata"
    );
    Ok(())
}

#[derive(Deserialize)]
struct BrowserWrite {
    path: String,
    status: u16,
    if_match: String,
    schema: String,
    flags: Value,
}

#[derive(Deserialize)]
struct Browser {
    project: String,
    package: String,
    other_package: String,
    repo: String,
    arch: String,
    horizontal_overflow: bool,
    project_write: BrowserWrite,
    baseline_write: BrowserWrite,
    package_write: BrowserWrite,
    competing_write: BrowserWrite,
    stale_write: BrowserWrite,
    project_final: String,
    stale_draft: String,
    reloaded_final: String,
    switched_final: String,
    unconfirmed_puts: usize,
    baseline_before: Reply,
    baseline_after: Reply,
    package_before: Reply,
    package_after: Reply,
}

fn verify_browser(ui: &Browser) -> Result<()> {
    let before = baseline(&ui.baseline_before)?;
    let after = baseline(&ui.baseline_after)?;
    let check = |value: &Value| -> Result<Value> {
        let target = value["targets"]
            .as_array()
            .context("browser baseline targets")?
            .iter()
            .find(|entry| entry["repository"] == ui.repo && entry["arch"] == ui.arch)
            .context("browser target was missing from baseline")?;
        Ok(target["check"].clone())
    };
    let exact = |state| json!({"kind":"check","state":state,"repository":ui.repo,"arch":ui.arch});
    let inherited =
        |state| json!({"state":state,"source":"project","repository":ui.repo,"arch":ui.arch});
    ensure!(
        before["version"] != after["version"]
            && check(&before)? == inherited("disable")
            && check(&after)? == inherited("enable"),
        "baseline did not track changed project check rule"
    );
    ui.package_before.ok()?;
    ensure!(
        ui.package_before.tag()? == ui.package_after.tag()?
            && ui.package_before == ui.package_after,
        "project-only change modified the package document or ETag"
    );
    ensure!(
        ui.horizontal_overflow && ui.unconfirmed_puts == 0,
        "browser layout or confirmation failed"
    );
    ensure!(
        ui.package != ui.other_package && !ui.other_package.is_empty(),
        "need a distinct sibling package"
    );
    let project_path = format!("/ui-api/v1/projects/{}/flags", ui.project);
    let package_path = format!(
        "/ui-api/v1/projects/{}/packages/{}/flags",
        ui.project, ui.package
    );
    for (write, path, status, expect) in [
        (
            &ui.project_write,
            &project_path,
            200,
            json!([exact("disable")]),
        ),
        (
            &ui.baseline_write,
            &project_path,
            200,
            json!([exact("enable")]),
        ),
        (&ui.package_write, &package_path, 200, flags("dg")?),
        (&ui.competing_write, &package_path, 200, flags("eg")?),
        (&ui.stale_write, &package_path, 412, flags("-")?),
    ] {
        ensure!(
            write.path == *path
                && write.status == status
                && write.schema == "2"
                && write.flags == expect
                && write.if_match.starts_with('"')
                && write.if_match.ends_with('"'),
            "unexpected browser save request for {path}"
        );
    }
    ensure!(
        ui.package_write.if_match == ui.package_before.tag()?
            && ui.competing_write.if_match == ui.stale_write.if_match
            && ui.competing_write.if_match != ui.package_write.if_match
            && ui.project_write.if_match != ui.baseline_write.if_match,
        "browser save used wrong validators"
    );
    ensure!(
        ui.project_final.contains(&format!(
            "Final: Disabled (Project · {} / {})",
            ui.repo, ui.arch
        )) && ui.stale_draft == "inherit"
            && ui.reloaded_final.contains("Final: Enabled (Package · All)")
            && ui.switched_final.contains(&format!(
                "Final: Enabled (Project · {} / {})",
                ui.repo, ui.arch
            )),
        "browser projection, draft, or sibling inheritance differed"
    );
    Ok(())
}

fn verify_openapi(old: &Value, new: &Value) -> Result<()> {
    let enum_path = "/components/schemas/BuildFlag/enum";
    ensure!(
        old.pointer(enum_path) == Some(&json!(&KINDS[..4]))
            && new.pointer(enum_path) == Some(&json!(KINDS)),
        "unexpected flag OpenAPI enum"
    );
    for path in [
        format!("{PROJECT}/flags"),
        format!("{PROJECT}/packages/{{package}}/flags"),
    ] {
        let old = &old["paths"][path.as_str()];
        let new = &new["paths"][path.as_str()];
        for verb in ["get", "put"] {
            ensure!(
                old[verb]["operationId"].is_string()
                    && old[verb]["operationId"] == new[verb]["operationId"],
                "operation ID changed for {path}"
            );
        }
        let params = |doc: &Value| -> Result<bool> {
            Ok(doc["put"]["parameters"]
                .as_array()
                .context("flags PUT parameters")?
                .iter()
                .any(|param| {
                    param["name"] == "X-OBSR-Flags-Schema"
                        && param["in"] == "header"
                        && param["required"] != true
                }))
        };
        ensure!(
            !params(old)? && params(new)?,
            "missing or incompatible schema version negotiation"
        );
        for status in ["409", "412", "428"] {
            ensure!(
                new["put"]["responses"][status]["content"]["application/problem+json"].is_object(),
                "missing OpenAPI error {status}"
            );
        }
        ensure!(
            new["put"]["responses"]["412"]["headers"]["ETag"].is_object(),
            "missing conflict validator"
        );
    }
    ensure!(
        new["paths"][format!("{PROJECT}/flag-baseline")]["get"]["operationId"]
            == "getProjectFlagBaseline"
            && new["paths"][format!("{PROJECT}/yocto/packages/{{package}}/flags")]["put"]["operationId"]
                == "putYoctoPackageFlags"
            && new["components"]["schemas"]["ProjectFlagTarget"]["properties"]["check"]["$ref"]
                == "#/components/schemas/InheritedFlag",
        "missing baseline or composition OpenAPI"
    );
    Ok(())
}

fn verify_catalog(old: &[Value], new: &[Value]) -> Result<()> {
    let names = |tools: &[Value]| -> Result<BTreeSet<String>> {
        let mut names = BTreeSet::new();
        for tool in tools {
            let name = tool["name"].as_str().context("MCP tool name")?;
            ensure!(names.insert(name.to_owned()), "duplicate MCP tool {name}");
            let actions = tool
                .pointer("/inputSchema/properties/action/enum")
                .and_then(Value::as_array)
                .context("MCP tool action enum")?;
            ensure!(
                !actions.is_empty() && actions.iter().all(Value::is_string),
                "invalid MCP action enum"
            );
        }
        Ok(names)
    };
    let old_names = names(old)?;
    ensure!(
        old_names.contains("obsr_project_read") && old_names == names(new)?,
        "MCP inventory was empty or changed"
    );
    for previous in old {
        let same = new
            .iter()
            .find(|current| current["name"] == previous["name"])
            .context("missing MCP tool")?;
        ensure!(
            same["inputSchema"] == previous["inputSchema"],
            "MCP input schema or actions changed for {}",
            previous["name"]
        );
    }
    Ok(())
}

#[derive(Deserialize)]
struct Evidence {
    maintainer: String,
    reader: String,
    vectors: Vec<Vector>,
    edits: [Edit; 2],
    migration: [Migration; 2],
    migration_versions: [Vec<i64>; 2],
    combo: Combo,
    browser: Browser,
    openapi: [Value; 2],
    mcp_ro: [Vec<Value>; 2],
    mcp_rw: [Vec<Value>; 2],
}

pub(super) fn verify(root: &Path, _matrix: &Matrix) -> Result<()> {
    let evidence: Evidence = read_json(root, "contract.json")?;
    let fixtures: Vec<[&str; 6]> = VECTORS
        .lines()
        .filter(|line| !line.starts_with('#') && !line.trim().is_empty())
        .map(|line| {
            line.split_ascii_whitespace()
                .collect::<Vec<_>>()
                .try_into()
                .map_err(|_| anyhow::anyhow!("invalid rule fixture: {line}"))
        })
        .collect::<Result<_>>()?;
    ensure!(
        fixtures.len() == evidence.vectors.len(),
        "missing or extra rule vectors"
    );
    for (observation, fixture) in evidence.vectors.iter().zip(&fixtures) {
        verify_vector(observation, fixture)
            .with_context(|| format!("rule vector {}", fixture[0]))?;
    }
    ensure!(
        evidence.reader != evidence.maintainer
            && !evidence.reader.is_empty()
            && !evidence.maintainer.is_empty(),
        "need distinct actors"
    );
    let version = 20261229000100;
    ensure!(
        !evidence.migration_versions[0].contains(&version)
            && evidence.migration_versions[1].contains(&version)
            && !evidence.migration_versions[0].is_empty()
            && evidence.migration_versions[0]
                .iter()
                .all(|old| evidence.migration_versions[1].contains(old)),
        "did not observe the Check migration applied over the existing schema"
    );
    for ((edit, migration), root) in evidence
        .edits
        .iter()
        .zip(&evidence.migration)
        .zip(["project", "package"])
    {
        verify_edit(edit, root, &evidence.maintainer, &evidence.reader)
            .with_context(|| format!("{root} metadata edits"))?;
        migration.before_xml.ok()?;
        migration.after_xml.ok()?;
        ensure!(
            migration.before_xml.tag()? == migration.after_xml.tag()?
                && migration.before_xml.body == migration.after_xml.body
                && migration.before_pg == migration.after_pg
                && !migration.before_pg.is_empty(),
            "migration changed old {root} XML, ETag, or stored rules"
        );
        ensure!(
            xml_flags(&migration.before_xml.body, root)? == json!(migration.before_pg),
            "migration control does not contain matching existing {root} rules"
        );
    }
    verify_combo(&evidence.combo)?;
    verify_browser(&evidence.browser)?;
    verify_openapi(&evidence.openapi[0], &evidence.openapi[1])?;
    verify_catalog(&evidence.mcp_ro[0], &evidence.mcp_ro[1])?;
    verify_catalog(&evidence.mcp_rw[0], &evidence.mcp_rw[1])?;
    ensure!(
        evidence.mcp_rw[1].len() > evidence.mcp_ro[1].len(),
        "MCP read/write inventory was not exercised"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xml_preserves_rule_scope_order_and_rejects_unknown_attributes() -> Result<()> {
        let xml = r#"<package><check><disable repository="zeta" arch="x86_64"/><enable arch="x86_64"/></check></package>"#;
        assert_eq!(xml_flags(xml, "package")?, flags("dt,ea")?);
        assert_ne!(xml_flags(xml, "package")?, flags("ea,dt")?);
        assert!(xml_flags("<check><enable repo='a'/></check>", "check").is_err());
        Ok(())
    }

    #[test]
    fn wrong_owner_and_duplicate_osc_resolutions_are_rejected() -> Result<()> {
        let mut command = Command {
            status: 0,
            stdout: "effective: disable (project, global)\n".to_owned(),
        };
        let project = resolve_fixture("pdg")?;
        osc_effective(&command, &project)?;
        assert!(osc_effective(&command, &resolve_fixture("kdg")?).is_err());
        command
            .stdout
            .push_str("effective: disable (project, global)\n");
        assert!(osc_effective(&command, &project).is_err());
        Ok(())
    }

    #[test]
    fn catalog_rejects_new_actions_even_when_tool_names_match() {
        let old = json!({"name":"obsr_project_read","inputSchema":{"properties":{"action":{"enum":["get_project"]}}}});
        let new = json!({"name":"obsr_project_read","inputSchema":{"properties":{"action":{"enum":["get_project","set_check"]}}}});
        assert!(verify_catalog(&[old], &[new]).is_err());
    }
}
