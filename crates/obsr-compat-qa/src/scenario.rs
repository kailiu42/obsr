//! Reads and lints scenario suites before issuing requests.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, ensure};
use reqwest::header::{HeaderName, HeaderValue};
use reqwest::{Method, StatusCode};
use serde::Deserialize;

use crate::xml;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Scenario {
    pub(crate) id: String,
    #[serde(default, rename = "description")]
    _description: String,
    #[serde(default, rename = "tags")]
    _tags: Vec<String>,
    pub(crate) steps: Vec<Step>,
    #[serde(default)]
    pub(crate) setup: Vec<Step>,
    #[serde(default)]
    pub(crate) teardown: Vec<Step>,
    #[serde(skip)]
    pub(crate) directory: PathBuf,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Step {
    #[serde(rename = "kind")]
    _kind: StepKind,
    pub(crate) name: String,
    pub(crate) identity: String,
    pub(crate) request: Request,
    #[serde(default)]
    pub(crate) expect: Expect,
    pub(crate) body: Body,
    #[serde(default)]
    pub(crate) capture: BTreeMap<String, String>,
    #[serde(default)]
    pub(crate) headers: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "lowercase")]
enum StepKind {
    Http,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Request {
    pub(crate) method: String,
    pub(crate) path: String,
    pub(crate) body: Option<String>,
    pub(crate) body_file: Option<PathBuf>,
    #[serde(default)]
    pub(crate) headers: BTreeMap<String, String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Expect {
    pub(crate) status: Option<u16>,
    pub(crate) schema: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(from = "BodyConfig")]
pub(crate) enum Body {
    Xml(xml::Options),
    Bytes,
    Text,
    Ignore,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
enum BodyConfig {
    Xml(xml::Options),
    Bytes {},
    Text {},
    Ignore {},
}

impl From<BodyConfig> for Body {
    fn from(config: BodyConfig) -> Self {
        match config {
            BodyConfig::Xml(options) => Self::Xml(options),
            BodyConfig::Bytes {} => Self::Bytes,
            BodyConfig::Text {} => Self::Text,
            BodyConfig::Ignore {} => Self::Ignore,
        }
    }
}

/// Load a named TOML file or directory of scenarios under `root/scenarios`.
pub(crate) fn load(root: &Path, suite: &str) -> Result<Vec<Scenario>> {
    ensure!(valid_id(suite), "invalid suite name {suite:?}");
    let scenarios = scenarios_directory(root)?;
    let named = scenarios.join(suite);
    if named.is_dir()
        || named
            .extension()
            .is_some_and(|extension| extension == "toml")
    {
        load_from(&scenarios, &named)
    } else {
        let mut name = named.into_os_string();
        name.push(".toml");
        load_from(&scenarios, Path::new(&name))
    }
}

/// Load every suite for offline scenario linting.
pub(crate) fn load_all(root: &Path) -> Result<Vec<Scenario>> {
    let scenarios = scenarios_directory(root)?;
    load_from(&scenarios, &scenarios)
}

fn scenarios_directory(root: &Path) -> Result<PathBuf> {
    let directory = root.join("scenarios");
    directory
        .canonicalize()
        .with_context(|| format!("opening scenarios directory {}", directory.display()))
}

fn load_from(root: &Path, entry: &Path) -> Result<Vec<Scenario>> {
    let entry = entry
        .canonicalize()
        .with_context(|| format!("opening scenario suite {}", entry.display()))?;
    ensure!(
        entry.starts_with(root),
        "suite is outside the scenarios directory"
    );
    let mut paths = Vec::new();
    if entry.is_dir() {
        collect_scenarios(&entry, &mut paths)?;
    } else {
        ensure!(entry.is_file(), "scenario suite is not a regular file");
        paths.push(entry);
    }
    paths.sort_unstable();
    ensure!(!paths.is_empty(), "suite contains no scenario files");

    let mut scenarios = Vec::with_capacity(paths.len());
    for path in paths {
        let scenario =
            read_scenario(&path).with_context(|| format!("loading scenario {}", path.display()))?;
        scenarios.push(scenario);
    }
    scenarios.sort_unstable_by(|left, right| left.id.cmp(&right.id));
    for pair in scenarios.windows(2) {
        ensure!(
            pair[0].id != pair[1].id,
            "duplicate scenario ID {:?}",
            pair[0].id
        );
    }
    Ok(scenarios)
}

fn collect_scenarios(directory: &Path, paths: &mut Vec<PathBuf>) -> Result<()> {
    for entry in directory.read_dir()? {
        let entry = entry?;
        let kind = entry.file_type()?;
        let path = entry.path();
        if kind.is_dir() {
            collect_scenarios(&path, paths)?;
        } else if kind.is_file()
            && path
                .extension()
                .is_some_and(|extension| extension == "toml")
        {
            paths.push(path);
        }
    }
    Ok(())
}

fn read_scenario(path: &Path) -> Result<Scenario> {
    let source = fs::read_to_string(path)?;
    let mut scenario: Scenario = toml::from_str(&source)?;
    ensure!(
        valid_id(&scenario.id),
        "invalid scenario ID {:?}",
        scenario.id
    );
    ensure!(
        !scenario.steps.is_empty(),
        "scenario must contain at least one step"
    );
    let directory = path.parent().context("scenario path has no directory")?;
    let mut names = BTreeSet::new();
    for step in scenario
        .setup
        .iter_mut()
        .chain(&mut scenario.steps)
        .chain(&mut scenario.teardown)
    {
        ensure!(
            valid_component(&step.name),
            "invalid step name {:?}",
            step.name
        );
        validate_step(step, directory)
            .with_context(|| format!("validating step {:?}", step.name))?;
        ensure!(
            names.insert(step.name.as_str()),
            "duplicate step name {:?}",
            step.name
        );
    }
    scenario.directory = directory.to_owned();
    Ok(scenario)
}

fn validate_step(step: &mut Step, directory: &Path) -> Result<()> {
    ensure!(valid_component(&step.identity), "invalid identity name");
    let method: Method = step.request.method.parse().context("invalid HTTP method")?;
    ensure!(
        method != Method::CONNECT && method != Method::TRACE,
        "CONNECT and TRACE requests are not supported"
    );
    let request = &step.request;
    validate_request_path(&request.path)?;
    lint_template(&request.path)?;
    ensure!(
        !(request.body.is_some() && request.body_file.is_some()),
        "request cannot set both body and body_file"
    );
    if let Some(body) = &request.body {
        lint_template(body)?;
    }
    if let Some(file) = &request.body_file {
        resolve_body_file(directory, file)?;
    }
    let mut names = BTreeSet::new();
    for (name, value) in &request.headers {
        let header = request_header(name)?;
        ensure!(
            names.insert(header.as_str().to_owned()),
            "duplicate request header {name}"
        );
        HeaderValue::from_str(value).with_context(|| format!("invalid request header {name}"))?;
        lint_template(value)?;
    }

    if let Some(status) = step.expect.status {
        StatusCode::from_u16(status).context("invalid expected HTTP status")?;
    }
    for (variable, selector) in &step.capture {
        ensure!(
            valid_component(variable),
            "invalid capture variable {variable:?}"
        );
        xml::validate_selector(selector)
            .with_context(|| format!("invalid selector for capture {variable:?}"))?;
    }
    if let Body::Xml(options) = &step.body {
        options.validate()?;
    }
    names.clear();
    for name in &mut step.headers {
        let header = comparable_header(name)?;
        name.make_ascii_lowercase();
        ensure!(
            names.insert(header.as_str().to_owned()),
            "duplicate comparison header {name}"
        );
    }
    Ok(())
}

pub(crate) fn valid_component(value: &str) -> bool {
    let mut bytes = value.bytes();
    bytes
        .next()
        .is_some_and(|byte| byte.is_ascii_alphanumeric())
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
}

fn valid_id(value: &str) -> bool {
    value.split('/').all(valid_component)
}

/// Only origin-relative paths may be sent, both before and after rendering.
pub(crate) fn validate_request_path(value: &str) -> Result<()> {
    ensure!(
        value.starts_with('/')
            && !value.starts_with("//")
            && !value.bytes().any(|byte| {
                byte.is_ascii_control() || byte == b' ' || matches!(byte, b'\\' | b'#')
            }),
        "request path must be origin-relative and contain no fragment or whitespace"
    );
    Ok(())
}

pub(crate) fn request_header(name: &str) -> Result<HeaderName> {
    let header = comparable_header(name)?;
    ensure!(
        !matches!(
            header.as_str(),
            "host"
                | "content-length"
                | "transfer-encoding"
                | "connection"
                | "upgrade"
                | "te"
                | "trailer"
        ),
        "request cannot set routing or framing header {name}"
    );
    Ok(header)
}

pub(crate) fn comparable_header(name: &str) -> Result<HeaderName> {
    let header = HeaderName::from_bytes(name.as_bytes()).context("invalid HTTP header name")?;
    ensure!(
        !matches!(
            header.as_str(),
            "authorization"
                | "proxy-authorization"
                | "authentication-info"
                | "proxy-authentication-info"
                | "cookie"
                | "cookie2"
                | "set-cookie"
                | "set-cookie2"
        ),
        "authentication and cookie headers cannot be declared"
    );
    Ok(header)
}

pub(crate) fn resolve_body_file(directory: &Path, file: &Path) -> Result<PathBuf> {
    let name = file.to_str().context("body_file must be UTF-8")?;
    ensure!(
        name.split('/')
            .all(|part| { !matches!(part, "" | "." | "..") && !part.contains(['\\', ':']) }),
        "body_file must be a relative path within the scenario directory"
    );
    let path = directory
        .join(file)
        .canonicalize()
        .with_context(|| format!("opening body_file {}", file.display()))?;
    ensure!(
        path.starts_with(directory) && path.is_file(),
        "body_file must be a file within the scenario directory"
    );
    Ok(path)
}

/// Replace `{{variable}}` in a request value with the value captured earlier.
pub(crate) fn render(value: &str, vars: &BTreeMap<String, String>) -> Result<String> {
    let mut output = String::with_capacity(value.len());
    visit_template(value, |literal, variable| {
        output.push_str(literal);
        if let Some(variable) = variable {
            let replacement = vars
                .get(variable)
                .ok_or_else(|| anyhow!("undefined scenario variable {variable:?}"))?;
            output.push_str(replacement);
        }
        Ok(())
    })?;
    Ok(output)
}

fn lint_template(value: &str) -> Result<()> {
    visit_template(value, |_, _| Ok(()))
}

fn visit_template(
    mut value: &str,
    mut visit: impl FnMut(&str, Option<&str>) -> Result<()>,
) -> Result<()> {
    while let Some((literal, rest)) = value.split_once("{{") {
        let (variable, tail) = rest
            .split_once("}}")
            .context("unterminated scenario variable")?;
        ensure!(valid_component(variable), "invalid scenario variable name");
        visit(literal, Some(variable))?;
        value = tail;
    }
    visit(value, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    const XML_SCENARIO: &str = r#"
id = "smoke/about"
description = "Read metadata"
tags = ["smoke", "readonly"]
[[steps]]
kind = "http"
name = "about"
identity = "anonymous"
request = { method = "GET", path = "/about" }
expect = { status = 200, schema = "about.xsd" }
body = { kind = "xml", mask = ["/about/last_deployment"] }
capture = { rev = "/about/@rev" }
headers = ["ETag"]
"#;

    #[test]
    fn discovers_a_nested_suite_and_rejects_duplicate_ids() -> Result<()> {
        let root = tempfile::tempdir()?;
        let suite = root.path().join("scenarios/smoke");
        fs::create_dir_all(&suite)?;
        fs::write(suite.join("about.toml"), XML_SCENARIO)?;
        let scenarios = load(root.path(), "smoke/about")?;
        assert_eq!(scenarios[0].id, "smoke/about");
        assert_eq!(scenarios[0].steps[0].headers, ["etag"]);

        fs::write(suite.join("duplicate.toml"), XML_SCENARIO)?;
        assert!(load_all(root.path()).is_err());
        assert!(load(root.path(), "../smoke").is_err());
        Ok(())
    }

    #[test]
    fn rejects_unknown_config_fields_and_unsafe_headers() -> Result<()> {
        let root = tempfile::tempdir()?;
        let file = root.path().join("scenario.toml");
        for source in [
            XML_SCENARIO.replace("schema =", "schmea ="),
            XML_SCENARIO.replace("mask = [\"/about/last_deployment\"]", "mk = []"),
            XML_SCENARIO.replace(
                "kind = \"xml\", mask = [\"/about/last_deployment\"]",
                "kind = \"bytes\", mask = []",
            ),
            XML_SCENARIO.replace("[\"ETag\"]", "[\"sEt-CoOkIe\"]"),
            XML_SCENARIO.replace(
                "path = \"/about\"",
                "path = \"/about\", headers = { CoOkIe = \"secret\" }",
            ),
            XML_SCENARIO.replace(
                "path = \"/about\"",
                "path = \"/about\", body_file = \"../secret\"",
            ),
            XML_SCENARIO.replace("/about/@rev", "/about[nope]"),
        ] {
            fs::write(&file, &source)?;
            assert!(read_scenario(&file).is_err(), "{source}");
        }
        Ok(())
    }

    #[test]
    fn substitutes_original_placeholders_once_without_reinterpreting_values() -> Result<()> {
        let vars = BTreeMap::from([
            ("rev".into(), "abc".into()),
            ("literal".into(), "{{missing}}".into()),
        ]);
        assert_eq!(
            render("/rev/{{rev}}?last={{rev}}", &vars)?,
            "/rev/abc?last=abc"
        );
        assert_eq!(render("{{literal}}", &vars)?, "{{missing}}");
        assert!(render("{{missing}}", &vars).is_err());
        assert!(render("{{rev", &vars).is_err());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn body_file_cannot_read_through_a_symlink_outside_the_scenario() -> Result<()> {
        let root = tempfile::tempdir()?;
        let directory = root.path().join("scenarios");
        fs::create_dir(&directory)?;
        fs::write(root.path().join("outside"), "secret")?;
        std::os::unix::fs::symlink(root.path().join("outside"), directory.join("body.xml"))?;
        assert!(resolve_body_file(&directory, Path::new("body.xml")).is_err());
        Ok(())
    }
}
