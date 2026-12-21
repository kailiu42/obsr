//! Reads and lints scenario suites before issuing requests.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, ensure};
use reqwest::header::{HeaderName, HeaderValue};
use reqwest::{Method, StatusCode};
use serde::Deserialize;

use crate::{token, xml};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Scenario {
    pub(crate) id: String,
    #[serde(default, rename = "description")]
    _description: String,
    #[serde(default, rename = "tags")]
    _tags: Vec<String>,
    pub pending: Option<Pending>,
    pub unrecorded: Option<String>,
    pub(crate) steps: Vec<Step>,
    #[serde(default)]
    pub(crate) setup: Vec<Step>,
    #[serde(default)]
    pub(crate) teardown: Vec<Step>,
    pub(crate) token_scope: Option<String>,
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
    pub(crate) token: Option<token::Step>,
    #[serde(default)]
    pub(crate) capture: BTreeMap<String, String>,
    #[serde(default)]
    pub(crate) headers: Vec<String>,
    pub pending: Option<Pending>,
    until: Option<Vec<Until>>,
    timeout: Option<u64>,
    interval: Option<u64>,
}

/// Known missing behavior on a non-oracle target.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Pending {
    pub refs: Vec<String>,
    pub reason: String,
    pub(crate) only: Option<crate::report::Status>,
    pub(crate) http: Option<u16>,
}

impl Pending {
    fn validate(&self) -> Result<()> {
        use crate::report::Status;
        if let Some(http) = self.http {
            StatusCode::from_u16(http).context("invalid pending HTTP status")?;
        }
        ensure!(
            !matches!(
                self.only,
                Some(
                    Status::Pass
                        | Status::ExpectedDiff
                        | Status::Pending
                        | Status::ChecksumMismatch
                )
            ),
            "pending.only must be diff, schema-invalid or error"
        );
        ensure!(
            !self.refs.is_empty(),
            "pending must list at least one issue"
        );
        for reference in &self.refs {
            let valid = reference.strip_prefix("OBSR-").is_some_and(|number| {
                matches!(number.as_bytes().first(), Some(b'1'..=b'9'))
                    && number.bytes().all(|byte| byte.is_ascii_digit())
            });
            ensure!(valid, "invalid pending OBSR issue reference {reference:?}");
        }
        ensure!(!self.reason.trim().is_empty(), "pending reason is blank");
        Ok(())
    }
}

/// XML predicate applied to each candidate response.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Until {
    pub(crate) selector: String,
    pub(crate) equals: Option<String>,
    absent: Option<bool>,
    #[serde(default)]
    pub(crate) runner_only: bool,
}

/// Polling budget and the conditions a response must satisfy.
#[derive(Debug)]
pub(crate) struct Poll<'a> {
    pub(crate) until: &'a [Until],
    pub(crate) timeout: Duration,
    pub(crate) interval: Duration,
}

impl Step {
    pub(crate) fn poll(&self) -> Option<Poll<'_>> {
        Some(Poll {
            until: self.until.as_deref()?,
            timeout: Duration::from_secs(self.timeout.unwrap_or(300)),
            interval: Duration::from_secs(self.interval.unwrap_or(2)),
        })
    }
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
    pub(crate) media_type: Option<String>,
    pub(crate) error_code: Option<String>,
    pub(crate) body_md5: Option<String>,
    pub(crate) schema: Option<String>,
    pub(crate) oracle_schema: Option<String>,
    #[serde(default)]
    pub(crate) allow_not_found: bool,
}

#[derive(Debug, Deserialize)]
#[serde(from = "BodyConfig")]
pub(crate) enum Body {
    Xml(xml::Options),
    Cpio,
    Bytes,
    Text,
    Ignore,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
enum BodyConfig {
    Xml(xml::Options),
    Cpio {},
    Bytes {},
    Text {},
    Ignore {},
}

impl From<BodyConfig> for Body {
    fn from(config: BodyConfig) -> Self {
        match config {
            BodyConfig::Xml(options) => Self::Xml(options),
            BodyConfig::Cpio {} => Self::Cpio,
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
    if let Some(pending) = &scenario.pending {
        pending.validate()?;
    }
    if let Some(reason) = &scenario.unrecorded {
        ensure!(!reason.trim().is_empty(), "unrecorded reason is blank");
    }
    let directory = path.parent().context("scenario path has no directory")?;
    let mut names = BTreeSet::new();
    for (step, setup) in scenario.setup.iter_mut().map(|step| (step, true)).chain(
        scenario
            .steps
            .iter_mut()
            .chain(&mut scenario.teardown)
            .map(|step| (step, false)),
    ) {
        ensure!(
            valid_component(&step.name),
            "invalid step name {:?}",
            step.name
        );
        validate_step(step, directory, setup)
            .with_context(|| format!("validating step {:?}", step.name))?;
        ensure!(
            names.insert(step.name.as_str()),
            "duplicate step name {:?}",
            step.name
        );
    }
    token::lint_scenario(&scenario)?;
    scenario.directory = directory.to_owned();
    Ok(scenario)
}

fn validate_step(step: &mut Step, directory: &Path, setup: bool) -> Result<()> {
    ensure!(valid_component(&step.identity), "invalid identity name");
    let method: Method = step.request.method.parse().context("invalid HTTP method")?;
    ensure!(
        method != Method::CONNECT && method != Method::TRACE,
        "CONNECT and TRACE requests are not supported"
    );
    validate_poll(step, &method)?;
    if let Some(pending) = &step.pending {
        pending.validate()?;
    }
    let request = &step.request;
    validate_request_path(&request.path)?;
    token::lint_step(step, &method)?;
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
    if step.expect.allow_not_found {
        ensure!(
            setup && method == Method::DELETE,
            "allow_not_found is only supported for setup DELETE steps"
        );
        ensure!(
            step.expect.status.is_none(),
            "allow_not_found cannot be combined with an explicit status"
        );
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
    ensure!(
        !matches!(step.body, Body::Cpio)
            || (step.expect.schema.is_none() && step.expect.oracle_schema.is_none()),
        "cpio responses cannot be validated against an XML schema"
    );
    if step.token.is_some() {
        // The private HTTP path admits only the status code it checked in memory.
        step.headers.push(token::ERROR_CODE.to_owned());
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

fn validate_poll(step: &Step, method: &Method) -> Result<()> {
    let Some(poll) = step.poll() else {
        ensure!(
            step.timeout.is_none() && step.interval.is_none(),
            "poll timeout and interval require until"
        );
        return Ok(());
    };
    ensure!(
        method == Method::GET || method == Method::HEAD,
        "polling is only supported for GET and HEAD"
    );
    ensure!(
        !poll.until.is_empty(),
        "until must contain at least one condition"
    );
    ensure!(!poll.timeout.is_zero(), "poll timeout must be positive");
    ensure!(!poll.interval.is_zero(), "poll interval must be positive");
    if method == Method::HEAD {
        ensure!(
            matches!(poll.until, [condition] if condition.selector == "/response/@status"
                && !condition.runner_only
                && condition.equals.as_deref().is_some_and(|s| s.parse::<StatusCode>().is_ok())),
            "HEAD polling requires one /response/@status equality"
        );
    }
    for condition in poll.until {
        ensure!(
            !condition.runner_only
                || matches!(
                    (step.request.path.as_str(), condition.selector.as_str()),
                    (
                        "/status/workerstatus",
                        "//partition/daemon[@type='service']/@state"
                            | "//partition/daemon[@type='servicedispatch']/@state"
                    )
                ),
            "runner_only is limited to source-service workerstatus conditions"
        );
        ensure!(
            matches!(
                (condition.absent, &condition.equals),
                (Some(true), None) | (None, Some(_))
            ),
            "until condition must set exactly one of absent = true or equals"
        );
        xml::validate_selector(&condition.selector).context("invalid until selector")?;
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
                | "x-gitlab-token"
                | "x-obs-signature"
                | "x-hub-signature-256"
                | "x-pagure-signature-256"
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
    fn validates_poll_method_conditions_and_timing() -> Result<()> {
        let root = tempfile::tempdir()?;
        let file = root.path().join("scenario.toml");
        let until = r#"until = [{ selector = "//result/@dirty", absent = true }]"#;
        for (method, config, message) in [
            ("POST", until, "only supported for GET and HEAD"),
            ("GET", "timeout = 3", "require until"),
            ("GET", "until = []", "at least one condition"),
            (
                "GET",
                r#"until = [{ selector = "//result/@dirty", absent = false }]"#,
                "exactly one",
            ),
            (
                "GET",
                r#"until = [{ selector = "//result/@dirty", absent = true, equals = "1" }]"#,
                "exactly one",
            ),
            (
                "GET",
                r#"until = [{ selector = "result", equals = "1" }]"#,
                "invalid until selector",
            ),
            ("GET", &format!("{until}\ntimeout = 0"), "positive"),
            ("GET", &format!("{until}\ninterval = 0"), "positive"),
        ] {
            let source = XML_SCENARIO.replace("GET", method);
            fs::write(&file, format!("{source}{config}\n"))?;
            let error = read_scenario(&file).expect_err("invalid polling must fail lint");
            assert!(format!("{error:#}").contains(message), "{error:#}");
        }
        let source = XML_SCENARIO.replace("GET", "HEAD");
        fs::write(
            &file,
            format!("{source}until = [{{ selector = '/response/@status', equals = '200' }}]\n"),
        )?;
        let scenario = read_scenario(&file)?;
        let poll = scenario.steps[0].poll().context("missing polling config")?;
        assert_eq!(poll.timeout, Duration::from_secs(300));
        assert_eq!(poll.interval, Duration::from_secs(2));
        Ok(())
    }

    #[test]
    fn requires_issue_refs_and_nonblank_pending_and_unrecorded_reasons() -> Result<()> {
        let root = tempfile::tempdir()?;
        let file = root.path().join("scenario.toml");
        let scenario_note = r#"pending = { refs = ["OBSR-27"], reason = "missing build API" }"#;
        let step_note = r#"pending = { refs = ["OBSR-124"], reason = "missing import API" }"#;
        let source = XML_SCENARIO.replace(
            "[[steps]]",
            &format!("{scenario_note}\nunrecorded = \"oracle unavailable\"\n[[steps]]"),
        );
        let source = format!("{source}{step_note}\n");
        fs::write(&file, &source)?;
        let scenario = read_scenario(&file)?;
        assert_eq!(
            scenario.pending.context("missing pending")?.refs,
            ["OBSR-27"]
        );
        assert_eq!(
            scenario.steps[0]
                .pending
                .as_ref()
                .context("missing step pending")?
                .refs,
            ["OBSR-124"]
        );
        assert_eq!(scenario.unrecorded.as_deref(), Some("oracle unavailable"));

        for (from, to, message) in [
            (r#"["OBSR-27"]"#, "[]", "at least one issue"),
            (
                "OBSR-124",
                "unknown",
                "invalid pending OBSR issue reference",
            ),
            ("missing import API", " ", "pending reason is blank"),
            ("oracle unavailable", " ", "unrecorded reason is blank"),
        ] {
            fs::write(&file, source.replace(from, to))?;
            let error = read_scenario(&file).expect_err("invalid annotation must fail lint");
            assert!(format!("{error:#}").contains(message), "{error:#}");
        }
        Ok(())
    }

    #[test]
    fn allows_missing_resources_only_for_setup_deletes() -> Result<()> {
        let root = tempfile::tempdir()?;
        let file = root.path().join("scenario.toml");
        let cleanup = r#"
[[setup]]
kind = "http"
name = "reset"
identity = "admin"
request = { method = "DELETE", path = "/source/test" }
expect = { allow_not_found = true }
body = { kind = "ignore" }
"#;
        fs::write(&file, format!("{XML_SCENARIO}{cleanup}"))?;
        assert!(read_scenario(&file)?.setup[0].expect.allow_not_found);
        for cleanup in [
            cleanup.replace("DELETE", "GET"),
            cleanup.replace("[[setup]]", "[[steps]]"),
            cleanup.replace("[[setup]]", "[[teardown]]"),
            cleanup.replace(
                "allow_not_found = true",
                "allow_not_found = true, status = 200",
            ),
        ] {
            fs::write(&file, format!("{XML_SCENARIO}{cleanup}"))?;
            let error = read_scenario(&file).expect_err("invalid allow_not_found must fail lint");
            assert!(
                format!("{error:#}").contains("allow_not_found"),
                "{error:#}"
            );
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
