use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};

use crate::compare;
use crate::http::{Response, Target};
use crate::known::Known;
use crate::recording::{self, Provenance};
use crate::report::{Report, Status, StepReport};
use crate::rewrite::Rewrites;
use crate::scenario::{self, Body, Scenario, Step};
use crate::schema::{Validation, Validator};
use crate::service_tree;
use crate::token;
use crate::xml;

pub(crate) struct Harness<'root> {
    root: &'root Path,
    validator: Validator,
    known: Known,
}

impl<'root> Harness<'root> {
    pub(crate) fn new(root: &'root Path, validator: Validator) -> Result<Self> {
        Ok(Self {
            root,
            validator,
            known: Known::load(root)?,
        })
    }

    pub(crate) async fn record(
        &self,
        target_name: &str,
        suite: &[String],
        out: &Path,
        images: Option<&Path>,
    ) -> Result<Report> {
        let mut target = self.target(target_name)?;
        let provenance = Provenance::new(self.root, target_name, images)?;
        let scenarios = self.scenarios(suite)?;
        let rewrites = target.rewrites();
        let mut report = self.report();
        for scenario in &scenarios {
            let Some(responses) = live(
                &mut report,
                &mut target,
                scenario,
                provenance.upstream.is_some(),
                &self.validator,
            )
            .await
            else {
                continue;
            };
            let start = report.steps.len();
            let canonicals: Vec<_> = scenario
                .steps
                .iter()
                .zip(&responses.steps)
                .map(|(step, response)| {
                    let mut result = StepReport::new(&scenario.id, &step.name);
                    let canonical = checked(&mut result, |result| {
                        self.inspect(result, step, response, provenance.upstream.is_some())?;
                        let normalized = normalize_response(result, step, response, &rewrites)?;
                        if let Some(normalized) = &normalized
                            && compare::masks(result, step, normalized, None)
                            && result.status == Status::Pass
                        {
                            result.status = Status::Diff;
                        }
                        Ok(normalized.map(|xml| xml.canonical))
                    })
                    .flatten();
                    if provenance.upstream.is_none() {
                        report.apply_pending(&mut result, scenario, step, response.status);
                    }
                    report.steps.push(result);
                    canonical
                })
                .collect();
            if report.steps[start..]
                .iter()
                .all(|step| step.status == Status::Pass)
            {
                recording::save(
                    out,
                    scenario,
                    &responses.steps,
                    &canonicals,
                    &provenance,
                    &rewrites,
                )?;
                if provenance.upstream.is_none() && scenario.pending.is_some() {
                    report
                        .warnings
                        .push(format!("{} passed: remove pending", scenario.id));
                }
            }
        }
        report.provenance.push(provenance);
        Ok(report)
    }

    pub(crate) async fn replay(
        &mut self,
        target_name: &str,
        suite: &[String],
        directory: &Path,
    ) -> Result<Report> {
        let stock_kind = target_name == "obsr-stock-kind";
        let mut target = self.target(if stock_kind { "obsr-kind" } else { target_name })?;
        if stock_kind {
            target.enable_stock_kind()?;
            self.known.enable_stock_kind(self.root)?;
        }
        let scenarios = self.scenarios(suite)?;
        let rewrites = target.rewrites();
        let mut report = self.report();
        for scenario in &scenarios {
            let baseline = recording::load(directory, scenario)?;
            let Some(right) = live(
                &mut report,
                &mut target,
                scenario,
                target_name == "upstream",
                &self.validator,
            )
            .await
            else {
                continue;
            };
            let left = Side {
                responses: &baseline.steps,
                tree: &baseline.tree,
                rewrites: &baseline.rewrites,
                oracle: baseline.provenance.upstream.is_some(),
            };
            let right = Side {
                responses: &right.steps,
                tree: &right.tree,
                rewrites: &rewrites,
                oracle: target_name == "upstream",
            };
            self.compare_scenario(&mut report, scenario, left, right);
            if !report.provenance.iter().any(|previous| {
                previous.target == baseline.provenance.target
                    && previous.images == baseline.provenance.images
                    && previous.upstream == baseline.provenance.upstream
                    && previous.harness == baseline.provenance.harness
            }) {
                report.provenance.push(baseline.provenance);
            }
        }
        if target_name != "upstream" {
            report.warnings.extend(self.known.stale(&scenarios));
        }
        Ok(report)
    }

    pub(crate) async fn diff(
        &mut self,
        left_name: &str,
        right_name: &str,
        suite: &[String],
    ) -> Result<Report> {
        let mut left_target = self.target(left_name)?;
        let mut right_target = self.target(right_name)?;
        let scenarios = self.scenarios(suite)?;
        let left_rewrites = left_target.rewrites();
        let right_rewrites = right_target.rewrites();
        let mut report = self.report();
        for scenario in &scenarios {
            let left_start = report.steps.len();
            let left = live(
                &mut report,
                &mut left_target,
                scenario,
                left_name == "upstream",
                &self.validator,
            )
            .await;
            for step in &mut report.steps[left_start..] {
                step.details.insert(0, "left target execution".to_owned());
            }
            let right_start = report.steps.len();
            let right = live(
                &mut report,
                &mut right_target,
                scenario,
                right_name == "upstream",
                &self.validator,
            )
            .await;
            for step in &mut report.steps[right_start..] {
                step.details.insert(0, "right target execution".to_owned());
            }
            let (Some(left), Some(right)) = (left, right) else {
                continue;
            };
            self.compare_scenario(
                &mut report,
                scenario,
                Side {
                    responses: &left.steps,
                    tree: &left.tree,
                    rewrites: &left_rewrites,
                    oracle: left_name == "upstream",
                },
                Side {
                    responses: &right.steps,
                    tree: &right.tree,
                    rewrites: &right_rewrites,
                    oracle: right_name == "upstream",
                },
            );
        }
        if right_name != "upstream" {
            report.warnings.extend(self.known.stale(&scenarios));
        }
        Ok(report)
    }

    pub(crate) fn check_recordings(
        &self,
        suite: &[String],
        directory: &Path,
        explicit: bool,
    ) -> Result<Report> {
        let scenarios = self.scenarios(suite)?;
        if suite.is_empty() {
            self.known.lint_breaking(&scenarios)?;
        } else if !self.known.breaking().is_empty() {
            self.known.lint_breaking(&scenario::load_all(self.root)?)?;
        }
        let mut report = self.report();
        let mut checked_count = 0;
        for scenario in &scenarios {
            if !recording::manifest_path(directory, scenario).try_exists()? {
                let reason = scenario
                    .unrecorded
                    .as_deref()
                    .with_context(|| format!("missing recording for {}", scenario.id))?;
                report
                    .warnings
                    .push(format!("{} unrecorded: {reason}", scenario.id));
                continue;
            }
            checked_count += 1;
            let baseline = recording::load(directory, scenario)?;
            for (index, (step, sample)) in scenario.steps.iter().zip(&baseline.steps).enumerate() {
                let mut result = StepReport::new(&scenario.id, &step.name);
                checked(&mut result, |result| {
                    let source = if baseline.provenance.upstream.is_some() {
                        Source::RecordedOracle
                    } else {
                        Source::Candidate
                    };
                    self.inspect_response(result, step, sample, source, false)?;
                    if let Some(normalized) =
                        normalize_response(result, step, sample, &baseline.rewrites)?
                    {
                        let path = recording::canonical_path(directory, scenario, index, step);
                        let saved = fs::read_to_string(&path)
                            .with_context(|| format!("read {}", path.display()))?;
                        if compare::masks(result, step, &normalized, None)
                            || saved != normalized.canonical
                        {
                            if saved != normalized.canonical {
                                result.details.push(
                                    "saved canonical XML differs from re-normalized response"
                                        .to_owned(),
                                );
                            }
                            if result.status == Status::Pass {
                                result.status = Status::Diff;
                            }
                        }
                    }
                    Ok(())
                });
                report.steps.push(result);
            }
        }
        if checked_count == 0 {
            ensure!(!explicit, "no recordings in {}", directory.display());
            report.warnings.push(
                "no saved oracle recordings; only scenario/configuration lint ran".to_owned(),
            );
        }
        Ok(report)
    }

    fn target(&self, target: &str) -> Result<Target> {
        let path = Path::new(target);
        let path = if path.components().count() == 1 && path.extension().is_none() {
            self.root.join("targets").join(format!("{target}.toml"))
        } else {
            PathBuf::from(path)
        };
        Target::load(&path).with_context(|| format!("load target {}", path.display()))
    }

    fn report(&self) -> Report {
        Report {
            breaking: self.known.breaking().to_vec(),
            ..Report::default()
        }
    }

    fn scenarios(&self, suites: &[String]) -> Result<Vec<Scenario>> {
        let scenarios = if suites.is_empty() {
            scenario::load_all(self.root)?
        } else {
            let mut selected = Vec::new();
            for suite in suites {
                selected.extend(scenario::load(self.root, suite)?);
            }
            selected
        };
        let mut ids = std::collections::BTreeSet::new();
        for scenario in &scenarios {
            ensure!(
                ids.insert(&scenario.id),
                "duplicate scenario ID {}",
                scenario.id
            );
            for step in scenario
                .setup
                .iter()
                .chain(&scenario.steps)
                .chain(&scenario.teardown)
            {
                for schema in step.expect.schema.iter().chain(&step.expect.oracle_schema) {
                    self.validator
                        .check_name(schema)
                        .with_context(|| format!("{}/{}", scenario.id, step.name))?;
                }
            }
        }
        Ok(scenarios)
    }

    fn compare_scenario(
        &mut self,
        report: &mut Report,
        scenario: &Scenario,
        left: Side<'_>,
        right: Side<'_>,
    ) {
        let start = report.steps.len();
        for (index, ((step, lhs), rhs)) in scenario
            .steps
            .iter()
            .zip(left.responses)
            .zip(right.responses)
            .enumerate()
        {
            let mut result = StepReport::new(&scenario.id, &step.name);
            let mut valid_left = false;
            checked(&mut result, |result| {
                self.inspect(result, step, lhs, left.oracle)
                    .context("validate left response")?;
                let lhs_normalized = left
                    .normalize(result, index, step, lhs)
                    .context("normalize left response")?;
                valid_left = result.status == Status::Pass;
                if valid_left && left.oracle && !right.oracle {
                    if let Some((status, code)) = token::candidate_error(scenario, step) {
                        self.check_candidate_token_error(step, rhs, status, code)?;
                        result.status = Status::ExpectedDiff;
                        result.details.push(format!(
                            "OBSR-219: candidate must return HTTP {status} {code}"
                        ));
                        return Ok(());
                    }
                    if token::masking_difference(step, lhs, rhs) {
                        self.inspect(result, step, rhs, false)?;
                        if result.status == Status::Pass {
                            result.status = Status::ExpectedDiff;
                            result.details.push(
                                "OBSR-219 4A: candidate masks the operation token".to_owned(),
                            );
                        }
                        return Ok(());
                    }
                }
                let allowed = !right.oracle
                    && self
                        .known
                        .allows_status(&scenario.id, &step.name, lhs.status, rhs.status);
                self.inspect_response(result, step, rhs, Source::live(right.oracle), allowed)
                    .context("validate right response")?;
                let rhs_normalized = right
                    .normalize(result, index, step, rhs)
                    .context("normalize right response")?;
                let mut strict = Known::default();
                compare::compare(
                    result,
                    step,
                    lhs,
                    rhs,
                    lhs_normalized.as_ref().zip(rhs_normalized.as_ref()),
                    if right.oracle {
                        &mut strict
                    } else {
                        &mut self.known
                    },
                )?;
                Ok(())
            });
            if !right.oracle && valid_left {
                report.apply_pending(&mut result, scenario, step, rhs.status);
            }
            report.steps.push(result);
        }
        if !right.oracle
            && scenario.pending.is_some()
            && report.steps[start..]
                .iter()
                .all(|s| matches!(s.status, Status::Pass | Status::ExpectedDiff))
        {
            report
                .warnings
                .push(format!("{} passed: remove pending", scenario.id));
        }
    }

    fn check_candidate_token_error(
        &self,
        step: &Step,
        response: &Response,
        status: u16,
        code: &str,
    ) -> Result<()> {
        token::validate_recording(step, response)?;
        let body = response.body.as_deref().context("missing error body")?;
        ensure!(
            response.status == status
                && response.media_type.as_deref() == Some("application/xml")
                && response
                    .headers
                    .get(token::ERROR_CODE)
                    .is_some_and(|values| values == &[code])
                && xml::capture(body, "/status/@code")? == code,
            "expected candidate HTTP {status} and XML error code {code}"
        );
        ensure!(
            matches!(
                self.validator.validate(Some("status.rng"), body)?,
                Validation::Valid
            ),
            "candidate error failed status schema validation"
        );
        Ok(())
    }

    fn inspect(
        &self,
        report: &mut StepReport,
        step: &Step,
        response: &Response,
        oracle: bool,
    ) -> Result<()> {
        self.inspect_response(report, step, response, Source::live(oracle), false)
    }

    fn inspect_response(
        &self,
        report: &mut StepReport,
        step: &Step,
        response: &Response,
        source: Source,
        allowed: bool,
    ) -> Result<()> {
        token::validate_recording(step, response)?;
        if let Some(media_type) = &step.expect.media_type {
            ensure!(
                response.media_type.as_ref() == Some(media_type),
                "unexpected response media type (expected {media_type})"
            );
        }
        if let Some(md5) = &step.expect.body_md5 {
            ensure!(response.md5 == *md5, "response bytes differ from fixture");
        }
        if let Some(code) = &step.expect.error_code {
            let body = response.body.as_deref().context("missing error body")?;
            ensure!(
                xml::capture(body, "/status/@code")? == *code,
                "unexpected XML error code"
            );
            ensure!(
                response
                    .headers
                    .get("x-opensuse-errorcode")
                    .map(Vec::as_slice)
                    == Some(std::slice::from_ref(code)),
                "unexpected X-Opensuse-Errorcode"
            );
        }
        if !allowed
            && let Some(expected) = step.expect.status
            && expected != response.status
        {
            report
                .details
                .push(format!("expected HTTP {expected}, got {}", response.status));
            if matches!(report.status, Status::Pass | Status::ExpectedDiff) {
                report.status = Status::Diff;
            }
        }
        let schema = match source {
            Source::Candidate => step.expect.schema.as_deref(),
            Source::LiveOracle | Source::RecordedOracle => step
                .expect
                .oracle_schema
                .as_deref()
                .or(step.expect.schema.as_deref()),
        };
        if schema.is_some() || matches!(step.body, Body::Xml(_)) {
            if let Some(body) = &response.body {
                if let Validation::Invalid(detail) = self.validator.validate(schema, body)? {
                    let advisory = matches!(source, Source::LiveOracle);
                    report.details.push(format!(
                        "{} schema validation: {detail}",
                        if advisory {
                            "oracle (advisory)"
                        } else {
                            "target"
                        }
                    ));
                    if !advisory && report.status != Status::ChecksumMismatch {
                        report.status = Status::SchemaInvalid;
                    }
                }
            } else {
                report.details.push("XML response exceeded retention limit; schema and selectors were not evaluated".to_owned());
            }
        }
        Ok(())
    }
}

enum Source {
    Candidate,
    LiveOracle,
    RecordedOracle,
}

impl Source {
    fn live(oracle: bool) -> Self {
        if oracle {
            Self::LiveOracle
        } else {
            Self::Candidate
        }
    }
}

struct Side<'a> {
    responses: &'a [Response],
    tree: &'a service_tree::Validated,
    rewrites: &'a Rewrites,
    oracle: bool,
}

impl Side<'_> {
    fn normalize(
        &self,
        report: &mut StepReport,
        index: usize,
        step: &Step,
        response: &Response,
    ) -> Result<Option<xml::Normalized>> {
        if let Body::Xml(options) = &step.body
            && let Some(body) = self.tree.comparison_body(index, response)
        {
            return xml::normalize(&body, options, self.rewrites).map(Some);
        }
        normalize_response(report, step, response, self.rewrites)
    }
}

fn normalize_response(
    report: &mut StepReport,
    step: &Step,
    response: &Response,
    rewrites: &Rewrites,
) -> Result<Option<xml::Normalized>> {
    match compare::normalize(step, response, rewrites) {
        Err(error)
            if matches!(step.body, Body::Xml(_))
                && (error.is::<roxmltree::Error>() || error.is::<std::str::Utf8Error>()) =>
        {
            report
                .details
                .push("response cannot be parsed as XML".to_owned());
            report.status = Status::SchemaInvalid;
            Ok(None)
        }
        result => result,
    }
}

fn checked<T>(report: &mut StepReport, f: impl FnOnce(&mut StepReport) -> Result<T>) -> Option<T> {
    match f(report) {
        Ok(value) => Some(value),
        Err(error) => {
            report.status = Status::Error;
            report.details.push(format!("{error:#}"));
            None
        }
    }
}

struct Live {
    steps: Vec<Response>,
    tree: service_tree::Validated,
}

async fn live(
    report: &mut Report,
    target: &mut Target,
    scenario: &Scenario,
    oracle: bool,
    validator: &Validator,
) -> Option<Live> {
    let mut tokens = token::Session::new(scenario.token_scope.as_deref(), oracle, validator);
    let mut variables = BTreeMap::new();
    let result = run_steps(
        target,
        scenario,
        &scenario.setup,
        &mut variables,
        Phase::Setup,
        &mut tokens,
    )
    .await;
    let result = match result {
        Ok(_) => {
            run_steps(
                target,
                scenario,
                &scenario.steps,
                &mut variables,
                Phase::Measure,
                &mut tokens,
            )
            .await
        }
        Err(error) => Err(error),
    };
    let cleanup = run_steps(
        target,
        scenario,
        &scenario.teardown,
        &mut variables,
        Phase::Teardown,
        &mut tokens,
    )
    .await;
    for error in [result.as_ref().err(), cleanup.as_ref().err()]
        .into_iter()
        .flatten()
    {
        let failed = error.downcast_ref::<FailedStep>();
        let name = failed.map_or("execution", |failed| failed.0.as_str());
        let mut step = StepReport::new(&scenario.id, name);
        step.status = Status::Error;
        step.details.push(format!("{error:#}"));
        if !oracle
            && let Some(pending) = scenario
                .steps
                .iter()
                .find(|s| s.name == name)
                .and_then(|s| s.pending.as_ref())
                .or(scenario.pending.as_ref())
        {
            step.defer(pending, None);
        }
        report.steps.push(step);
    }
    match (result, cleanup) {
        (Ok(steps), Ok(_)) => match service_tree::validate(scenario, &steps) {
            Ok(tree) => Some(Live { steps, tree }),
            Err(error) => {
                let mut step = StepReport::new(&scenario.id, "service-tree");
                step.status = Status::ChecksumMismatch;
                step.details.push(format!("{error:#}"));
                report.steps.push(step);
                None
            }
        },
        _ => None,
    }
}

#[derive(Debug)]
struct FailedStep(String);

impl std::fmt::Display for FailedStep {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "step {}", self.0)
    }
}

#[derive(Clone, Copy)]
enum Phase {
    Setup,
    Measure,
    Teardown,
}

async fn run_steps(
    target: &mut Target,
    scenario: &Scenario,
    steps: &[Step],
    variables: &mut BTreeMap<String, String>,
    phase: Phase,
    tokens: &mut token::Session<'_>,
) -> Result<Vec<Response>> {
    let mut responses = Vec::new();
    let mut cleanup_errors = Vec::new();
    for step in steps {
        let result = request(target, scenario, step, variables, phase, tokens)
            .await
            .with_context(|| FailedStep(step.name.clone()));
        match result {
            Ok(response) if matches!(phase, Phase::Measure) => responses.push(response),
            Ok(_) => {}
            Err(error) if matches!(phase, Phase::Teardown) => {
                cleanup_errors.push(format!("{error:#}"))
            }
            Err(error) => return Err(error),
        }
    }
    if !cleanup_errors.is_empty() {
        bail!("teardown: {}", cleanup_errors.join("; "));
    }
    Ok(responses)
}

async fn request(
    target: &mut Target,
    scenario: &Scenario,
    step: &Step,
    variables: &mut BTreeMap<String, String>,
    phase: Phase,
    tokens: &mut token::Session<'_>,
) -> Result<Response> {
    let response =
        crate::poll::execute(target, step, &scenario.directory, variables, tokens).await?;
    if !matches!(phase, Phase::Measure) {
        let status = response.status;
        let accepted = (step.expect.allow_not_found && status == 404)
            || step
                .expect
                .status
                .map_or((200..300).contains(&status), |expected| expected == status);
        if !accepted {
            return Err(setup_teardown_status_error(&response));
        }
    }
    for (key, selector) in &step.capture {
        let body = response
            .body
            .as_deref()
            .context("capture requires a retained XML response")?;
        let value = xml::capture(body, selector).with_context(|| format!("capture {key}"))?;
        variables.insert(key.clone(), value);
    }
    Ok(response)
}

fn setup_teardown_status_error(response: &Response) -> anyhow::Error {
    // Report protocol codes, never long opaque values from the response.
    const MAX_STATUS_CODE_LEN: usize = 48;
    let status = response.status;
    if let Some(body) = response
        .body
        .as_deref()
        .and_then(|bytes| std::str::from_utf8(bytes).ok())
    {
        if let Ok(document) = roxmltree::Document::parse(body) {
            let root = document.root_element();
            let tag = root.tag_name();
            if tag.name() == "status"
                && tag.namespace().is_none()
                && let Some(code) = root
                    .attributes()
                    .find(|attr| attr.name() == "code" && attr.namespace().is_none())
                    .map(|attr| attr.value())
                && !code.is_empty()
                && code.len() <= MAX_STATUS_CODE_LEN
                && code
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
            {
                return anyhow::anyhow!("setup/teardown got HTTP {status} ({code})");
            }
        }
        if let Some(exception) = [
            "ActiveRecord::InvalidForeignKey",
            "ActiveRecord::Deadlocked",
            "ActiveRecord::LockWaitTimeout",
        ]
        .into_iter()
        .find(|name| has_exception_name(body, name))
        {
            return anyhow::anyhow!("setup/teardown got HTTP {status} ({exception})");
        }
    }
    anyhow::anyhow!("setup/teardown got HTTP {status}")
}

fn has_exception_name(body: &str, name: &str) -> bool {
    let identifier_char = |c: char| c.is_alphanumeric() || c == '_';
    body.match_indices(name).any(|(index, matched)| {
        let before = &body[..index];
        let after = &body[index + matched.len()..];
        !before.ends_with(identifier_char)
            && !before.ends_with("::")
            && !after.starts_with(identifier_char)
            && !after.starts_with("::")
    })
}

#[cfg(test)]
mod tests {
    use md5::Digest;

    use super::*;

    #[test]
    fn release_source_only_difference_requires_the_exact_candidate_failure() -> Result<()> {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let harness = Harness::new(root, Validator::load(root)?)?;
        let scenarios = scenario::load(root, "p2-source/token-release")?;
        let scenario = &scenarios[0];
        let step = scenario
            .steps
            .iter()
            .find(|step| step.name == "release-to-configured-manual-target")
            .context("missing source-only release probe")?;
        let (expected, reason) = token::candidate_error(scenario, step)
            .context("missing independent candidate release assertion")?;
        for (status, code, header, passes) in [
            (
                409,
                "release_source_not_built",
                "release_source_not_built",
                true,
            ),
            (200, "ok", "ok", false),
            (409, "release_source_not_built", "invalid_token", false),
            (403, "invalid_token", "invalid_token", false),
        ] {
            let body = format!("<status code=\"{code}\"/>").into_bytes();
            let response = Response {
                status,
                media_type: Some("application/xml".into()),
                headers: BTreeMap::from([(token::ERROR_CODE.to_owned(), vec![header.to_owned()])]),
                size: body.len() as u64,
                md5: crate::checksum::lowercase_hex(&md5::Md5::digest(&body)),
                body: Some(body),
            };
            assert_eq!(
                harness
                    .check_candidate_token_error(step, &response, expected, reason)
                    .is_ok(),
                passes,
                "HTTP {status}, code {code}, header {header}"
            );
        }
        Ok(())
    }
}
