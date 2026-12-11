use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};

use crate::compare::{self, Known};
use crate::http::{Response, Target};
use crate::recording::{self, Provenance, Recording};
use crate::report::{Report, Status, StepReport};
use crate::scenario::{self, Body, Scenario, Step};
use crate::schema::{Validation, Validator};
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
        suite: &str,
        out: &Path,
        images: Option<&Path>,
    ) -> Result<Report> {
        let mut target = self.target(target_name)?;
        let provenance = Provenance::new(self.root, target_name, images)?;
        let scenarios = self.scenarios(Some(suite))?;
        let mut report = Report::default();
        for scenario in &scenarios {
            let Some(responses) = live(&mut report, &mut target, scenario).await else {
                continue;
            };
            let rewrites = target.rewrites();
            let start = report.steps.len();
            let canonicals: Vec<_> = scenario
                .steps
                .iter()
                .zip(&responses)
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
                    &responses,
                    &canonicals,
                    &provenance,
                    &rewrites,
                )?;
            }
        }
        report.provenance.push(provenance);
        Ok(report)
    }

    pub(crate) async fn replay(
        &mut self,
        target_name: &str,
        suite: &str,
        directory: &Path,
    ) -> Result<Report> {
        let mut target = self.target(target_name)?;
        let scenarios = self.scenarios(Some(suite))?;
        let mut report = Report::default();
        for scenario in &scenarios {
            let baseline = recording::load(directory, scenario)?;
            let rewrites = borrowed_rewrites(&baseline);
            let Some(right) = live(&mut report, &mut target, scenario).await else {
                continue;
            };
            let left = Side {
                responses: &baseline.steps,
                rewrites,
                oracle: baseline.provenance.upstream.is_some(),
            };
            let right = Side {
                responses: &right,
                rewrites: target.rewrites(),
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
        report.warnings.extend(self.known.stale(&scenarios));
        Ok(report)
    }

    pub(crate) async fn diff(
        &mut self,
        left_name: &str,
        right_name: &str,
        suite: &str,
    ) -> Result<Report> {
        let mut left_target = self.target(left_name)?;
        let mut right_target = self.target(right_name)?;
        let scenarios = self.scenarios(Some(suite))?;
        let mut report = Report::default();
        for scenario in &scenarios {
            let Some(left) = live(&mut report, &mut left_target, scenario).await else {
                continue;
            };
            let Some(right) = live(&mut report, &mut right_target, scenario).await else {
                continue;
            };
            self.compare_scenario(
                &mut report,
                scenario,
                Side {
                    responses: &left,
                    rewrites: left_target.rewrites(),
                    oracle: left_name == "upstream",
                },
                Side {
                    responses: &right,
                    rewrites: right_target.rewrites(),
                    oracle: right_name == "upstream",
                },
            );
        }
        report.warnings.extend(self.known.stale(&scenarios));
        Ok(report)
    }

    pub(crate) fn check_recordings(
        &self,
        suite: Option<&str>,
        directory: &Path,
        explicit: bool,
    ) -> Result<Report> {
        let scenarios = self.scenarios(suite)?;
        let mut report = Report::default();
        let mut checked_count = 0;
        for scenario in &scenarios {
            if !recording::manifest_path(directory, scenario).try_exists()? {
                continue;
            }
            checked_count += 1;
            let baseline = recording::load(directory, scenario)?;
            let rewrites = borrowed_rewrites(&baseline);
            for (index, (step, sample)) in scenario.steps.iter().zip(&baseline.steps).enumerate() {
                let mut result = StepReport::new(&scenario.id, &step.name);
                checked(&mut result, |result| {
                    self.inspect(result, step, sample, false)?;
                    if let Some(normalized) = normalize_response(result, step, sample, &rewrites)? {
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

    fn scenarios(&self, suite: Option<&str>) -> Result<Vec<Scenario>> {
        let scenarios = match suite {
            Some(suite) => scenario::load(self.root, suite)?,
            None => scenario::load_all(self.root)?,
        };
        for scenario in &scenarios {
            for step in scenario
                .setup
                .iter()
                .chain(&scenario.steps)
                .chain(&scenario.teardown)
            {
                if let Some(schema) = &step.expect.schema {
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
        for ((step, lhs), rhs) in scenario
            .steps
            .iter()
            .zip(left.responses)
            .zip(right.responses)
        {
            let mut result = StepReport::new(&scenario.id, &step.name);
            checked(&mut result, |result| {
                self.inspect(result, step, lhs, left.oracle)
                    .context("validate left response")?;
                let lhs_xml = normalize_response(result, step, lhs, &left.rewrites)
                    .context("normalize left response")?;
                self.inspect(result, step, rhs, right.oracle)
                    .context("validate right response")?;
                let rhs_xml = normalize_response(result, step, rhs, &right.rewrites)
                    .context("normalize right response")?;
                compare::compare(
                    result,
                    step,
                    lhs,
                    rhs,
                    lhs_xml.as_ref().zip(rhs_xml.as_ref()),
                    &mut self.known,
                )?;
                Ok(())
            });
            report.steps.push(result);
        }
    }

    fn inspect(
        &self,
        report: &mut StepReport,
        step: &Step,
        response: &Response,
        oracle: bool,
    ) -> Result<()> {
        if let Some(expected) = step.expect.status
            && expected != response.status
        {
            report
                .details
                .push(format!("expected HTTP {expected}, got {}", response.status));
            if matches!(report.status, Status::Pass | Status::ExpectedDiff) {
                report.status = Status::Diff;
            }
        }
        if step.expect.schema.is_some() || matches!(step.body, Body::Xml(_)) {
            if let Some(body) = &response.body {
                if let Validation::Invalid(detail) = self
                    .validator
                    .validate(step.expect.schema.as_deref(), body)?
                {
                    report.details.push(format!(
                        "{} schema validation: {detail}",
                        if oracle {
                            "oracle (advisory)"
                        } else {
                            "target"
                        }
                    ));
                    if !oracle && report.status != Status::ChecksumMismatch {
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

struct Side<'a> {
    responses: &'a [Response],
    rewrites: Vec<(&'a str, &'a str)>,
    oracle: bool,
}

fn borrowed_rewrites(recording: &Recording) -> Vec<(&str, &str)> {
    recording
        .rewrites
        .iter()
        .map(|(from, to)| (from.as_str(), to.as_str()))
        .collect()
}

fn normalize_response(
    report: &mut StepReport,
    step: &Step,
    response: &Response,
    rewrites: &[(&str, &str)],
) -> Result<Option<xml::Normalized>> {
    match compare::normalize(step, response, rewrites) {
        Err(error) if error.is::<roxmltree::Error>() || error.is::<std::str::Utf8Error>() => {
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

async fn live(
    report: &mut Report,
    target: &mut Target,
    scenario: &Scenario,
) -> Option<Vec<Response>> {
    let mut variables = BTreeMap::new();
    let result = run_steps(
        target,
        scenario,
        &scenario.setup,
        &mut variables,
        Phase::Setup,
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
    )
    .await;
    for error in [result.as_ref().err(), cleanup.as_ref().err()]
        .into_iter()
        .flatten()
    {
        let mut step = StepReport::new(&scenario.id, "execution");
        step.status = Status::Error;
        step.details.push(format!("{error:#}"));
        report.steps.push(step);
    }
    match (result, cleanup) {
        (Ok(responses), Ok(_)) => Some(responses),
        _ => None,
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
) -> Result<Vec<Response>> {
    let mut responses = Vec::new();
    let mut cleanup_errors = Vec::new();
    for step in steps {
        let result = request(target, scenario, step, variables, phase)
            .await
            .with_context(|| format!("step {}", step.name));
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
) -> Result<Response> {
    let response = target.execute(step, &scenario.directory, variables).await?;
    if !matches!(phase, Phase::Measure) {
        let status = response.status;
        ensure!(
            step.expect
                .status
                .map_or((200..300).contains(&status), |expected| expected == status),
            "setup/teardown got HTTP {status}"
        );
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
