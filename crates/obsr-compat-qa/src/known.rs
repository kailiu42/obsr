//! Declared compatibility exceptions and breaking-change coverage.

use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};

use crate::report::StepReport;
use crate::scenario::{self, Scenario};
use crate::xml::{self, Normalized};

const BREAKING_IDS: [&str; 11] = [
    "B1", "B2", "B3", "B4", "B5", "B6", "B7", "B8", "B9", "B10", "B12",
];

#[derive(Debug, Default)]
pub(crate) struct Known {
    differences: Vec<Allowance>,
    breaking: Vec<Breaking>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Breaking {
    pub(crate) id: String,
    pub(crate) title: String,
    #[serde(rename = "ref")]
    pub(crate) reference: String,
    pub(crate) covered_by: Option<Vec<String>>,
    pub(crate) untestable: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Catalog {
    differences: Vec<AllowanceConfig>,
    breaking: Vec<Breaking>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AllowanceConfig {
    scenario: String,
    step: String,
    reason: String,
    #[serde(rename = "ref")]
    reference: String,
    #[serde(default)]
    kind: Kind,
    selector: Option<String>,
    header: Option<String>,
    left: Option<Value>,
    right: Option<Value>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Kind {
    #[default]
    Xml,
    MissingElement,
    Status,
    MediaType,
    Header,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Value {
    Status(u16),
    MediaType(String),
}

#[derive(Debug)]
struct Allowance {
    scenario: String,
    step: String,
    reason: String,
    reference: String,
    change: Change,
    used: bool,
}

#[derive(Debug)]
enum Change {
    Xml(String),
    MissingElement(String),
    Status { left: u16, right: u16 },
    MediaType { left: String, right: String },
    Header(String),
}

#[derive(Clone, Copy)]
pub(crate) enum Observed<'a> {
    Status {
        left: u16,
        right: u16,
    },
    MediaType {
        left: Option<&'a str>,
        right: Option<&'a str>,
    },
    Header(&'a str),
    Xml {
        left: &'a Normalized,
        right: &'a Normalized,
        difference: &'a xml::Difference,
    },
}

impl Known {
    pub(crate) fn load(root: &Path) -> Result<Self> {
        let path = root.join("known-differences.toml");
        let source =
            fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?;
        Self::parse(&source).with_context(|| format!("load {}", path.display()))
    }

    pub(crate) fn parse(source: &str) -> Result<Self> {
        let Catalog {
            differences,
            breaking,
        } = toml::from_str(source)?;

        let mut ids = BTreeSet::new();
        for entry in &breaking {
            ensure!(
                BREAKING_IDS.contains(&entry.id.as_str()),
                "invalid breaking change ID {:?}; expected B1–B10 or B12",
                entry.id
            );
            ensure!(
                ids.insert(entry.id.as_str()),
                "duplicate breaking change {}",
                entry.id
            );
            ensure!(
                !entry.title.trim().is_empty() && !entry.reference.trim().is_empty(),
                "breaking change {} requires a title and ref",
                entry.id
            );
            let valid_coverage = match (&entry.covered_by, &entry.untestable) {
                (Some(steps), None) => !steps.is_empty(),
                (None, Some(reason)) => !reason.trim().is_empty(),
                _ => false,
            };
            ensure!(
                valid_coverage,
                "breaking change {} requires exactly one nonempty covered_by or untestable",
                entry.id
            );
        }

        let differences = differences
            .into_iter()
            .map(|config| {
                let allowance = Allowance::try_from(config)?;
                let reference = &allowance.reference;
                if let Some(suffix) = reference.strip_prefix('B')
                    && !suffix.is_empty()
                    && suffix.bytes().all(|byte| byte.is_ascii_digit())
                {
                    ensure!(
                        ids.contains(reference.as_str()),
                        "known difference {}/{} refers to undeclared breaking change {reference}",
                        allowance.scenario,
                        allowance.step
                    );
                }
                Ok(allowance)
            })
            .collect::<Result<_>>()?;
        Ok(Self {
            differences,
            breaking,
        })
    }

    pub(crate) fn breaking(&self) -> &[Breaking] {
        &self.breaking
    }

    pub(crate) fn enable_stock_kind(&mut self, root: &Path) -> Result<()> {
        let path = root.join("known-differences-stock-kind.toml");
        let source =
            fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?;
        self.differences.extend(Self::parse(&source)?.differences);
        Ok(())
    }

    pub(crate) fn lint_breaking(&self, scenarios: &[Scenario]) -> Result<()> {
        for entry in &self.breaking {
            let mut seen = BTreeSet::new();
            for coverage in entry.covered_by.iter().flatten() {
                let (scenario, step) = coverage.rsplit_once('/').with_context(|| {
                    format!(
                        "breaking change {} has invalid covered_by {coverage:?}; expected scenario/step",
                        entry.id
                    )
                })?;
                ensure!(
                    scenarios.iter().any(|candidate| {
                        candidate.id == scenario
                            && candidate
                                .steps
                                .iter()
                                .any(|candidate| candidate.name == step)
                    }),
                    "breaking change {} covered_by refers to unknown step {coverage:?}",
                    entry.id
                );
                ensure!(
                    seen.insert(coverage),
                    "breaking change {} has duplicate covered_by {coverage:?}",
                    entry.id
                );
            }
        }
        Ok(())
    }

    pub(crate) fn allows_status(&self, scenario: &str, step: &str, left: u16, right: u16) -> bool {
        self.differences.iter().any(|allowance| {
            allowance.applies_to(scenario, step) && allowance.change.matches_status(left, right)
        })
    }

    pub(crate) fn allows_selector(&self, report: &StepReport, selector: &str) -> bool {
        self.differences.iter().any(|allowance| {
            allowance.applies_to(&report.scenario, &report.step)
                && matches!(&allowance.change, Change::Xml(path) if path == selector)
        })
    }

    pub(crate) fn note_expected(
        &mut self,
        report: &mut StepReport,
        observed: Observed<'_>,
    ) -> Result<bool> {
        let mut matched = false;
        for allowance in &mut self.differences {
            if allowance.applies_to(&report.scenario, &report.step)
                && allowance.change.matches(observed)?
            {
                matched = true;
                if !allowance.used {
                    report.details.push(format!(
                        "expected difference {}: {} ({})",
                        allowance.change, allowance.reason, allowance.reference
                    ));
                    allowance.used = true;
                }
            }
        }
        Ok(matched)
    }

    pub(crate) fn stale<'a>(
        &'a self,
        scenarios: &'a [Scenario],
    ) -> impl Iterator<Item = String> + 'a {
        self.differences
            .iter()
            .filter(move |allowance| {
                !allowance.used
                    && scenarios
                        .iter()
                        .any(|scenario| scenario.id == allowance.scenario)
            })
            .map(|allowance| {
                format!(
                    "stale known difference: {}/{} {} ({})",
                    allowance.scenario, allowance.step, allowance.change, allowance.reference
                )
            })
    }
}

impl TryFrom<AllowanceConfig> for Allowance {
    type Error = anyhow::Error;

    fn try_from(config: AllowanceConfig) -> Result<Self> {
        let AllowanceConfig {
            scenario,
            step,
            reason,
            reference,
            kind,
            selector,
            header,
            left,
            right,
        } = config;
        ensure!(
            !scenario.trim().is_empty()
                && !step.trim().is_empty()
                && !reason.trim().is_empty()
                && !reference.trim().is_empty(),
            "known differences require scenario, step, reason and ref"
        );
        let change = match (kind, selector, header, left, right) {
            (kind @ (Kind::Xml | Kind::MissingElement), Some(selector), None, None, None) => {
                xml::validate_selector(&selector)
                    .with_context(|| format!("invalid XML selector for {scenario}/{step}"))?;
                if matches!(kind, Kind::MissingElement) {
                    Change::MissingElement(selector)
                } else {
                    Change::Xml(selector)
                }
            }
            (Kind::Status, None, None, Some(Value::Status(left)), Some(Value::Status(right))) => {
                StatusCode::from_u16(left)
                    .with_context(|| format!("invalid left HTTP status for {scenario}/{step}"))?;
                StatusCode::from_u16(right)
                    .with_context(|| format!("invalid right HTTP status for {scenario}/{step}"))?;
                ensure!(
                    left != right,
                    "identical HTTP statuses for {scenario}/{step}"
                );
                Change::Status { left, right }
            }
            (
                Kind::MediaType,
                None,
                None,
                Some(Value::MediaType(left)),
                Some(Value::MediaType(right)),
            ) => {
                ensure!(
                    !left.trim().is_empty() && !right.trim().is_empty() && left != right,
                    "known difference {scenario}/{step} requires two distinct nonempty media types"
                );
                Change::MediaType { left, right }
            }
            (Kind::Header, None, Some(mut header), None, None) => {
                scenario::comparable_header(&header)
                    .with_context(|| format!("invalid comparison header for {scenario}/{step}"))?;
                header.make_ascii_lowercase();
                Change::Header(header)
            }
            (kind, ..) => bail!(
                "known difference {scenario}/{step} of kind {kind:?} requires {}",
                match kind {
                    Kind::Xml | Kind::MissingElement => "only a selector",
                    Kind::Status => "only integer left and right values",
                    Kind::MediaType => "only string left and right values",
                    Kind::Header => "only a header name",
                }
            ),
        };
        Ok(Self {
            scenario,
            step,
            reason,
            reference,
            change,
            used: false,
        })
    }
}

impl Allowance {
    fn applies_to(&self, scenario: &str, step: &str) -> bool {
        self.scenario == scenario && self.step == step
    }
}

impl Change {
    fn matches_status(&self, left: u16, right: u16) -> bool {
        matches!(self, Self::Status { left: expected_left, right: expected_right }
            if (left, right) == (*expected_left, *expected_right))
    }

    fn matches(&self, observed: Observed<'_>) -> Result<bool> {
        Ok(match (self, observed) {
            (_, Observed::Status { left, right }) => self.matches_status(left, right),
            (
                Self::MediaType {
                    left: expected_left,
                    right: expected_right,
                },
                Observed::MediaType { left, right },
            ) => left == Some(expected_left) && right == Some(expected_right),
            (Self::Header(expected), Observed::Header(header)) => header == expected,
            (
                Self::Xml(selector),
                Observed::Xml {
                    left,
                    right,
                    difference,
                },
            ) => left.matches(selector, difference)? || right.matches(selector, difference)?,
            (
                Self::MissingElement(selector),
                Observed::Xml {
                    left, difference, ..
                },
            ) => {
                difference.kind == "missing-element"
                    && difference.after.is_none()
                    && left.matches(selector, difference)?
            }
            _ => false,
        })
    }
}

impl fmt::Display for Change {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Xml(selector) => f.write_str(selector),
            Self::MissingElement(selector) => write!(f, "missing {selector}"),
            Self::Status { left, right } => write!(f, "HTTP status {left} -> {right}"),
            Self::MediaType { left, right } => write!(f, "media type {left:?} -> {right:?}"),
            Self::Header(header) => write!(f, "response header {header}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BREAKING_ENTRY: &str = "
        [[breaking]]
        id = 'B1'
        title = 'No HTTP Basic authentication'
        ref = 'RFC-0001 §18'
    ";
    const STATUS_ALLOWANCE: &str = "
        [[differences]]
        scenario = 'p1/breaking'
        step = 'basic'
        kind = 'status'
        left = 200
        right = 401
        reason = 'Basic authentication is not supported'
    ";

    #[test]
    fn breaking_entries_need_exactly_one_nonempty_coverage_field() {
        for coverage in [
            "",
            "covered_by = []",
            "untestable = ' '",
            "covered_by = ['p1/breaking/basic']\nuntestable = 'No input'",
        ] {
            let error = Known::parse(&format!("{BREAKING_ENTRY}\n{coverage}")).unwrap_err();
            assert!(
                error.to_string().contains("exactly one nonempty"),
                "{error}"
            );
        }

        let duplicate = format!(
            "{BREAKING_ENTRY}\nuntestable = 'No input'\n{BREAKING_ENTRY}\nuntestable = 'No input'"
        );
        let error = Known::parse(&duplicate).unwrap_err();
        assert!(
            error.to_string().contains("duplicate breaking change B1"),
            "{error}"
        );
    }

    #[test]
    fn references_to_breaking_changes_require_catalog_entries() {
        let entry = format!("{BREAKING_ENTRY}\ncovered_by = ['p1/breaking/basic']");
        let known = Known::parse(&format!("{entry}\n{STATUS_ALLOWANCE}\nref = 'B1'")).unwrap();
        assert!(known.allows_status("p1/breaking", "basic", 200, 401));

        for id in ["B2", "B11"] {
            let error =
                Known::parse(&format!("{entry}\n{STATUS_ALLOWANCE}\nref = '{id}'")).unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains(&format!("undeclared breaking change {id}")),
                "{error}"
            );
        }
    }

    #[test]
    fn coverage_must_name_an_existing_comparison_step() {
        let scenario = toml::from_str(
            "
            id = 'p1/breaking'
            [[steps]]
            name = 'basic'
            kind = 'http'
            identity = 'alice-basic'
            request = { method = 'GET', path = '/source' }
            body = { kind = 'ignore' }
            ",
        )
        .unwrap();
        let scenarios = [scenario];
        let parse_coverage =
            |step| Known::parse(&format!("{BREAKING_ENTRY}\ncovered_by = ['{step}']")).unwrap();
        parse_coverage("p1/breaking/basic")
            .lint_breaking(&scenarios)
            .unwrap();
        for step in ["p1/breaking/no-such-step", "p1/typo/basic"] {
            let error = parse_coverage(step).lint_breaking(&scenarios).unwrap_err();
            assert!(error.to_string().contains("unknown step"), "{error}");
        }
    }

    #[test]
    fn each_allowance_kind_rejects_incomplete_or_mixed_fields() {
        const COMMON: &str = "
            [[differences]]
            scenario = 'p1/breaking'
            step = 'basic'
            reason = 'Documented'
            ref = 'RFC-0001'
        ";
        for (fields, expected) in [
            ("kind = 'status'\nleft = 200", "integer left and right"),
            (
                "kind = 'status'\nleft = '200'\nright = '401'",
                "integer left and right",
            ),
            (
                "kind = 'media-type'\nleft = 'text/plain'",
                "string left and right",
            ),
            (
                "kind = 'header'\nheader = 'X-Test'\nselector = '/status'",
                "only a header",
            ),
            ("left = 200\nright = 401", "only a selector"),
        ] {
            let error = Known::parse(&format!("{COMMON}\n{fields}")).unwrap_err();
            assert!(error.to_string().contains(expected), "{fields}: {error}");
        }
    }
}
