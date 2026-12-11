use std::fmt::{self, Write as _};
use std::fs;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use similar::TextDiff;

use crate::http::Response;
use crate::report::{MaskHits, Status, StepReport};
use crate::rewrite::Rewrites;
use crate::scenario::{Body, Step};
use crate::xml::{self, Normalized};

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Known {
    #[serde(default)]
    differences: Vec<Allowance>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Allowance {
    scenario: String,
    step: String,
    selector: String,
    reason: String,
    #[serde(rename = "ref")]
    reference: String,
    #[serde(skip)]
    used: bool,
}

impl Known {
    pub(crate) fn load(root: &Path) -> Result<Self> {
        let path = root.join("known-differences.toml");
        let known: Self = toml::from_str(&fs::read_to_string(&path)?)
            .with_context(|| format!("parse {}", path.display()))?;
        for allowance in &known.differences {
            xml::validate_selector(&allowance.selector)?;
            ensure!(
                !allowance.scenario.trim().is_empty()
                    && !allowance.step.trim().is_empty()
                    && !allowance.reason.trim().is_empty()
                    && !allowance.reference.trim().is_empty(),
                "known differences require scenario, step, reason and ref"
            );
        }
        Ok(known)
    }

    pub(crate) fn stale<'a>(
        &'a self,
        scenarios: &'a [crate::scenario::Scenario],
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
                    allowance.scenario, allowance.step, allowance.selector, allowance.reference
                )
            })
    }
}

pub(crate) fn normalize(
    step: &Step,
    response: &Response,
    rewrites: &Rewrites,
) -> Result<Option<Normalized>> {
    match (&step.body, &response.body) {
        (Body::Xml(options), Some(body)) => xml::normalize(body, options, rewrites).map(Some),
        _ => Ok(None),
    }
}

pub(crate) fn compare(
    report: &mut StepReport,
    step: &Step,
    left: &Response,
    right: &Response,
    xml: Option<(&Normalized, &Normalized)>,
    known: &mut Known,
) -> Result<()> {
    let mut status = Status::Pass;
    if left.status != right.status {
        report
            .details
            .push(format!("HTTP status: {} != {}", left.status, right.status));
        status = Status::Diff;
    }
    if left.media_type != right.media_type {
        report.details.push(format!(
            "media type: {:?} != {:?}",
            left.media_type, right.media_type
        ));
        status = Status::Diff;
    }
    for header in &step.headers {
        let header = header.to_ascii_lowercase();
        if left.headers.get(&header) != right.headers.get(&header) {
            report
                .details
                .push(format!("different response header: {header}"));
            status = Status::Diff;
        }
    }
    if let Some((left, right)) = xml {
        let mask_issue = masks(report, step, left, Some(right));
        if mask_issue {
            status = Status::Diff;
        }
        if left.canonical != right.canonical {
            let diffs = left.diff(right);
            if diffs.iter().any(|diff| diff.checksum) {
                status = Status::ChecksumMismatch;
            } else if !diffs.is_empty() {
                let mut unexpected = false;
                for diff in &diffs {
                    let mut matched = false;
                    for allowance in &mut known.differences {
                        if allowance.scenario == report.scenario
                            && allowance.step == report.step
                            && (left.matches(&allowance.selector, diff)?
                                || right.matches(&allowance.selector, diff)?)
                        {
                            if !allowance.used {
                                report.details.push(format!(
                                    "expected difference {}: {} ({})",
                                    allowance.selector, allowance.reason, allowance.reference
                                ));
                            }
                            matched = true;
                            allowance.used = true;
                        }
                    }
                    unexpected |= !matched;
                }
                if status == Status::Pass || unexpected {
                    status = if unexpected {
                        Status::Diff
                    } else {
                        Status::ExpectedDiff
                    };
                }
            }
            report.xml_differences = diffs;
        }
    } else if !matches!(step.body, Body::Ignore) {
        let equal = match (&left.body, &right.body) {
            (Some(left), Some(right)) => left == right,
            _ => left.size == right.size && left.md5 == right.md5,
        };
        if !equal {
            status = Status::Diff;
            report.details.push(format!(
                "body: {} bytes / md5 {} != {} bytes / md5 {}",
                left.size, left.md5, right.size, right.md5
            ));
            if let (Body::Text, Some(left), Some(right)) = (&step.body, &left.body, &right.body) {
                let left = String::from_utf8_lossy(left);
                let right = String::from_utf8_lossy(right);
                report.details.push(text_preview(&left, &right));
            }
        }
    }
    report.status = match (report.status, status) {
        (_, Status::ChecksumMismatch) | (Status::Pass, _) => status,
        (existing, _) => existing,
    };
    Ok(())
}

fn text_preview(left: &str, right: &str) -> String {
    struct Preview(String);

    impl fmt::Write for Preview {
        fn write_str(&mut self, value: &str) -> fmt::Result {
            const LIMIT: usize = 8192;
            let available = LIMIT - self.0.len();
            if value.len() <= available {
                self.0.push_str(value);
                Ok(())
            } else {
                self.0
                    .push_str(&value[..value.floor_char_boundary(available)]);
                Err(fmt::Error)
            }
        }
    }

    let diff = TextDiff::configure()
        .timeout(Duration::from_millis(250))
        .diff_lines(left, right);
    let mut preview = Preview(String::new());
    if write!(preview, "{}", diff.unified_diff().header("left", "right")).is_err() {
        preview.0.push_str("\n… (truncated)");
    }
    preview.0
}

pub(crate) fn masks(
    report: &mut StepReport,
    step: &Step,
    left: &Normalized,
    right: Option<&Normalized>,
) -> bool {
    let Body::Xml(options) = &step.body else {
        return false;
    };
    let mut missing = false;
    for (index, mask) in options.mask.iter().enumerate() {
        let left_count = left.hits[index];
        let right_count = right.map(|right| right.hits[index]);
        let selector = mask.selector();
        report.mask_hits.push(MaskHits {
            selector: selector.to_owned(),
            left: left_count,
            right: right_count,
        });
        if left_count == 0 || right_count == Some(0) {
            let sides = match (left_count, right_count) {
                (0, Some(0)) => "both sides",
                (0, Some(_)) => "left",
                (0, None) => "response",
                _ => "right",
            };
            report
                .details
                .push(format!("mask {selector} matched no nodes on {sides}"));
            missing |= !mask.optional();
        }
    }
    missing
}
