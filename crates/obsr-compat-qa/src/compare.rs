use std::fmt::{self, Write as _};
use std::time::Duration;

use anyhow::Result;
use similar::TextDiff;

use crate::http::Response;
use crate::known::{Known, Observed};
use crate::report::{MaskHits, Status, StepReport};
use crate::rewrite::Rewrites;
use crate::scenario::{Body, Step};
use crate::xml::{self, Normalized};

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
        note_difference(
            &mut status,
            report,
            known,
            Observed::Status {
                left: left.status,
                right: right.status,
            },
        )?;
    }
    if left.media_type != right.media_type {
        report.details.push(format!(
            "media type: {:?} != {:?}",
            left.media_type, right.media_type
        ));
        note_difference(
            &mut status,
            report,
            known,
            Observed::MediaType {
                left: left.media_type.as_deref(),
                right: right.media_type.as_deref(),
            },
        )?;
    }
    for header in &step.headers {
        if left.headers.get(header) != right.headers.get(header) {
            report
                .details
                .push(format!("different response header: {header}"));
            note_difference(&mut status, report, known, Observed::Header(header))?;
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
            } else {
                for difference in &diffs {
                    note_difference(
                        &mut status,
                        report,
                        known,
                        Observed::Xml {
                            left,
                            right,
                            difference,
                        },
                    )?;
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

fn note_difference(
    status: &mut Status,
    report: &mut StepReport,
    known: &mut Known,
    difference: Observed<'_>,
) -> Result<()> {
    if !known.note_expected(report, difference)? {
        *status = Status::Diff;
    } else if *status == Status::Pass {
        *status = Status::ExpectedDiff;
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    const STATUS_ALLOWANCE: &str = "
        [[differences]]
        scenario = 'p1/breaking'
        step = 'read'
        kind = 'status'
        left = 200
        right = 401
        reason = 'Basic authentication is not supported'
        ref = 'RFC-0001'
    ";

    fn step() -> Step {
        toml::from_str(
            "
            name = 'read'
            kind = 'http'
            identity = 'anonymous'
            request = { method = 'GET', path = '/source' }
            body = { kind = 'ignore' }
            ",
        )
        .unwrap()
    }

    fn response(status: u16, media_type: &str) -> Response {
        Response {
            status,
            media_type: Some(media_type.to_owned()),
            headers: Default::default(),
            md5: String::new(),
            size: 0,
            body: None,
        }
    }

    fn compare_status(step: &Step, left: &Response, right: &Response, catalog: &str) -> Status {
        let mut report = StepReport::new("p1/breaking", &step.name);
        let mut known = Known::parse(catalog).unwrap();
        let rewrites = Rewrites::default();
        let lhs = normalize(step, left, &rewrites).unwrap();
        let rhs = normalize(step, right, &rewrites).unwrap();
        compare(
            &mut report,
            step,
            left,
            right,
            lhs.as_ref().zip(rhs.as_ref()),
            &mut known,
        )
        .unwrap();
        report.status
    }

    #[test]
    fn status_allowance_is_exact_and_directional() {
        let step = step();
        for (left, right, catalog, expected) in [
            (200, 401, "", Status::Diff),
            (200, 401, STATUS_ALLOWANCE, Status::ExpectedDiff),
            (200, 403, STATUS_ALLOWANCE, Status::Diff),
            (201, 401, STATUS_ALLOWANCE, Status::Diff),
            (401, 200, STATUS_ALLOWANCE, Status::Diff),
        ] {
            let lhs = response(left, "text/plain");
            let rhs = response(right, "text/plain");
            assert_eq!(
                compare_status(&step, &lhs, &rhs, catalog),
                expected,
                "{left} -> {right}; catalog: {catalog}"
            );
        }
    }

    #[test]
    fn non_xml_allowances_only_cover_their_own_differences() {
        let mut step = step();
        step.headers = vec!["x-origin".into(), "x-policy".into()];
        let lhs = response(200, "text/plain");
        let mut rhs = response(401, "application/xml");
        rhs.headers.insert("x-origin".into(), vec!["target".into()]);
        let catalog = format!(
            "
            {STATUS_ALLOWANCE}
            [[differences]]
            scenario = 'p1/breaking'
            step = 'read'
            kind = 'media-type'
            left = 'text/plain'
            right = 'application/xml'
            reason = 'Different error representation'
            ref = 'RFC-0001'

            [[differences]]
            scenario = 'p1/breaking'
            step = 'read'
            kind = 'header'
            header = 'X-Origin'
            reason = 'Identifies the implementation'
            ref = 'RFC-0001'
            "
        );
        assert_eq!(
            compare_status(&step, &lhs, &rhs, STATUS_ALLOWANCE),
            Status::Diff
        );
        assert_eq!(
            compare_status(&step, &lhs, &rhs, &catalog),
            Status::ExpectedDiff
        );
        rhs.media_type = Some("text/html".to_owned());
        assert_eq!(compare_status(&step, &lhs, &rhs, &catalog), Status::Diff);
        rhs.media_type = Some("application/xml".to_owned());
        rhs.headers
            .insert("x-policy".into(), vec!["changed".into()]);
        assert_eq!(compare_status(&step, &lhs, &rhs, &catalog), Status::Diff);
    }

    #[test]
    fn canonical_xml_mismatch_with_no_structural_differences_passes() {
        let mut step = step();
        step.body = Body::Xml(xml::Options::default());
        let mut response = response(403, "application/xml");
        let body = b"<status><summary>admin rights are required</summary></status>";
        response.body = Some(body.to_vec());
        let normalize_with_login = |login: &str| {
            normalize(
                &step,
                &response,
                &Rewrites {
                    logins: [("admin".to_owned(), login.to_owned())].into(),
                    ..Rewrites::default()
                },
            )
            .unwrap()
            .unwrap()
        };
        let left = normalize_with_login("Admin");
        let right = normalize_with_login("admin");
        assert_ne!(left.canonical, right.canonical);

        let mut report = StepReport::new("p1/breaking", &step.name);
        compare(
            &mut report,
            &step,
            &response,
            &response,
            Some((&left, &right)),
            &mut Known::parse("").unwrap(),
        )
        .unwrap();
        assert_eq!(report.status, Status::Pass, "{:?}", report.xml_differences);
        assert!(report.xml_differences.is_empty());
    }

    #[test]
    fn legacy_xml_allowance_works_but_cannot_excuse_hdrmd5() {
        let mut step = step();
        step.body = Body::Xml(xml::Options::default());
        let mut lhs = response(200, "application/xml");
        lhs.body = Some(b"<bdep hdrmd5='a' release='1'/>".to_vec());
        let mut rhs = response(401, "application/xml");
        rhs.body = Some(b"<bdep hdrmd5='a' release='2'/>".to_vec());
        let catalog = format!(
            "
            {STATUS_ALLOWANCE}
            [[differences]]
            scenario = 'p1/breaking'
            step = 'read'
            selector = '/bdep/@release'
            reason = 'Different package release'
            ref = 'RFC-0001'

            [[differences]]
            scenario = 'p1/breaking'
            step = 'read'
            selector = '/bdep/@hdrmd5'
            reason = 'Cannot excuse this checksum'
            ref = 'RFC-0001'
            "
        );
        assert_eq!(
            compare_status(&step, &lhs, &rhs, &catalog),
            Status::ExpectedDiff
        );
        rhs.body = Some(b"<bdep hdrmd5='b' release='2'/>".to_vec());
        assert_eq!(
            compare_status(&step, &lhs, &rhs, &catalog),
            Status::ChecksumMismatch
        );
    }

    #[test]
    fn workerstatus_allows_only_registered_missing_daemons() {
        const CATALOG: &str = include_str!("../known-differences.toml");
        const ORACLE: &[u8] =
            include_bytes!("../recordings/upstream/p1/breaking/011-workers.body.xml");
        const PUBLISHER: &str = r#"<daemon type="publisher" state="running" starttime="1"/>"#;

        let scenario: crate::scenario::Scenario =
            toml::from_str(include_str!("../scenarios/p1/breaking.toml")).unwrap();
        let step = scenario
            .steps
            .iter()
            .find(|step| step.name == "workers")
            .expect("p1/breaking must probe worker status");
        let mut left = response(200, "application/xml");
        left.body = Some(ORACLE.to_vec());

        for (case, i586_state, publisher, expected) in [
            (
                "only the two source service daemons are missing",
                "running",
                PUBLISHER,
                Status::ExpectedDiff,
            ),
            ("publisher is also missing", "running", "", Status::Diff),
            (
                "i586 scheduler is still booting",
                "booting",
                PUBLISHER,
                Status::Diff,
            ),
        ] {
            let mut right = response(200, "application/xml");
            right.body = Some(
                format!(
                    r#"<workerstatus clients="2">
  <idle workerid="obsr-dev-control-plane" hostarch="x86_64"/>
  <idle workerid="obsr-dev-worker" hostarch="x86_64"/>
  <waiting arch="i586" jobs="0"/>
  <waiting arch="x86_64" jobs="0"/>
  <blocked arch="i586" jobs="0"/>
  <blocked arch="x86_64" jobs="0"/>
  <buildavg arch="i586" buildavg="1200"/>
  <buildavg arch="x86_64" buildavg="1200"/>
  <partition>
    <daemon type="srcserver" state="running" starttime="1"/>
    <daemon type="scheduler" arch="i586" state="{i586_state}" starttime="1">
      <queue high="0" med="0" low="0" next="0"/>
    </daemon>
    <daemon type="scheduler" arch="x86_64" state="running" starttime="1">
      <queue high="0" med="0" low="0" next="0"/>
    </daemon>
    <daemon type="repserver" state="running" starttime="1"/>
    <daemon type="dispatcher" state="running" starttime="1"/>
    {publisher}
    <daemon type="signer" state="running" starttime="1"/>
  </partition>
</workerstatus>"#
                )
                .into_bytes(),
            );
            assert_eq!(
                compare_status(step, &left, &right, CATALOG),
                expected,
                "{case}"
            );
        }
    }

    #[test]
    fn hdrmd5_mask_is_rejected() {
        let options: xml::Options = toml::from_str("mask = ['/buildinfo/bdep/@hdrmd5']").unwrap();
        let error = options.validate().unwrap_err();
        assert!(error.to_string().contains("strict checksum"), "{error}");
    }
}
