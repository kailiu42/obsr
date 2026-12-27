use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    fs::{self, File},
    io::Read,
    path::Path,
};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, de::DeserializeOwned};

#[path = "../src/checksum.rs"]
mod checksum;
#[path = "yocto_release/publication.rs"]
mod publication;
#[path = "yocto_release/upgrade.rs"]
mod upgrade;
#[path = "yocto_release/workflow.rs"]
mod workflow;

const MAX_CAPTURE: u64 = 16 * 1024 * 1024;
const MATRIX: [(&str, &str, bool); 5] = [
    ("kirkstone-kvm-rpm", "rpm", false),
    ("kirkstone-podman-ipk", "ipk", false),
    ("scarthgap-kvm-rpm", "rpm", true),
    ("scarthgap-kvm-ipk", "ipk", true),
    ("scarthgap-podman-rpm", "rpm", false),
];

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Night {
    schema_version: u8,
    workflow: String,
    run_id: String,
    event: String,
    /// UTC calendar day of the scheduled occurrence, not of archive creation.
    scheduled_day: u32,
}

impl Night {
    fn verify(&self) -> Result<()> {
        fn valid_id(id: &str) -> bool {
            !id.is_empty()
                && id.len() <= 128
                && id
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
        }
        ensure!(self.schema_version == 1, "unsupported nightly schema");
        ensure!(
            valid_id(&self.workflow) && valid_id(&self.run_id),
            "invalid scheduler workflow or run identity"
        );
        ensure!(
            self.event == "schedule" && self.scheduled_day > 0,
            "not a scheduled nightly occurrence"
        );
        Ok(())
    }

    fn consecutive(&self, next: &Self) -> Result<()> {
        ensure!(
            self.workflow == next.workflow,
            "different nightly workflows"
        );
        ensure!(self.run_id != next.run_id, "duplicate nightly run identity");
        ensure!(
            self.scheduled_day.checked_add(1) == Some(next.scheduled_day),
            "nightlies are not adjacent in chronological order"
        );
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Cell {
    schema_version: u8,
    run_id: String,
    cell: String,
    workflow: workflow::Workflow,
    publication: publication::Publication,
    #[serde(default)]
    upgrade: Option<upgrade::Upgrade>,
}

impl Cell {
    fn verify_workflow(
        &self,
        backend: &str,
        compositions: &mut BTreeSet<String>,
        layers: &mut BTreeSet<String>,
    ) -> Result<()> {
        self.workflow.verify()?;
        ensure!(
            self.workflow.backend == backend,
            "unexpected observed build backend"
        );
        ensure!(
            compositions.insert(self.workflow.composition.clone()),
            "composition is shared by multiple cells in the same night"
        );
        ensure!(
            layers.insert(self.workflow.layer.clone()),
            "Git layer is shared by multiple cells in the same night"
        );
        Ok(())
    }

    fn verify_publication(&self, release: &str, format: &str) -> Result<()> {
        self.publication.verify(format)?;
        for (publication, commit, changed) in [
            (
                &self.publication.baseline,
                &self.workflow.baseline_commit,
                false,
            ),
            (&self.publication.new, &self.workflow.changed_commit, true),
        ] {
            ensure!(
                publication.release == release
                    && publication.arch == self.workflow.arch
                    && publication.composition == self.workflow.composition
                    && publication.repository == self.workflow.repository
                    && publication.layer_project == self.workflow.layer
                    && &publication.source_commit == commit,
                "publication target and layer commit do not match the tested workflow"
            );
            let image = &publication.image_origin;
            ensure!(
                self.workflow
                    .has_image_origin(changed, image.plan_id, image.job, image.attempt),
                "image did not come from a successful build wave after any precise leaf replan"
            );
            let sdk = &publication.sdk_origin;
            ensure!(
                self.workflow
                    .has_origin(changed, sdk.plan_id, sdk.job, sdk.attempt),
                "SDK did not come from an observed successful build wave"
            );
        }
        Ok(())
    }

    fn verify_upgrade(&self, format: &str) -> Result<()> {
        let upgrade = self.upgrade.as_ref().context("missing QEMU/SDK evidence")?;
        upgrade.verify(format, &self.workflow.arch)?;
        ensure!(
            upgrade.baseline_image_sha256 == self.publication.baseline.image_sha256
                && upgrade.new_sdk_sha256 == self.publication.new.sdk_sha256,
            "image booted or SDK installed does not match the signed publication"
        );
        let old_leaf = self.publication.baseline.leaf()?;
        let new_leaf = self.publication.new.leaf()?;
        ensure!(
            upgrade.versions() == (old_leaf.version.as_str(), new_leaf.version.as_str())
                && self.publication.new.indexes.get(&new_leaf.arch)
                    == Some(&upgrade.feed_index_sha256),
            "guest versions or index do not match the old and new signed feeds"
        );
        Ok(())
    }
}

fn load<T: DeserializeOwned>(root: &Path, name: &str) -> Result<T> {
    let path = root.join(name);
    let meta = fs::symlink_metadata(&path).with_context(|| format!("missing {name}"))?;
    ensure!(
        meta.is_file() && (1..=MAX_CAPTURE).contains(&meta.len()),
        "{name}: not a regular evidence file within the size limit"
    );
    let file = File::open(path).with_context(|| format!("open {name}"))?;
    let mut bytes = Vec::new();
    file.take(MAX_CAPTURE + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= MAX_CAPTURE,
        "{name}: evidence exceeded size limit"
    );
    serde_json::from_slice(&bytes).map_err(|err| {
        anyhow::anyhow!(
            "{name}: invalid evidence schema at {}:{}",
            err.line(),
            err.column()
        )
    })
}

#[derive(Default)]
struct NightResult {
    upgrade: usize,
    workflow: usize,
    release_matrix: usize,
}

impl NightResult {
    fn e11(&self) -> bool {
        self.release_matrix == MATRIX.len()
    }

    fn e13(&self) -> bool {
        self.upgrade == MATRIX.iter().filter(|(_, _, guest)| *guest).count()
    }

    fn complete(&self) -> bool {
        self.e11() && self.e13() && self.workflow == MATRIX.len()
    }
}

fn observed(result: Result<()>, cell: &str, stage: &str) -> bool {
    match result {
        Ok(()) => {
            println!("{cell} {stage}: pass");
            true
        }
        Err(error) => {
            eprintln!("{cell} {stage}: not accepted: {error:#}");
            false
        }
    }
}

fn inspect(root: &Path, night: &Night) -> NightResult {
    println!(
        "workflow={} run={} scheduled_utc_day={}",
        night.workflow, night.run_id, night.scheduled_day
    );
    let mut result = NightResult::default();
    let mut compositions = BTreeSet::new();
    let mut layers = BTreeSet::new();
    for (name, format, guest) in MATRIX {
        let outcome = load::<Cell>(root, &format!("{name}.json")).and_then(|cell| {
            ensure!(
                cell.schema_version == 1 && cell.cell == name && cell.run_id == night.run_id,
                "cell schema, matrix identity or run identity mismatch"
            );
            ensure!(
                guest || cell.upgrade.is_none(),
                "unexpected guest evidence outside the E13 matrix"
            );
            Ok(cell)
        });
        let cell = match outcome {
            Ok(cell) => cell,
            Err(error) => {
                eprintln!("{name}: no usable capture: {error:#}");
                continue;
            }
        };
        let mut axes = name.split('-');
        let release = axes.next().expect("matrix cell has a release");
        let backend = axes.next().expect("matrix cell has a backend");
        let workflow = observed(
            cell.verify_workflow(backend, &mut compositions, &mut layers),
            name,
            "user flow",
        );
        let published = observed(cell.verify_publication(release, format), name, "E11");
        result.workflow += usize::from(workflow);
        result.release_matrix += usize::from(published && workflow);
        if guest && published && workflow {
            result.upgrade += usize::from(observed(cell.verify_upgrade(format), name, "E13"));
        } else if guest {
            println!("{name} E13: not verified against an accepted publication and user flow");
        }
    }
    result
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum ReviewedStatus {
    Pass,
    Fail,
    NotRun,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReviewedCase {
    case: u8,
    status: ReviewedStatus,
    run: String,
}

fn reviewed_cases(root: &Path) -> Result<BTreeMap<u8, ReviewedCase>> {
    if let Err(err) = root.join("other-cases.json").symlink_metadata()
        && err.kind() == std::io::ErrorKind::NotFound
    {
        return Ok(BTreeMap::new());
    }
    let cases: Vec<ReviewedCase> = load(root, "other-cases.json")?;
    let mut reviewed = BTreeMap::new();
    for case in cases {
        ensure!(
            matches!(case.case, 1..=10 | 12 | 14),
            "external report cannot supply E11 or E13"
        );
        let id = case
            .run
            .strip_prefix("https://github.com/kailiu42/obsr/actions/runs/")
            .context("external report must link a public OBSR Actions run")?;
        ensure!(
            (1..=20).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_digit()),
            "invalid Actions run ID"
        );
        ensure!(
            reviewed.insert(case.case, case).is_none(),
            "duplicate case in external report"
        );
    }
    Ok(reviewed)
}

fn report(pair: bool, e11: bool, e13: bool, other: &BTreeMap<u8, ReviewedCase>) {
    println!("Case | Acceptance | Evidence");
    for case in 1..=14 {
        if let Some(reviewed) = other.get(&case) {
            let status = match reviewed.status {
                ReviewedStatus::Pass => "reported pass",
                ReviewedStatus::Fail => "reported fail",
                ReviewedStatus::NotRun => "reported not run",
            };
            println!("E{case} | {status} | {}", reviewed.run);
            continue;
        }
        let (status, evidence) = match case {
            2..=4 => (
                "not verified here",
                "OBSR-390 / PR #573: checker only; live runs tracked in OBSR-621",
            ),
            11 | 13 if !pair => (
                "not accepted",
                "one checked archive cannot establish two consecutive nights",
            ),
            11 if e11 => (
                "pass",
                "two scheduled five-cell publication/user-flow matrices",
            ),
            13 if e13 => ("pass", "RPM and ipk QEMU/SDK upgrades on both nights"),
            11 | 13 => ("not accepted", "see missing or failing cells above"),
            14 => ("not verified here", "OBSR-368: separate scmsync acceptance"),
            _ => (
                "not verified here",
                "OBSR-388: separate batch/security acceptance",
            ),
        };
        println!("E{case} | {status} | {evidence}");
    }
}

#[test]
#[ignore = "requires reviewed captures from the real Yocto release nightly"]
fn check_captures() -> Result<()> {
    let first =
        env::var_os("OBSR_QA_YOCTO_RELEASE_FIRST").context("missing first evidence root")?;
    let first = Path::new(&first).canonicalize()?;
    let night: Night = load(&first, "run.json")?;
    night.verify()?;
    let second = env::var_os("OBSR_QA_YOCTO_RELEASE_SECOND").filter(|value| !value.is_empty());
    if let Some(second) = second {
        let second = Path::new(&second).canonicalize()?;
        ensure!(first != second, "both inputs are the same night directory");
        let next: Night = load(&second, "run.json")?;
        next.verify()?;
        night.consecutive(&next)?;
        let a = inspect(&first, &night);
        let b = inspect(&second, &next);
        report(
            true,
            a.e11() && b.e11(),
            a.e13() && b.e13(),
            &reviewed_cases(&second)?,
        );
        ensure!(
            a.complete() && b.complete(),
            "two-night release acceptance failed"
        );
    } else {
        let result = inspect(&first, &night);
        report(false, false, false, &reviewed_cases(&first)?);
        ensure!(result.complete(), "single-night release capture failed");
    }
    Ok(())
}

#[test]
fn consecutive_nights_require_distinct_scheduled_occurrences() -> Result<()> {
    let first = Night {
        schema_version: 1,
        workflow: "yocto-release".into(),
        run_id: "9001".into(),
        event: "schedule".into(),
        scheduled_day: 20_000,
    };
    let mut next = Night {
        run_id: "9002".into(),
        scheduled_day: 20_001,
        ..first.clone()
    };
    // A rerun with the original scheduler's ID cannot count as tomorrow's night.
    first.consecutive(&next)?;
    next.scheduled_day += 1;
    assert!(first.consecutive(&next).is_err());
    next.scheduled_day -= 1;
    next.run_id.clone_from(&first.run_id);
    assert!(first.consecutive(&next).is_err());
    next.event = "workflow_dispatch".into();
    assert!(next.verify().is_err());
    Ok(())
}

#[test]
fn missing_capture_matrix_cannot_be_accepted() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let night = Night {
        schema_version: 1,
        workflow: "yocto-release".into(),
        run_id: "9001".into(),
        event: "schedule".into(),
        scheduled_day: 20_000,
    };
    let result = inspect(dir.path(), &night);
    assert!(!result.e11() && !result.e13() && !result.complete());
    Ok(())
}
