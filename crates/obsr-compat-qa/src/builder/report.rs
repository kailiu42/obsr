use std::collections::BTreeMap;
use std::fs;
use std::io::Write as _;
use std::path::Path;

use anyhow::{Context as _, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Default, Serialize)]
pub(super) struct Report {
    pub(super) schema_version: u32,
    pub(super) semantic_success: bool,
    pub(super) promotion_ready: bool,
    pub(super) errors: Vec<String>,
    pub(super) pairs: Vec<PairReport>,
    pub(super) groups: Vec<GroupReport>,
}

impl Report {
    pub(super) fn write(&self, directory: &Path) -> Result<()> {
        fs::create_dir_all(directory)
            .with_context(|| format!("create report directory {}", directory.display()))?;
        let mut file = tempfile::NamedTempFile::new_in(directory)?;
        serde_json::to_writer_pretty(file.as_file_mut(), self)?;
        writeln!(file)?;
        let destination = directory.join("builder-report.json");
        file.persist(&destination)
            .with_context(|| format!("write {}", destination.display()))?;
        Ok(())
    }
}

#[derive(Debug, Serialize)]
pub(super) struct PairReport {
    pub(super) legacy: String,
    pub(super) candidate: String,
    pub(super) legacy_run: Option<RunReference>,
    pub(super) candidate_run: Option<RunReference>,
    pub(super) group: Option<GroupKey>,
    pub(super) scenario: Option<String>,
    pub(super) errors: Vec<String>,
    pub(super) differences: Vec<Difference>,
    pub(super) normalizations: Vec<Normalization>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) raw_buildenv: Option<Sides<String>>,
    pub(super) vetoes: Vec<String>,
}

impl PairReport {
    pub(super) fn new(legacy: String, candidate: String) -> Self {
        Self {
            legacy,
            candidate,
            legacy_run: None,
            candidate_run: None,
            group: None,
            scenario: None,
            errors: Vec::new(),
            differences: Vec::new(),
            normalizations: Vec::new(),
            raw_buildenv: None,
            vetoes: Vec::new(),
        }
    }

    pub(super) fn passed(&self) -> bool {
        self.errors.is_empty() && self.differences.is_empty() && self.vetoes.is_empty()
    }
}

#[derive(Debug, Serialize)]
pub(super) struct RunReference {
    pub(super) engine: String,
    pub(super) engine_version: String,
    pub(super) run_id: String,
    pub(super) root_id: String,
    pub(super) machine: String,
    pub(super) cache: String,
    pub(super) input: BTreeMap<String, String>,
    pub(super) evidence: BTreeMap<String, String>,
    pub(super) resources: Resources,
    pub(super) statistics: Value,
    pub(super) result: Value,
}

#[derive(Debug, Serialize)]
pub(super) struct Sides<T> {
    pub(super) legacy: T,
    pub(super) candidate: T,
}

#[derive(Debug, Serialize)]
pub(super) struct Difference {
    pub(super) path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) legacy: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) candidate: Option<Value>,
}

#[derive(Debug, Serialize)]
pub(super) struct Normalization {
    pub(super) path: String,
    pub(super) reason: String,
    pub(super) expires: String,
    pub(super) legacy: Value,
    pub(super) candidate: Value,
}

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct GroupKey {
    pub(super) pool: String,
    pub(super) format: String,
    pub(super) arch: String,
    pub(super) profile: String,
    pub(super) configuration: String,
    pub(super) baseline: String,
    pub(super) legacy_version: String,
    pub(super) legacy_worker_image: Option<String>,
    pub(super) candidate_engine: String,
    pub(super) candidate_version: String,
    pub(super) candidate_worker_image: Option<String>,
    pub(super) quota: Option<String>,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub(super) struct BucketKey {
    pub(super) machine: String,
    pub(super) cache: String,
    pub(super) jobs: u64,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Resources {
    pub(super) setup_ms: u64,
    pub(super) main_ms: u64,
    pub(super) post_ms: u64,
    pub(super) total_ms: u64,
    pub(super) peak_memory_bytes: u64,
    pub(super) root_bytes: u64,
    pub(super) staging_bytes: u64,
    pub(super) host_bytes: u64,
    pub(super) jobs: u64,
}

#[derive(Debug, Serialize)]
pub(super) struct GroupReport {
    pub(super) key: GroupKey,
    pub(super) valid_pairs: usize,
    pub(super) rejected_pairs: usize,
    pub(super) required_pairs: usize,
    pub(super) fresh_baseline_installs: usize,
    pub(super) required_fresh_baseline_installs: usize,
    pub(super) missing_scenarios: Vec<&'static str>,
    pub(super) performance: Vec<Performance>,
    pub(super) promotion_ready: bool,
    pub(super) reasons: Vec<String>,
}

#[derive(Debug, Serialize)]
pub(super) struct Performance {
    pub(super) key: BucketKey,
    pub(super) pairs: usize,
    pub(super) metrics: BTreeMap<&'static str, Sides<Percentiles>>,
    pub(super) throughput: Sides<Throughput>,
    pub(super) max_p95_regression_percent: u64,
    pub(super) within_p95_gate: bool,
}

#[derive(Debug, Serialize)]
pub(super) struct Percentiles {
    pub(super) p50: u64,
    pub(super) p95: u64,
}

#[derive(Debug, Serialize)]
pub(super) struct Throughput {
    pub(super) builds: usize,
    pub(super) elapsed_ms: u128,
}

impl Performance {
    pub(super) fn measure(key: BucketKey, samples: &[(Resources, Resources)]) -> Self {
        let mut metrics = BTreeMap::new();
        for (name, read) in METRICS {
            metrics.insert(
                name,
                Sides {
                    legacy: percentiles(samples.iter().map(|(legacy, _)| read(legacy))),
                    candidate: percentiles(samples.iter().map(|(_, candidate)| read(candidate))),
                },
            );
        }
        const MAX_REGRESSION: u64 = 10;
        let duration = &metrics["total_ms"];
        let within_p95_gate = u128::from(duration.candidate.p95) * 100
            <= u128::from(duration.legacy.p95) * (100 + u128::from(MAX_REGRESSION));
        Self {
            key,
            pairs: samples.len(),
            metrics,
            throughput: Sides {
                legacy: Throughput {
                    builds: samples.len(),
                    elapsed_ms: samples.iter().map(|(a, _)| u128::from(a.total_ms)).sum(),
                },
                candidate: Throughput {
                    builds: samples.len(),
                    elapsed_ms: samples.iter().map(|(_, b)| u128::from(b.total_ms)).sum(),
                },
            },
            max_p95_regression_percent: MAX_REGRESSION,
            within_p95_gate,
        }
    }
}

type Metric = (&'static str, fn(&Resources) -> u64);

const METRICS: [Metric; 8] = [
    ("setup_ms", |r| r.setup_ms),
    ("main_ms", |r| r.main_ms),
    ("post_ms", |r| r.post_ms),
    ("total_ms", |r| r.total_ms),
    ("peak_memory_bytes", |r| r.peak_memory_bytes),
    ("root_bytes", |r| r.root_bytes),
    ("staging_bytes", |r| r.staging_bytes),
    ("host_bytes", |r| r.host_bytes),
];

fn percentiles(values: impl Iterator<Item = u64>) -> Percentiles {
    let mut values: Vec<_> = values.collect();
    values.sort_unstable();
    Percentiles {
        p50: values[values.len().div_ceil(2) - 1],
        p95: values[values.len() - 1 - values.len() / 20],
    }
}
