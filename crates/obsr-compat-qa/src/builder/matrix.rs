//! Evaluate only the exact rollout lanes declared by the operator.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail, ensure};
use serde::{Deserialize, Serialize};

use super::compare;
use super::local_qualify::{self, Scope};
use super::report::{GroupReport, Report};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    schema_version: u32,
    targets: Vec<Target>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Target {
    arch: String,
    backend: Backend,
    formats: Vec<Format>,
    pool: Option<String>,
    profile: Option<String>,
    unavailable: Option<String>,
}

#[derive(Clone, Copy, Deserialize, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
enum Backend {
    ServerKvm,
    PodUserns,
    PodKata,
    LocalPodman,
    LocalKvm,
}

impl Backend {
    fn as_str(self) -> &'static str {
        match self {
            Self::ServerKvm => "server-kvm",
            Self::PodUserns => "pod-userns",
            Self::PodKata => "pod-kata",
            Self::LocalPodman => "local-podman",
            Self::LocalKvm => "local-kvm",
        }
    }

    fn profile_prefix(self, format: Format) -> Option<&'static str> {
        match self {
            Self::ServerKvm if format == Format::Rpm => Some("kvm:"),
            Self::LocalPodman => Some("podman:"),
            Self::LocalKvm => Some("kvm:"),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Deserialize, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
enum Format {
    Rpm,
    Deb,
    Arch,
    Apk,
}

impl Format {
    fn as_str(self) -> &'static str {
        match self {
            Self::Rpm => "rpm",
            Self::Deb => "deb",
            Self::Arch => "arch",
            Self::Apk => "apk",
        }
    }
}

#[derive(Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Status {
    Qualified,
    Rejected,
    NotCovered,
}

#[derive(Serialize)]
struct Row<'a> {
    format: Format,
    arch: &'a str,
    backend: Backend,
    pool: Option<&'a str>,
    profile: Option<&'a str>,
    status: Status,
    reason: String,
    reports: Vec<Match<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    local: Option<LocalBinding<'a>>,
}

#[derive(Serialize)]
struct Match<'a> {
    bundle: &'a Path,
    // Includes the complete version/configuration/image binding and verdict.
    group: &'a GroupReport,
    #[serde(skip)]
    report: &'a Report,
}

#[derive(Serialize)]
struct LocalBinding<'a> {
    scope: Scope,
    osc_sha256: &'a str,
}

#[derive(Serialize)]
struct Invalid<'a> {
    bundle: &'a Path,
    status: Status,
    errors: Vec<&'a str>,
}

#[derive(Serialize)]
struct MatrixReport<'a> {
    schema_version: u32,
    combinations: Vec<Row<'a>>,
    invalid_bundles: Vec<Invalid<'a>>,
}

pub(super) fn matrix(config: &Path, bundles: &[PathBuf], out: &Path) -> Result<bool> {
    let text = fs::read_to_string(config).with_context(|| format!("read {}", config.display()))?;
    let config: Config =
        toml::from_str(&text).with_context(|| format!("decode {}", config.display()))?;
    config.validate()?;
    let mut assessed = BTreeMap::new();
    for bundle in bundles {
        assessed
            .entry(bundle.as_path())
            .or_insert_with(|| compare::assess(bundle));
    }
    let invalid_bundles = assessed
        .iter()
        .filter_map(|(bundle, report)| {
            let errors: Vec<_> = local_qualify::unattributed_errors(report).collect();
            (!errors.is_empty()).then_some(Invalid {
                bundle,
                status: Status::Rejected,
                errors,
            })
        })
        .collect::<Vec<_>>();
    let reports: Vec<_> = bundles
        .iter()
        .map(|bundle| (bundle.as_path(), &assessed[bundle.as_path()]))
        .collect();
    let mut success = invalid_bundles.is_empty();
    let mut combinations = Vec::new();
    for target in &config.targets {
        for &format in &target.formats {
            let row = assess(target, format, &reports);
            success &= row.status != Status::Rejected;
            combinations.push(row);
        }
    }
    let report = MatrixReport {
        schema_version: 1,
        combinations,
        invalid_bundles,
    };
    local_qualify::write_json(out, &report, None)?;
    for row in &report.combinations {
        if row.status == Status::NotCovered {
            println!(
                "{}/{}/{}: {}",
                row.format.as_str(),
                row.arch,
                row.backend.as_str(),
                row.reason
            );
        }
    }
    Ok(success)
}

impl Config {
    fn validate(&self) -> Result<()> {
        ensure!(
            self.schema_version == 1,
            "unsupported matrix schema version"
        );
        ensure!(!self.targets.is_empty(), "matrix has no targets");
        let mut combinations = BTreeSet::new();
        let mut identities = BTreeSet::new();
        for target in &self.targets {
            ensure!(
                !target.arch.is_empty()
                    && target
                        .arch
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
                    && !target.formats.is_empty(),
                "matrix target needs an exact architecture and at least one format"
            );
            for &format in &target.formats {
                ensure!(
                    combinations.insert((&target.arch, target.backend, format)),
                    "duplicate matrix target {}/{}/{}",
                    format.as_str(),
                    target.arch,
                    target.backend.as_str()
                );
                match (&target.unavailable, &target.pool, &target.profile) {
                    (Some(reason), None, None) if !reason.trim().is_empty() => {}
                    (None, Some(pool), Some(profile))
                        if !pool.is_empty() && pool.trim() == pool =>
                    {
                        let prefix = target
                            .backend
                            .profile_prefix(format)
                            .context("matrix target has no rollout control path")?;
                        ensure!(
                            local_qualify::matches_profile(profile, prefix),
                            "matrix target needs an exact {prefix}SHA-256 profile"
                        );
                        ensure!(
                            identities.insert((&target.arch, format, pool, profile)),
                            "the same replay identity cannot cover two matrix targets"
                        );
                    }
                    _ => {
                        bail!(
                            "matrix target needs an unavailable reason or an exact pool and profile"
                        )
                    }
                }
            }
        }
        Ok(())
    }
}

fn assess<'a>(target: &'a Target, format: Format, reports: &[(&'a Path, &'a Report)]) -> Row<'a> {
    let mut row = Row {
        format,
        arch: &target.arch,
        backend: target.backend,
        pool: target.pool.as_deref(),
        profile: target.profile.as_deref(),
        status: Status::NotCovered,
        reason: String::new(),
        reports: Vec::new(),
        local: None,
    };
    if let Some(reason) = &target.unavailable {
        row.reason = format!("NOT RUN: {reason}");
        return row;
    }
    for &(bundle, report) in reports {
        row.reports.extend(
            report
                .groups
                .iter()
                .filter(|group| {
                    group.key.format == format.as_str()
                        && group.key.arch == target.arch
                        && row.pool == Some(group.key.pool.as_str())
                        && row.profile == Some(group.key.profile.as_str())
                })
                .map(|group| Match {
                    bundle,
                    group,
                    report,
                }),
        );
    }
    let matched = match row.reports.as_slice() {
        [] => {
            row.reason = "NOT RUN: no report for the exact pool and profile".to_owned();
            return row;
        }
        [matched] => matched,
        _ => {
            row.status = Status::Rejected;
            row.reason = "multiple M0 reports for the same matrix combination".to_owned();
            return row;
        }
    };
    let result = match row.backend {
        Backend::LocalPodman | Backend::LocalKvm => {
            local_qualify::project(matched.report, matched.group).map(|projection| {
                Some(LocalBinding {
                    scope: projection.scope,
                    osc_sha256: projection.candidate,
                })
            })
        }
        _ => local_qualify::require_ready(matched.report, matched.group).map(|()| None),
    };
    match result {
        Ok(binding) => {
            row.status = Status::Qualified;
            row.reason = "exact M0 group passed the promotion gate".to_owned();
            row.local = binding;
        }
        Err(error) => {
            row.status = Status::Rejected;
            row.reason = format!("{error:#}");
        }
    }
    row
}
