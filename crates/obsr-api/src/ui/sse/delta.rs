//! Canonical build matrices shared by the REST and event views.

use std::{collections::BTreeMap, io, sync::Arc};

use axum::response::sse::Event;
use obsr_model::{
    types,
    xml::{ResultList, result::ResultEntry},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use utoipa::ToSchema;

// The XML vocabulary is open. The UI has a closed set of states (and colors),
// so newer backend codes are displayed as unknown until the UI supports them.
macro_rules! status_codes {
    ($name:ident, $($code:ident),+ $(,)?) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
        #[serde(rename_all = "lowercase")]
        pub(crate) enum $name { $($code),+ }

        impl From<types::$name> for $name {
            fn from(value: types::$name) -> Self {
                match value {
                    $(types::$name::$code => Self::$code,)+
                    types::$name::Other(_) => Self::Unknown,
                }
            }
        }

        impl From<$name> for types::$name {
            fn from(value: $name) -> Self {
                match value { $($name::$code => Self::$code,)+ }
            }
        }
    };
}

status_codes!(
    PackageCode,
    Unresolvable,
    Succeeded,
    Failed,
    Broken,
    Disabled,
    Excluded,
    Blocked,
    Locked,
    Unknown,
    Scheduled,
    Dispatching,
    Building,
    Signing,
    Finished,
    Deleting
);
status_codes!(
    RepoStateCode,
    Unknown,
    Broken,
    Scheduling,
    Blocked,
    Building,
    Finished,
    Publishing,
    Published,
    Unpublished,
    PublishFailed
);

#[derive(Debug, PartialEq, Eq, Serialize, ToSchema)]
pub(crate) struct TargetEvent {
    repository: String,
    arch: String,
    state: RepoStateCode,
    #[schema(required)]
    details: Option<String>,
    dirty: bool,
}

impl TargetEvent {
    fn key(&self) -> (&str, &str) {
        (&self.repository, &self.arch)
    }
}

#[derive(Serialize, ToSchema)]
pub(crate) struct ResultEvent<'a> {
    repository: &'a str,
    arch: &'a str,
    package: &'a str,
    /// Null clears a cell whose package no longer builds on this target.
    #[schema(required)]
    code: Option<PackageCode>,
    #[schema(required)]
    details: Option<&'a str>,
}

/// Fetch a new matrix, then subscribe from its cursor.
#[derive(Serialize, ToSchema)]
pub(crate) struct ResetEvent<'a> {
    cursor: &'a str,
}

#[derive(Serialize, ToSchema)]
struct ResultRow {
    package: String,
    /// One cell per target, in targets order; null means no status.
    codes: Vec<Option<PackageCode>>,
    /// Sparse status explanations keyed by zero-based target index.
    details: BTreeMap<usize, String>,
}

#[derive(Serialize, ToSchema)]
pub(crate) struct ResultMatrix {
    cursor: String,
    targets: Vec<TargetEvent>,
    rows: Vec<ResultRow>,
}

#[derive(Serialize, ToSchema)]
struct TargetSummary {
    #[serde(flatten)]
    target: TargetEvent,
    counts: BTreeMap<PackageCode, usize>,
}

#[derive(Serialize, ToSchema)]
pub(crate) struct ResultSummary {
    cursor: String,
    targets: Vec<TargetSummary>,
}

#[derive(PartialEq, Eq)]
struct Job {
    worker: Option<String>,
    started_at: Option<u64>,
}

pub(crate) struct Cell {
    pub(crate) code: PackageCode,
    pub(crate) details: Option<String>,
    pub(crate) worker: Option<String>,
    pub(crate) started_at: Option<u64>,
}

pub(crate) struct Snapshot {
    pub(crate) matrix: ResultMatrix,
    // Jobs are sparse and private to the separately authorized log streams.
    jobs: BTreeMap<usize, BTreeMap<String, Job>>,
}

// Feed canonical JSON directly into SHA-256 without buffering a second matrix.
#[derive(Default)]
struct Fingerprint(Sha256);

impl io::Write for Fingerprint {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.update(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn cursor(targets: &[TargetEvent], rows: &[ResultRow]) -> String {
    let mut hash = Fingerprint::default();
    serde_json::to_writer(&mut hash, &(targets, rows))
        .expect("build matrices contain only JSON scalars and integer map keys");
    use base64::prelude::{BASE64_URL_SAFE_NO_PAD, Engine as _};
    BASE64_URL_SAFE_NO_PAD.encode(hash.0.finalize())
}

impl Snapshot {
    pub(crate) fn new(mut list: ResultList) -> Self {
        list.results
            .sort_unstable_by(|a, b| (&a.repository, &a.arch).cmp(&(&b.repository, &b.arch)));
        let width = list.results.len();
        let mut targets = Vec::with_capacity(width);
        let mut rows = BTreeMap::new();
        let mut jobs = BTreeMap::<usize, BTreeMap<String, Job>>::new();
        for (column, target) in list.results.into_iter().enumerate() {
            targets.push(TargetEvent {
                repository: target.repository.into(),
                arch: target.arch.into(),
                state: target
                    .code
                    .or(target.state)
                    .map_or(RepoStateCode::Unknown, Into::into),
                details: target.details,
                dirty: target.dirty.unwrap_or_default(),
            });
            for entry in target.entries {
                let ResultEntry::Status(mut status) = entry else {
                    continue;
                };
                let Some(package) = status.package else {
                    continue;
                };
                if status.worker_id.is_some() || status.start_time.is_some() {
                    jobs.entry(column).or_default().insert(
                        package.to_string(),
                        Job {
                            worker: status.worker_id,
                            started_at: status.start_time,
                        },
                    );
                }
                let (codes, explanations) = rows
                    .entry(String::from(package))
                    .or_insert_with(|| (vec![None; width], BTreeMap::new()));
                codes[column] = status.code.map(PackageCode::from);
                if !status.details.is_empty() {
                    let details = if status.details.len() == 1 {
                        status.details.remove(0)
                    } else {
                        status.details.join("\n")
                    };
                    explanations.insert(column, details);
                }
            }
        }
        let rows: Vec<_> = rows
            .into_iter()
            .map(|(package, (codes, details))| ResultRow {
                package,
                codes,
                details,
            })
            .collect();
        Self {
            matrix: ResultMatrix {
                cursor: cursor(&targets, &rows),
                targets,
                rows,
            },
            jobs,
        }
    }

    pub(crate) fn cursor(&self) -> &str {
        &self.matrix.cursor
    }

    pub(super) fn unchanged(&self, previous: &Self) -> bool {
        self.cursor() == previous.cursor() && self.jobs == previous.jobs
    }

    fn row(&self, package: &str) -> Option<&ResultRow> {
        let rows = &self.matrix.rows;
        rows.binary_search_by(|row| row.package.as_str().cmp(package))
            .ok()
            .map(|i| &rows[i])
    }

    /// A package page may have loaded either the full matrix or just its row.
    pub(crate) fn matches(&self, since: &str, package: Option<&str>) -> bool {
        if self.cursor() == since {
            return true;
        }
        let Some(name) = package else { return false };
        if since.is_empty() {
            return false;
        }
        let row = self.row(name);
        let targets = &self.matrix.targets;
        if cursor(targets, row.map_or(&[], std::slice::from_ref)) == since {
            return true;
        }
        // The backend fills absent statuses with `unknown` when a package
        // was explicitly requested, unlike the sparse project-wide result.
        if row.is_some_and(|row| !row.codes.contains(&None)) {
            return false;
        }
        let projected = ResultRow {
            package: name.to_owned(),
            codes: (0..targets.len())
                .map(|i| Some(row.and_then(|r| r.codes[i]).unwrap_or(PackageCode::Unknown)))
                .collect(),
            details: row.map(|r| r.details.clone()).unwrap_or_default(),
        };
        cursor(targets, &[projected]) == since
    }

    pub(crate) fn cell(&self, repository: &str, arch: &str, package: &str) -> Option<Cell> {
        let column = self
            .matrix
            .targets
            .binary_search_by(|target| target.key().cmp(&(repository, arch)))
            .ok()?;
        let row = self.row(package)?;
        let job = self.jobs.get(&column).and_then(|jobs| jobs.get(package));
        Some(Cell {
            code: row.codes[column]?,
            details: row.details.get(&column).cloned(),
            worker: job.and_then(|job| job.worker.clone()),
            started_at: job.and_then(|job| job.started_at),
        })
    }

    pub(crate) fn summary(self) -> ResultSummary {
        let mut targets: Vec<_> = self
            .matrix
            .targets
            .into_iter()
            .map(|target| TargetSummary {
                target,
                counts: BTreeMap::new(),
            })
            .collect();
        for row in self.matrix.rows {
            for (target, code) in targets.iter_mut().zip(row.codes) {
                if let Some(code) = code {
                    *target.counts.entry(code).or_default() += 1;
                }
            }
        }
        ResultSummary {
            cursor: self.matrix.cursor,
            targets,
        }
    }

    /// Charge sparse maps conservatively for partially filled B-tree nodes.
    pub(super) fn retained_bytes(&self) -> usize {
        let mut bytes = size_of::<Self>()
            + self.matrix.cursor.capacity()
            + self.matrix.targets.capacity() * size_of::<TargetEvent>()
            + self.matrix.rows.capacity() * size_of::<ResultRow>();
        for target in &self.matrix.targets {
            bytes += target.repository.capacity()
                + target.arch.capacity()
                + target.details.as_ref().map_or(0, String::capacity);
        }
        for row in &self.matrix.rows {
            bytes +=
                row.package.capacity() + row.codes.capacity() * size_of::<Option<PackageCode>>();
            for details in row.details.values() {
                bytes += 512 + details.capacity();
            }
        }
        for jobs in self.jobs.values() {
            bytes += 512;
            for (package, job) in jobs {
                bytes +=
                    1024 + package.capacity() + job.worker.as_ref().map_or(0, String::capacity);
            }
        }
        bytes
    }
}

const MAX_CHANGED_CELLS: usize = 500;

enum Change {
    Reset,
    Target(usize),
    Cell(usize, usize),
}

/// One shared diff per refresh. Indices reference the new snapshot and avoid
/// copying package names or details into each subscriber's queue.
pub(crate) struct Update {
    pub(crate) current: Arc<Snapshot>,
    pub(crate) previous: Option<String>,
    changes: Vec<Change>,
}

impl Update {
    pub(crate) fn new(current: Arc<Snapshot>, previous: Option<&Snapshot>) -> Self {
        let changes = previous
            .and_then(|old| diff(&old.matrix, &current.matrix))
            .unwrap_or_else(|| vec![Change::Reset]);
        Self {
            current,
            previous: previous.map(|old| old.cursor().to_owned()),
            changes,
        }
    }

    pub(crate) fn events(&self, package: Option<&str>) -> std::vec::IntoIter<Event> {
        let matrix = &self.current.matrix;
        let mut events = Vec::new();
        for change in &self.changes {
            let event = match *change {
                Change::Reset => Event::default().event("reset").json_data(ResetEvent {
                    cursor: &matrix.cursor,
                }),
                Change::Target(i) => Event::default()
                    .event("target")
                    .json_data(&matrix.targets[i]),
                Change::Cell(i, column) => {
                    let row = &matrix.rows[i];
                    if package.is_some_and(|name| name != row.package) {
                        continue;
                    }
                    let target = &matrix.targets[column];
                    Event::default().event("result").json_data(ResultEvent {
                        repository: &target.repository,
                        arch: &target.arch,
                        package: &row.package,
                        code: row.codes[column],
                        details: row.details.get(&column).map(String::as_str),
                    })
                }
            }
            .expect("result events contain only JSON scalar values");
            events.push(event);
        }
        // Do not acknowledge a partial batch if EventSource disconnects mid-diff.
        if let Some(last) = events.pop() {
            events.push(last.id(&matrix.cursor));
        } else if package.is_some() && !self.changes.is_empty() {
            // Advance EventSource's reconnect cursor without dispatching a
            // message when only other packages changed.
            events.push(Event::default().id(&matrix.cursor));
        }
        events.into_iter()
    }
}

fn diff(old: &ResultMatrix, new: &ResultMatrix) -> Option<Vec<Change>> {
    if old.targets.len() != new.targets.len() || old.rows.len() != new.rows.len() {
        return None;
    }
    let mut changes = Vec::new();
    for (i, (before, after)) in old.targets.iter().zip(&new.targets).enumerate() {
        if before.key() != after.key() {
            return None;
        }
        if before != after {
            changes.push(Change::Target(i));
        }
    }
    let mut cells = 0;
    for (i, (before, after)) in old.rows.iter().zip(&new.rows).enumerate() {
        if before.package != after.package {
            return None;
        }
        if before.codes == after.codes && before.details == after.details {
            continue;
        }
        for column in 0..new.targets.len() {
            if before.codes[column] != after.codes[column]
                || before.details.get(&column) != after.details.get(&column)
            {
                cells += 1;
                if cells > MAX_CHANGED_CELLS {
                    return None;
                }
                changes.push(Change::Cell(i, column));
            }
        }
    }
    Some(changes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ui_codes_follow_obs_wire_spellings() {
        use types::PackageCode as Package;
        use types::RepoStateCode as Repo;

        for code in [
            Package::Unresolvable,
            Package::Succeeded,
            Package::Failed,
            Package::Broken,
            Package::Disabled,
            Package::Excluded,
            Package::Blocked,
            Package::Locked,
            Package::Unknown,
            Package::Scheduled,
            Package::Dispatching,
            Package::Building,
            Package::Signing,
            Package::Finished,
            Package::Deleting,
        ] {
            assert_eq!(
                serde_json::json!(PackageCode::from(code.clone())),
                code.as_str()
            );
        }
        for code in [
            Repo::Unknown,
            Repo::Broken,
            Repo::Scheduling,
            Repo::Blocked,
            Repo::Building,
            Repo::Finished,
            Repo::Publishing,
            Repo::Published,
            Repo::Unpublished,
            Repo::PublishFailed,
        ] {
            assert_eq!(
                serde_json::json!(RepoStateCode::from(code.clone())),
                code.as_str()
            );
        }
        assert_eq!(
            PackageCode::from(Package::Other("new".into())),
            PackageCode::Unknown
        );
        assert_eq!(
            RepoStateCode::from(Repo::Other("new".into())),
            RepoStateCode::Unknown
        );
    }
}
