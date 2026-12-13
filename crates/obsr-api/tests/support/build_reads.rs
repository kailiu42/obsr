//! Mutable build snapshots, binary fixtures, and a log timeline shared across API replicas.

use std::{collections::HashMap, sync::Mutex, time::UNIX_EPOCH};

use bytes::Bytes;
use futures_util::{future::BoxFuture, stream};
use obsr_api::build::{BuildReadError, BuildReads, LiveChunk, LogBody};
use obsr_backend::{
    BackendErrorKind, ByteRange, ContentRange, Download, DownloadBody, LogEntry, LogSelect,
    RepositoryFile, ResultQuery,
};
use obsr_db::build::{
    binaries::{Binary, FullBinary},
    jobs::JobAttempt,
};
use obsr_model::{
    types::{Attempt, FileName, JobId, MultibuildName, ProjectName, Prp, Prpa, RepoName},
    xml::{
        ResultList,
        result::{BuildRepoStatus, ResultEntry},
    },
};

type BuildFileKey = (Prpa, Option<MultibuildName>, FileName);
type PackageKey = (Prpa, MultibuildName);

#[derive(Clone, Debug)]
struct BuildFileFixture {
    file: TestFile,
    resolved_name: Option<FileName>,
}

/// Filters passed to the repository archive read, in request order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepositoryCpioCall {
    pub target: Prpa,
    pub binaries: Vec<String>,
    pub modules: Vec<String>,
}

/// Filters passed to a package archive read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackageCpioCall {
    pub target: Prpa,
    pub package: MultibuildName,
    pub binaries: Vec<FileName>,
}

/// The repository and path passed to a configuration read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuildConfigCall {
    pub target: Prp,
    pub path: Option<Vec<Prp>>,
}

#[derive(Default)]
pub struct FakeBuildReads {
    current: Mutex<ResultList>,
    lastbuild: Mutex<ResultList>,
    queries: Mutex<Vec<ResultQuery>>,
    repository_states: Mutex<HashMap<Prpa, BuildRepoStatus>>,
    live: Mutex<Option<LiveChunk>>,
    last: Mutex<Option<Bytes>>,
    succeeded: Mutex<Option<Bytes>>,
    binaries: Mutex<HashMap<PackageKey, Vec<Binary>>>,
    full: Mutex<HashMap<Prpa, Vec<FullBinary>>>,
    files: Mutex<HashMap<BuildFileKey, BuildFileFixture>>,
    repository_cpio: Mutex<HashMap<Prpa, Bytes>>,
    package_cpio: Mutex<HashMap<PackageKey, Bytes>>,
    build_configs: Mutex<HashMap<Prp, String>>,
    repository_cpio_calls: Mutex<Vec<RepositoryCpioCall>>,
    package_cpio_calls: Mutex<Vec<PackageCpioCall>>,
    build_config_calls: Mutex<Vec<BuildConfigCall>>,
}

impl FakeBuildReads {
    pub fn set_results(&self, results: ResultList) {
        *self.current.lock().expect("current results lock") = results;
    }

    pub fn set_lastbuild(&self, results: ResultList) {
        *self.lastbuild.lock().expect("last build lock") = results;
    }

    pub fn status_calls(&self) -> usize {
        self.queries.lock().expect("query lock").len()
    }

    pub fn queries(&self) -> Vec<ResultQuery> {
        self.queries.lock().expect("query lock").clone()
    }

    pub fn set_repository_status(&self, target: Prpa, status: BuildRepoStatus) {
        self.repository_states
            .lock()
            .expect("repository states lock")
            .insert(target, status);
    }

    pub fn set_binaries(&self, target: Prpa, package: MultibuildName, binaries: Vec<Binary>) {
        self.binaries
            .lock()
            .expect("binary index lock")
            .insert((target, package), binaries);
    }

    pub fn set_repository(&self, target: Prpa, binaries: Vec<FullBinary>) {
        self.full
            .lock()
            .expect("full index lock")
            .insert(target, binaries);
    }

    pub fn set_file(
        &self,
        target: Prpa,
        package: Option<MultibuildName>,
        name: FileName,
        bytes: &'static [u8],
    ) {
        self.files.lock().expect("build files lock").insert(
            (target, package, name),
            BuildFileFixture {
                file: TestFile(Bytes::from_static(bytes)),
                resolved_name: None,
            },
        );
    }

    /// Serves a repository file under a different requested name.
    pub fn put_repository_alias(
        &self,
        target: Prpa,
        requested: FileName,
        resolved: FileName,
        bytes: &'static [u8],
    ) {
        self.files.lock().expect("build files lock").insert(
            (target, None, requested),
            BuildFileFixture {
                file: TestFile(Bytes::from_static(bytes)),
                resolved_name: Some(resolved),
            },
        );
    }

    fn file(
        &self,
        target: &Prpa,
        package: Option<&MultibuildName>,
        name: &FileName,
    ) -> Result<BuildFileFixture, BuildReadError> {
        self.files
            .lock()
            .expect("build files lock")
            .get(&(target.clone(), package.cloned(), name.clone()))
            .cloned()
            .ok_or(BuildReadError::Kind(BackendErrorKind::NotFound))
    }

    /// Sets the streamed archive returned for a repository target.
    pub fn set_repository_cpio(&self, target: Prpa, bytes: &'static [u8]) {
        self.repository_cpio
            .lock()
            .expect("repository cpio lock")
            .insert(target, Bytes::from_static(bytes));
    }

    /// Sets the streamed archive returned for a package or flavor.
    pub fn set_package_cpio(&self, target: Prpa, package: MultibuildName, bytes: &'static [u8]) {
        self.package_cpio
            .lock()
            .expect("package cpio lock")
            .insert((target, package), Bytes::from_static(bytes));
    }

    /// Sets the configuration returned for a project and repository.
    pub fn set_build_config(&self, target: Prp, config: &str) {
        self.build_configs
            .lock()
            .expect("build config lock")
            .insert(target, config.to_owned());
    }

    /// Returns the repository archive calls in arrival order.
    pub fn repository_cpio_calls(&self) -> Vec<RepositoryCpioCall> {
        self.repository_cpio_calls
            .lock()
            .expect("repository cpio calls lock")
            .clone()
    }

    /// Returns the package archive calls in arrival order.
    pub fn package_cpio_calls(&self) -> Vec<PackageCpioCall> {
        self.package_cpio_calls
            .lock()
            .expect("package cpio calls lock")
            .clone()
    }

    /// Returns the configuration calls in arrival order.
    pub fn build_config_calls(&self) -> Vec<BuildConfigCall> {
        self.build_config_calls
            .lock()
            .expect("build config calls lock")
            .clone()
    }

    pub fn set_live(&self, attempt: u32, offset: u64, bytes: &[u8]) {
        self.set_live_chunk(attempt, offset, bytes, Some(offset + bytes.len() as u64));
    }

    pub fn set_live_unknown_end(&self, attempt: u32, offset: u64, bytes: &[u8]) {
        self.set_live_chunk(attempt, offset, bytes, None);
    }

    fn set_live_chunk(&self, attempt: u32, offset: u64, bytes: &[u8], end: Option<u64>) {
        *self.live.lock().expect("live log lock") = Some(LiveChunk {
            job: JobAttempt {
                id: JobId::new(1),
                attempt: Attempt::new(attempt),
            },
            offset,
            data: bytes.to_vec(),
            end,
        });
    }

    pub fn end_live(&self) {
        *self.live.lock().expect("live log lock") = None;
    }

    pub fn set_archive(&self, which: LogSelect, bytes: &[u8]) {
        *self.archive(which).lock().expect("archive lock") = Some(Bytes::copy_from_slice(bytes));
    }

    fn archive(&self, which: LogSelect) -> &Mutex<Option<Bytes>> {
        match which {
            LogSelect::Last => &self.last,
            LogSelect::LastSucceeded => &self.succeeded,
        }
    }

    fn archived_bytes(&self, which: LogSelect) -> Result<Bytes, BuildReadError> {
        self.archive(which)
            .lock()
            .expect("archive lock")
            .clone()
            .ok_or(BuildReadError::Kind(BackendErrorKind::NotFound))
    }
}

impl BuildReads for FakeBuildReads {
    fn status<'a>(
        &'a self,
        query: &'a ResultQuery,
    ) -> BoxFuture<'a, Result<ResultList, BuildReadError>> {
        Box::pin(async move {
            self.queries.lock().expect("query lock").push(query.clone());
            let selected = if query.lastbuild {
                &self.lastbuild
            } else {
                &self.current
            };
            let mut snapshot = selected.lock().expect("results lock").clone();
            snapshot.results.retain(|target| {
                target.project == query.project
                    && query
                        .repository
                        .as_ref()
                        .is_none_or(|r| r == &target.repository)
                    && query.arch.as_ref().is_none_or(|a| a == &target.arch)
            });
            if !query.packages.is_empty() || !query.codes.is_empty() {
                for target in &mut snapshot.results {
                    target.entries.retain(|entry| {
                        let ResultEntry::Status(status) = entry else {
                            return false;
                        };
                        (query.packages.is_empty()
                            || status
                                .package
                                .as_ref()
                                .is_some_and(|p| query.packages.contains(p)))
                            && (query.codes.is_empty()
                                || status
                                    .code
                                    .as_ref()
                                    .is_some_and(|c| query.codes.contains(c)))
                    });
                }
            }
            Ok(snapshot)
        })
    }

    fn repository_status<'a>(
        &'a self,
        prpa: &'a Prpa,
    ) -> BoxFuture<'a, Result<BuildRepoStatus, BuildReadError>> {
        Box::pin(async move {
            self.repository_states
                .lock()
                .expect("repository states lock")
                .get(prpa)
                .cloned()
                .ok_or(BuildReadError::Kind(BackendErrorKind::NotFound))
        })
    }

    fn list_binaries<'a>(
        &'a self,
        prpa: &'a Prpa,
        package: &'a MultibuildName,
    ) -> BoxFuture<'a, Result<Vec<Binary>, BuildReadError>> {
        Box::pin(async move {
            Ok(self
                .binaries
                .lock()
                .expect("binary index lock")
                .get(&(prpa.clone(), package.clone()))
                .cloned()
                .unwrap_or_default())
        })
    }

    fn list_repository<'a>(
        &'a self,
        prpa: &'a Prpa,
    ) -> BoxFuture<'a, Result<Vec<FullBinary>, BuildReadError>> {
        Box::pin(async move {
            Ok(self
                .full
                .lock()
                .expect("full index lock")
                .get(prpa)
                .cloned()
                .unwrap_or_default())
        })
    }

    fn open_binary<'a>(
        &'a self,
        prpa: &'a Prpa,
        package: &'a MultibuildName,
        name: &'a FileName,
        range: Option<ByteRange>,
    ) -> BoxFuture<'a, Result<Download, BuildReadError>> {
        Box::pin(async move { self.file(prpa, Some(package), name)?.file.open(range) })
    }

    fn open_repository_file<'a>(
        &'a self,
        prpa: &'a Prpa,
        name: &'a FileName,
        range: Option<ByteRange>,
    ) -> BoxFuture<'a, Result<RepositoryFile, BuildReadError>> {
        Box::pin(async move {
            let file = self.file(prpa, None, name)?;
            Ok(RepositoryFile {
                name: file.resolved_name.unwrap_or_else(|| name.clone()),
                download: file.file.open(range)?,
            })
        })
    }

    fn open_repository_cpio<'a>(
        &'a self,
        prpa: &'a Prpa,
        binaries: &'a [String],
        modules: &'a [String],
    ) -> BoxFuture<'a, Result<DownloadBody, BuildReadError>> {
        Box::pin(async move {
            self.repository_cpio_calls
                .lock()
                .expect("repository cpio calls lock")
                .push(RepositoryCpioCall {
                    target: prpa.clone(),
                    binaries: binaries.to_vec(),
                    modules: modules.to_vec(),
                });
            let bytes = self.repository_cpio.lock().expect("repository cpio lock");
            cpio_body(bytes.get(prpa))
        })
    }

    fn open_package_cpio<'a>(
        &'a self,
        prpa: &'a Prpa,
        package: &'a MultibuildName,
        binaries: &'a [FileName],
    ) -> BoxFuture<'a, Result<DownloadBody, BuildReadError>> {
        Box::pin(async move {
            let key = (prpa.clone(), package.clone());
            let bytes = self.package_cpio.lock().expect("package cpio lock");
            let body = cpio_body(bytes.get(&key));
            drop(bytes);
            self.package_cpio_calls
                .lock()
                .expect("package cpio calls lock")
                .push(PackageCpioCall {
                    target: key.0,
                    package: key.1,
                    binaries: binaries.to_vec(),
                });
            body
        })
    }

    fn build_config<'a>(
        &'a self,
        project: &'a ProjectName,
        repository: &'a RepoName,
        path: Option<&'a [Prp]>,
    ) -> BoxFuture<'a, Result<String, BuildReadError>> {
        Box::pin(async move {
            let target = Prp::new(project.clone(), repository.clone());
            let config = self
                .build_configs
                .lock()
                .expect("build config lock")
                .get(&target)
                .cloned();
            self.build_config_calls
                .lock()
                .expect("build config calls lock")
                .push(BuildConfigCall {
                    target,
                    path: path.map(<[Prp]>::to_vec),
                });
            config.ok_or(BuildReadError::Kind(BackendErrorKind::NotFound))
        })
    }

    fn live_log<'a>(
        &'a self,
        _prpa: &'a Prpa,
        _package: &'a MultibuildName,
        start: u64,
        max_bytes: usize,
    ) -> BoxFuture<'a, Result<Option<LiveChunk>, BuildReadError>> {
        Box::pin(async move {
            let live = self.live.lock().expect("live log lock");
            Ok(live.as_ref().map(|chunk| {
                let skip = start
                    .saturating_sub(chunk.offset)
                    .min(chunk.data.len() as u64) as usize;
                let remaining = &chunk.data[skip..];
                let data = remaining[..max_bytes.min(remaining.len())].to_vec();
                LiveChunk {
                    job: chunk.job,
                    offset: if data.is_empty() {
                        start
                    } else {
                        start.max(chunk.offset)
                    },
                    end: chunk.end,
                    data,
                }
            }))
        })
    }

    fn archived_log<'a>(
        &'a self,
        _prpa: &'a Prpa,
        _package: &'a MultibuildName,
        which: LogSelect,
        range: Option<ByteRange>,
    ) -> BoxFuture<'a, Result<LogBody, BuildReadError>> {
        Box::pin(async move {
            let (bytes, content_range) = select_range(self.archived_bytes(which)?, range)?;
            Ok(LogBody {
                len: bytes.len() as u64,
                content_range,
                body: Box::pin(stream::once(async move { Ok(bytes) })),
            })
        })
    }

    fn archived_log_entry<'a>(
        &'a self,
        _prpa: &'a Prpa,
        _package: &'a MultibuildName,
        which: LogSelect,
    ) -> BoxFuture<'a, Result<LogEntry, BuildReadError>> {
        Box::pin(async move {
            Ok(LogEntry {
                len: self.archived_bytes(which)?.len() as u64,
                last_modified: None,
            })
        })
    }
}

fn cpio_body(bytes: Option<&Bytes>) -> Result<DownloadBody, BuildReadError> {
    let bytes = bytes
        .cloned()
        .ok_or(BuildReadError::Kind(BackendErrorKind::NotFound))?;
    Ok(Box::pin(stream::once(async move { Ok(bytes) })))
}

#[derive(Clone, Debug)]
pub struct TestFile(pub Bytes);

impl TestFile {
    pub const ETAG: &str = r#""fixture-file""#;

    pub fn open(self, range: Option<ByteRange>) -> Result<Download, BuildReadError> {
        let (bytes, content_range) = select_range(self.0, range)?;
        Ok(Download {
            len: bytes.len() as u64,
            content_range,
            etag: Some(Self::ETAG.into()),
            last_modified: Some(UNIX_EPOCH),
            body: Box::pin(stream::once(async move { Ok(bytes) })),
        })
    }
}

fn select_range(
    bytes: Bytes,
    range: Option<ByteRange>,
) -> Result<(Bytes, Option<ContentRange>), BuildReadError> {
    let Some(range) = range else {
        return Ok((bytes, None));
    };
    let len = bytes.len() as u64;
    let (start, stop) = match range {
        ByteRange::Inclusive { start, end } => (start, end.saturating_add(1).min(len)),
        ByteRange::From(start) => (start, len),
        ByteRange::Suffix(count) => (len.saturating_sub(count), len),
    };
    if start >= stop {
        return Err(BuildReadError::Kind(
            BackendErrorKind::RangeNotSatisfiable {
                complete_length: Some(len),
            },
        ));
    }
    Ok((
        bytes.slice(start as usize..stop as usize),
        Some(ContentRange {
            start,
            end: stop - 1,
            complete_length: len,
        }),
    ))
}
