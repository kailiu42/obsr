//! Generation-aware cache of solver repositories produced by repostore.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context as _, Result, ensure};
use futures_util::future::BoxFuture;
use md5::{Digest as _, Md5};
use obsr_buildrecipe::prjconf::{RepositoryFormat, effective_format};
use obsr_db::build::{
    binaries::{BinaryRepository, PgBinaries},
    scheduling::SchedulingTarget,
};
use obsr_model::types::{Arch, Md5 as HeaderMd5, Producer, Prpa};
use obsr_solv::{BinRef, DistType, Pool, PreparedHashes, RepoId};
use obsr_storage_client::{
    StorageClient,
    scc::{FixedInput, Snapshot},
    v1::OBSR_FULL_GENERATION,
};
use reqwest::{Response, StatusCode};
use sha2::Sha256;
use sqlx::PgPool;
use tempfile::{NamedTempFile, TempDir};
use tokio::io::AsyncWriteExt;

use crate::{
    conflict::{CheckConflict, ConflictCause},
    sources::Prepared,
};

// Bound the serialized bytes held in memory for any one repository snapshot.
const MAX_SOLV_BYTES: usize = 128 * 1024 * 1024;

pub(crate) fn pool_for(format: RepositoryFormat) -> Pool {
    let mut pool = Pool::new();
    pool.set_disttype(match format {
        RepositoryFormat::Rpm => DistType::Rpm,
        RepositoryFormat::Debian => DistType::Deb,
        RepositoryFormat::Arch => DistType::Arch,
        RepositoryFormat::Apk => DistType::Apk,
    });
    pool
}

/// Borrowed candidate overlay for a single target's blocking solve.
pub(crate) struct CandidateOverlay<'a> {
    loaded: &'a LoadedCandidate,
}

/// Owns the candidate's staged native packages until the blocking solve is finished.
pub(crate) struct LoadedCandidate {
    directory: Option<TempDir>,
    removed: HashSet<i64>,
    files: Vec<StagedFile>,
}

struct StagedFile {
    path: PathBuf,
    id: String,
    file: CandidateFile,
}

#[derive(Clone, Debug)]
pub(crate) struct CandidateFile {
    pub(crate) input: FixedInput,
    pub(crate) arch: Arch,
    pub(crate) hdrmd5: HeaderMd5,
}

impl LoadedCandidate {
    pub(crate) fn overlay(&self) -> CandidateOverlay<'_> {
        CandidateOverlay { loaded: self }
    }
}

impl CandidateOverlay<'_> {
    pub(crate) async fn load(
        storage: &StorageClient,
        db: &PgPool,
        target: &SchedulingTarget,
        input: &Prepared,
        snapshot: &Snapshot,
    ) -> Result<LoadedCandidate> {
        let mut candidate = LoadedCandidate {
            directory: None,
            removed: HashSet::new(),
            files: Vec::new(),
        };
        if snapshot.changed.is_empty() {
            return Ok(candidate);
        }
        let format = effective_format(&input.config)
            .map_err(|error| anyhow::anyhow!("project config: {error}"))?;
        let local = input
            .solv
            .first()
            .context("candidate solve has no local repository")?;
        {
            let mut conn = db.acquire().await?;
            let generation = PgBinaries
                .full_generation(&mut conn, &target.target)
                .await?;
            ensure!(
                u64::try_from(generation)? == local.generation,
                CheckConflict::new(ConflictCause::Generation)
            );
            for producer in &snapshot.changed {
                let producer = Producer::Package(producer.clone());
                candidate.removed.extend(
                    PgBinaries
                        .list_package(&mut conn, &target.target, &producer)
                        .await?
                        .into_iter()
                        .map(|binary| binary.id),
                );
            }
            ensure!(
                PgBinaries
                    .full_generation(&mut conn, &target.target)
                    .await?
                    == generation,
                CheckConflict::new(ConflictCause::Generation)
            );
        }

        for producer in &snapshot.changed {
            let Some(package) = snapshot.packages.get(producer) else {
                continue;
            };
            for file in &package.files {
                let Some(header) = &file.package else {
                    continue;
                };
                let name = file.filename.as_str();
                if !format
                    .binary_suffixes()
                    .iter()
                    .any(|&suffix| name.ends_with(suffix))
                    || [".src.rpm", ".nosrc.rpm", ".patch.rpm"]
                        .iter()
                        .any(|suffix| name.ends_with(suffix))
                    || matches!(header.arch.as_str(), "src" | "nosrc")
                    || (format != RepositoryFormat::Arch
                        && header.deps.source.as_deref().is_none_or(str::is_empty))
                {
                    continue;
                }
                let selected = FixedInput {
                    name: header.name.clone(),
                    prpa: input.target.clone(),
                    producer: Producer::Package(producer.clone()),
                    filename: file.filename.clone(),
                    sha256: file.sha256.clone(),
                    size: file.size,
                    artifact: file.artifact.clone(),
                    shard: snapshot.shard.0,
                };
                ensure!(
                    selected.is_valid(),
                    "invalid candidate binary {producer}/{name}"
                );
                if candidate.directory.is_none() {
                    candidate.directory = Some(tempfile::tempdir()?);
                }
                let directory = candidate
                    .directory
                    .as_ref()
                    .expect("candidate staging directory");
                // Separate the files so two producers with the same basename can both be read.
                let index = candidate.files.len().to_string();
                let path = Path::new(&index).join(name);
                tokio::fs::create_dir(directory.path().join(&index)).await?;
                stage_candidate(storage, &selected, &directory.path().join(&path))
                    .await
                    .with_context(|| format!("stage candidate binary {producer}/{name}"))?;
                candidate.files.push(StagedFile {
                    path,
                    id: format!("candidate:{index}"),
                    file: CandidateFile {
                        input: selected,
                        arch: header.arch.clone(),
                        hdrmd5: header.hdrmd5.clone(),
                    },
                });
            }
        }
        Ok(candidate)
    }

    pub(crate) fn update(&self, pool: &mut Pool, repo: RepoId) -> Result<()> {
        let loaded = self.loaded;
        if loaded.removed.is_empty() && loaded.files.is_empty() {
            return Ok(());
        }
        // Keep original native solvables for all unchanged binaries. Updating by
        // identity and path rereads only new files, never reconstructing public headers.
        let mut retained = Vec::new();
        for id in pool.packages(repo) {
            let binary = pool.pkg(id).context("unknown public solvable")?;
            let origin = binary
                .build_id()
                .context("public binary has no row identity")?;
            if !loaded.removed.contains(&origin.parse()?) {
                let path = binary
                    .path()
                    .context("public binary has no repository path")?;
                retained.push((path, origin.to_owned()));
            }
        }
        let bins: Vec<_> = retained
            .iter()
            .map(|(path, id)| BinRef {
                path: Path::new(path.strip_prefix("./").unwrap_or(path)),
                id,
            })
            .chain(loaded.files.iter().map(|candidate| BinRef {
                path: &candidate.path,
                id: &candidate.id,
            }))
            .collect();
        let directory = loaded
            .directory
            .as_ref()
            .map_or(Path::new(""), TempDir::path);
        pool.update_from_bins(repo, directory, &bins)
            .context("merge candidate binaries into the local solver repository")?;
        let mut producers = Vec::new();
        for id in pool.packages(repo) {
            let binary = pool.pkg(id).context("unknown candidate solvable")?;
            if let Some(file) = self.file(binary.build_id()) {
                ensure!(
                    binary.name() == file.input.name
                        && binary.arch() == file.arch.as_str()
                        && binary.header_md5().as_deref() == Some(file.hdrmd5.as_str()),
                    "candidate binary header differs from snapshot: {}",
                    file.input.filename
                );
                producers.push((id, file.input.producer.as_str()));
            }
        }
        pool.set_repo_producers(repo, producers)?;
        Ok(())
    }

    fn file(&self, origin: Option<&str>) -> Option<&CandidateFile> {
        let index: usize = origin?.strip_prefix("candidate:")?.parse().ok()?;
        self.loaded.files.get(index).map(|staged| &staged.file)
    }

    pub(crate) fn selected_files(
        &self,
        pool: &Pool,
        hashes: &PreparedHashes,
    ) -> HashMap<String, CandidateFile> {
        hashes
            .dep2pkg
            .iter()
            .filter_map(|(name, &id)| {
                let file = self.file(pool.pkg(id)?.build_id())?;
                Some((name.clone(), file.clone()))
            })
            .collect()
    }
}

async fn stage_candidate(storage: &StorageClient, input: &FixedInput, path: &Path) -> Result<()> {
    let mut response = storage
        .scc_object(obsr_storage_client::ShardId(input.shard), &input.artifact)
        .await?;
    let mut file = tokio::fs::File::create(path).await?;
    let mut digest = Sha256::new();
    let mut remaining = input.size;
    while let Some(chunk) = response.chunk().await? {
        remaining = remaining
            .checked_sub(u64::try_from(chunk.len())?)
            .context("candidate binary exceeds its recorded size")?;
        digest.update(&chunk);
        file.write_all(&chunk).await?;
    }
    file.flush().await?;
    ensure!(
        remaining == 0
            && crate::sha256_hex(digest.finalize().into()) == input.sha256.as_str().as_bytes(),
        "candidate binary does not match its recorded size and digest"
    );
    Ok(())
}

/// One trusted repostore snapshot, owned independently of any libsolv pool.
#[derive(Debug, Clone)]
pub struct RepositorySolv {
    /// Destination of the repostore read.
    pub target: Prpa,
    /// Generation of `:full` represented by these bytes.
    pub generation: u64,
    /// Repostore's solver serialization of the snapshot.
    pub bytes: Arc<[u8]>,
}

/// Fetches observations of `:full` in the scheduler's search path.
///
/// Implementations must only return bytes generated by OBSR's repostore or
/// by its solver wrapper in tests, never a `.solv` supplied by a source.
pub trait SolvProvider: Send + Sync {
    /// Returns the current snapshot, revalidating before using cached data.
    fn load<'a>(
        &'a self,
        target: &'a Prpa,
        repository_id: i64,
    ) -> BoxFuture<'a, Result<RepositorySolv>>;
}

/// Storage-client provider backed by a private, disposable local cache.
///
/// Only unfiltered generations are cached here. Both solve paths load them
/// into the target's format-specific pool, which filters the binary candidates.
pub(crate) struct CachedSolv {
    storage: StorageClient,
    directory: PathBuf,
}

impl CachedSolv {
    pub(crate) fn new(storage: StorageClient, directory: PathBuf) -> Self {
        Self { storage, directory }
    }

    async fn fetch(&self, target: &Prpa, repository_id: i64) -> Result<RepositorySolv> {
        let directory = self
            .directory
            .join(target.project().as_str())
            .join(target.repository().as_str())
            .join(target.arch().as_str());
        let cache_path = directory.join("full.solv");
        let cached = {
            let path = cache_path.clone();
            match tokio::task::spawn_blocking(move || CachedFile::open(&path, repository_id))
                .await?
            {
                Ok(cached) => cached,
                Err(error) => {
                    discard_bad_cache(target, &cache_path, &error).await;
                    None
                }
            }
        };
        let known_generation = cached.as_ref().map(|cached| cached.generation);
        let mut response = self.storage.get_full_solv(target, known_generation).await?;

        if response.status() == StatusCode::NOT_MODIFIED {
            let cached = cached.context("repostore returned 304 without a cached snapshot")?;
            let generation = response_generation(&response)?;
            ensure!(
                generation == cached.generation,
                "repostore returned 304 for a different generation"
            );
            match tokio::task::spawn_blocking(move || cached.read()).await? {
                Ok(bytes) => {
                    return Ok(RepositorySolv {
                        target: target.clone(),
                        generation,
                        bytes,
                    });
                }
                Err(error) => discard_bad_cache(target, &cache_path, &error).await,
            }
            // Revalidation confirmed only the generation, not the on-disk bytes.
            response = self.storage.get_full_solv(target, None).await?;
            ensure!(
                response.status() != StatusCode::NOT_MODIFIED,
                "repostore returned 304 for an unconditional snapshot request"
            );
        }

        let generation = response_generation(&response)?;
        let bytes = read_response(response, MAX_SOLV_BYTES).await?;
        let cached_bytes = Arc::clone(&bytes);
        if let Err(error) = tokio::task::spawn_blocking(move || {
            store(
                &directory,
                &cache_path,
                repository_id,
                generation,
                &cached_bytes,
            )
        })
        .await?
        {
            // A full or read-only cache volume must not hide a healthy repository.
            tracing::warn!(%target, %error, "could not write scheduler solv cache");
        }
        Ok(RepositorySolv {
            target: target.clone(),
            generation,
            bytes,
        })
    }
}

impl SolvProvider for CachedSolv {
    fn load<'a>(
        &'a self,
        target: &'a Prpa,
        repository_id: i64,
    ) -> BoxFuture<'a, Result<RepositorySolv>> {
        Box::pin(self.fetch(target, repository_id))
    }
}

fn response_generation(response: &Response) -> Result<u64> {
    response
        .headers()
        .get(OBSR_FULL_GENERATION)
        .context("missing full repository generation")?
        .to_str()?
        .parse()
        .context("invalid full repository generation")
}

async fn read_response(mut response: Response, max_bytes: usize) -> Result<Arc<[u8]>> {
    let size = response.content_length().unwrap_or_default();
    ensure!(
        size <= max_bytes as u64,
        "solver snapshot exceeds {max_bytes} bytes"
    );
    let mut bytes = Vec::with_capacity(usize::try_from(size)?);
    while let Some(chunk) = response.chunk().await? {
        ensure!(
            chunk.len() <= max_bytes - bytes.len(),
            "solver snapshot exceeds {max_bytes} bytes"
        );
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes.into())
}

async fn discard_bad_cache(target: &Prpa, path: &Path, error: &io::Error) {
    tracing::warn!(%target, %error, "could not read scheduler solv cache");
    if let Err(error) = tokio::fs::remove_file(path).await
        && error.kind() != io::ErrorKind::NotFound
    {
        tracing::warn!(%target, %error, "could not discard scheduler solv cache");
    }
}

const HEADER_SIZE: u64 = 40;

struct CachedFile {
    file: File,
    repository_id: i64,
    generation: u64,
    size: usize,
    checksum: [u8; 16],
}

impl CachedFile {
    fn open(path: &Path, repository_id: i64) -> io::Result<Option<Self>> {
        let mut file = match File::open(path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let mut id = [0; 8];
        file.read_exact(&mut id)?;
        // Generation numbers restart when a repository is deleted and recreated.
        if i64::from_be_bytes(id) != repository_id {
            return Ok(None);
        }
        let mut generation = [0; 8];
        let mut size = [0; 8];
        file.read_exact(&mut generation)?;
        file.read_exact(&mut size)?;
        let size = u64::from_be_bytes(size);
        if size > MAX_SOLV_BYTES as u64
            || file.metadata()?.len().checked_sub(HEADER_SIZE) != Some(size)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid solver cache length",
            ));
        }
        let mut checksum = [0; 16];
        file.read_exact(&mut checksum)?;
        Ok(Some(Self {
            file,
            repository_id,
            generation: u64::from_be_bytes(generation),
            size: usize::try_from(size).map_err(io::Error::other)?,
            checksum,
        }))
    }

    fn read(mut self) -> io::Result<Arc<[u8]>> {
        let mut bytes = vec![0; self.size];
        self.file.read_exact(&mut bytes)?;
        if self.checksum != cache_checksum(self.repository_id, self.generation, &bytes) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid solver cache checksum",
            ));
        }
        Ok(bytes.into())
    }
}

fn cache_checksum(repository_id: i64, generation: u64, bytes: &[u8]) -> [u8; 16] {
    // This detects accidental damage in the private cache, not untrusted input.
    let mut digest = Md5::new();
    digest.update(repository_id.to_be_bytes());
    digest.update(generation.to_be_bytes());
    digest.update(bytes);
    digest.finalize().into()
}

fn store(
    directory: &Path,
    path: &Path,
    repository_id: i64,
    generation: u64,
    bytes: &[u8],
) -> io::Result<()> {
    fs::create_dir_all(directory)?;
    let mut file = NamedTempFile::new_in(directory)?;
    file.write_all(&repository_id.to_be_bytes())?;
    file.write_all(&generation.to_be_bytes())?;
    let size = u64::try_from(bytes.len()).map_err(io::Error::other)?;
    file.write_all(&size.to_be_bytes())?;
    file.write_all(&cache_checksum(repository_id, generation, bytes))?;
    file.write_all(bytes)?;
    file.as_file().sync_all()?;
    // Keep the generation and the payload in the same replacement operation.
    file.persist(path).map_err(|error| error.error)?;
    File::open(directory)?.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Seek as _, SeekFrom};

    use obsr_model::types::ProjectName;
    use obsr_solv::{BinaryInfo, RepoOrder};
    use obsr_storage_client::{
        CatalogFuture, ProjectPlacement, ServiceToken, ShardCatalog, ShardEndpoint, ShardId,
        ShardKind, ShardRouter,
    };
    use wiremock::matchers::{header, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[test]
    fn removed_candidate_row_exposes_remote_fallback_without_hiding_a_shared_source() -> Result<()>
    {
        let binary = |name: &str, id: &str| BinaryInfo {
            name: name.into(),
            version: "1".into(),
            arch: "noarch".into(),
            source: Some("shared-source".into()),
            path: Some(format!("{name}.rpm")),
            id: Some(id.into()),
            ..BinaryInfo::default()
        };
        let mut pool = pool_for(RepositoryFormat::Rpm);
        let local =
            pool.repo_from_data("local", &[binary("removed", "1"), binary("other", "2")])?;
        pool.repo_from_data("remote", &[binary("removed", "3")])?;
        let candidate = LoadedCandidate {
            directory: None,
            removed: HashSet::from([1]),
            files: Vec::new(),
        };

        candidate.overlay().update(&mut pool, local)?;
        pool.create_whatprovides(RepoOrder::Ordered)?;
        let hashes = pool.prepare_full_hashes("local", &Default::default());
        let selected = |name| pool.pkg(*hashes.dep2pkg.get(name)?);
        assert_eq!(
            selected("removed").and_then(|pkg| pkg.build_id()),
            Some("3")
        );
        assert_eq!(selected("other").and_then(|pkg| pkg.build_id()), Some("2"));
        Ok(())
    }

    struct Catalog(ShardEndpoint);

    impl ShardCatalog for Catalog {
        fn endpoints(&self) -> CatalogFuture<'_, Vec<ShardEndpoint>> {
            Box::pin(async { Ok(vec![self.0.clone()]) })
        }

        fn placement<'a>(
            &'a self,
            _: &'a ProjectName,
        ) -> CatalogFuture<'a, Option<ProjectPlacement>> {
            Box::pin(async {
                Ok(Some(ProjectPlacement {
                    src: ShardId(1),
                    repo: self.0.id,
                }))
            })
        }
    }

    #[test]
    fn generation_stays_bound_to_open_snapshot_after_replacement() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("full.solv");
        store(directory.path(), &path, 41, 1, b"first snapshot")?;
        let first = CachedFile::open(&path, 41)?.context("first snapshot must exist")?;
        store(directory.path(), &path, 41, 2, b"second")?;
        let second = CachedFile::open(&path, 41)?.context("second snapshot must exist")?;

        assert_eq!(
            (first.generation, &*first.read()?),
            (1, b"first snapshot".as_slice())
        );
        assert_eq!(
            (second.generation, &*second.read()?),
            (2, b"second".as_slice())
        );
        Ok(())
    }

    #[test]
    fn a_recreated_repository_cannot_revalidate_the_old_generation() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("full.solv");
        store(directory.path(), &path, 41, 1, b"old snapshot")?;
        assert!(CachedFile::open(&path, 42)?.is_none());
        Ok(())
    }

    #[tokio::test]
    async fn corrupted_payload_is_refetched_after_304_and_replaced() -> Result<()> {
        let server = MockServer::start().await;
        let directory = tempfile::tempdir()?;
        let target: Prpa = "home:alice/standard/x86_64".parse()?;
        let url: reqwest::Url = server.uri().parse()?;
        let token = directory.path().join("token");
        fs::write(&token, "test-token\n")?;
        let storage = StorageClient::new(
            ShardRouter::new(Arc::new(Catalog(ShardEndpoint {
                id: ShardId(2),
                kind: ShardKind::Repository,
                name: "repository".into(),
                internal_url: url.clone(),
                external_url: url,
            }))),
            ServiceToken::new(token),
        )?;
        let provider = CachedSolv::new(storage, directory.path().to_owned());
        let cache_dir = directory.path().join("home:alice/standard/x86_64");
        let cache_path = cache_dir.join("full.solv");
        let snapshot = b"repository snapshot";
        store(&cache_dir, &cache_path, 41, 17, snapshot)?;
        {
            let mut file = fs::OpenOptions::new().write(true).open(&cache_path)?;
            file.seek(SeekFrom::Start(HEADER_SIZE))?;
            file.write_all(b"!")?;
        }

        let route = "/v1/repo/home:alice/standard/x86_64/_full.solv";
        Mock::given(path(route))
            .and(header("if-none-match", "\"17\""))
            .respond_with(ResponseTemplate::new(304).insert_header(OBSR_FULL_GENERATION, "17"))
            .expect(2)
            .mount(&server)
            .await;
        Mock::given(path(route))
            .and(|request: &wiremock::Request| !request.headers.contains_key("if-none-match"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header(OBSR_FULL_GENERATION, "17")
                    .set_body_bytes(snapshot),
            )
            .expect(1)
            .mount(&server)
            .await;

        let repaired = provider.load(&target, 41).await?;
        assert_eq!(
            (repaired.generation, &*repaired.bytes),
            (17, snapshot.as_slice())
        );
        let revalidated = provider.load(&target, 41).await?;
        assert_eq!(&*revalidated.bytes, snapshot);
        Ok(())
    }

    #[tokio::test]
    async fn solver_download_bounds_known_and_unknown_body_lengths() -> Result<()> {
        let server = MockServer::start().await;
        for (route, expected_length) in [("/known", Some(5)), ("/chunked", None)] {
            let mut response = ResponseTemplate::new(200).set_body_bytes(b"12345");
            if expected_length.is_none() {
                response = response.insert_header("transfer-encoding", "chunked");
            }
            Mock::given(path(route))
                .respond_with(response)
                .mount(&server)
                .await;

            let response = reqwest::get(format!("{}{route}", server.uri())).await?;
            assert_eq!(response.content_length(), expected_length);
            let error = read_response(response, 4)
                .await
                .expect_err("oversized solver snapshot must be rejected");
            assert_eq!(error.to_string(), "solver snapshot exceeds 4 bytes");
        }
        Ok(())
    }
}
