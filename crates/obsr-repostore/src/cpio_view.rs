//! Service views that stream package results and the selected `:full` binaries.

use std::collections::HashSet;
use std::io;
use std::vec::IntoIter;

use axum::Router;
use axum::body::Body;
use axum::extract::rejection::PathRejection;
use axum::extract::{Path, RawQuery, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response, Result};
use axum::routing::get;
use futures_util::stream;
use obsr_db::build::binaries::{Binary, BinaryKind, BinaryRepository, PgBinaries};
use obsr_db::build::{Target, describe_target};
use obsr_db::source::packages::{PackageRepository, PgPackages};
use obsr_filestore::ObjectReader;
use obsr_filestore::layout::RepoLayout;
use obsr_model::types::{
    Arch, FileName, MultibuildName, PackageName, Producer, ProjectName, Prpa, RepoName,
};
use obsr_storage_client::routes::{PACKAGE_CPIO_PATH, REPOSITORY_CPIO_PATH};
use obsr_storage_client::server::auth::ServiceCaller;
use obsr_storage_client::server::response::ApiError;
use obsr_storage_client::v1::CpioQuery;
use sqlx::PgConnection;

use crate::cpio::{self, Entry};
use crate::download::{internal_error, invalid_path, local_target, not_found, read_view};
use crate::state::{RepostoreHandle, RepostoreState};

const BATCH_SIZE: usize = 64;

type RepositoryRoute = std::result::Result<Path<(ProjectName, RepoName, Arch)>, PathRejection>;
type PackageRoute =
    std::result::Result<Path<(ProjectName, RepoName, Arch, MultibuildName)>, PathRejection>;

/// Register the service cpio views with the same shard and caller checks as file downloads.
pub(super) fn routes() -> Router<RepostoreHandle> {
    Router::new()
        .route(REPOSITORY_CPIO_PATH, get(repository))
        .route(PACKAGE_CPIO_PATH, get(package))
}

/// OBSR has no `:full` module metadata. Accept and validate `module`, but
/// keep all selected packages visible, as upstream does for non-modular packages.
async fn repository(
    _caller: ServiceCaller,
    State(state): State<RepostoreHandle>,
    path: RepositoryRoute,
    RawQuery(query): RawQuery,
) -> Result<Response> {
    let Path((project, repo, arch)) = path.map_err(invalid_path)?;
    let CpioQuery { binaries, .. } = parse_query(query.as_deref())?;
    let target = local_target(&state, &Prpa::new(project, repo, arch)).await?;
    let (ready, remaining) = {
        let _view = read_view(&state, &target).await?;
        let mut conn = state.db.pool().acquire().await.map_err(internal_error)?;
        let mut names = if binaries.is_empty() {
            let mut names: Vec<_> = PgBinaries
                .list_full(&mut conn, &target)
                .await
                .map_err(internal_error)?
                .into_iter()
                .filter_map(|entry| match entry.binary.file.kind {
                    BinaryKind::Package(package) => Some(package.name),
                    BinaryKind::Other => None,
                })
                .collect();
            names.sort_unstable();
            names.into_iter()
        } else {
            binaries.into_iter()
        };
        let ready = open_repository_batch(&state, &target, &mut conn, &mut names).await?;
        (ready, Remaining::Repository(names))
    };
    Ok(response(state, target, ready, remaining))
}

async fn package(
    _caller: ServiceCaller,
    State(state): State<RepostoreHandle>,
    path: PackageRoute,
    RawQuery(query): RawQuery,
) -> Result<Response> {
    let Path((project, repo, arch, package)) = path.map_err(invalid_path)?;
    let CpioQuery { binaries, modules } = parse_query(query.as_deref())?;
    if !modules.is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_query",
            "module is only supported for the repository cpio view",
        )
        .into());
    }
    let wanted: HashSet<_> = binaries.into_iter().collect();
    let target = local_target(&state, &Prpa::new(project, repo, arch)).await?;
    let (ready, remaining) = {
        let _view = read_view(&state, &target).await?;
        let mut conn = state.db.pool().acquire().await.map_err(internal_error)?;
        require_package(&mut conn, &target, &package).await?;
        let producer = Producer::from(package);
        let mut rows = PgBinaries
            .list_package(&mut conn, &target, &producer)
            .await
            .map_err(internal_error)?;
        rows.retain(|binary| {
            let name = binary.file.filename.as_str();
            name != "_ccache.tar" && (wanted.is_empty() || wanted.contains(name))
        });
        rows.sort_unstable_by(|a, b| a.file.filename.cmp(&b.file.filename));

        let mut ready = Vec::with_capacity(rows.len().min(BATCH_SIZE));
        let mut rows = rows.into_iter();
        for row in rows.by_ref().take(BATCH_SIZE) {
            let reader = open_member(&state, &target, &row).await;
            ready.push(package_entry(row.file.filename, reader));
        }
        let names: Vec<_> = rows.map(|row| row.file.filename).collect();
        (
            ready,
            Remaining::Package {
                producer,
                names: names.into_iter(),
            },
        )
    };
    Ok(response(state, target, ready, remaining))
}

fn parse_query(query: Option<&str>) -> Result<CpioQuery, ApiError> {
    CpioQuery::parse(query.unwrap_or_default()).map_err(|code| {
        let message = if code == "unsupported_view" {
            "expected view=cpio"
        } else {
            "invalid cpio query parameters"
        };
        ApiError::new(StatusCode::BAD_REQUEST, code, message)
    })
}

async fn require_package(
    conn: &mut PgConnection,
    target: &Target,
    package: &MultibuildName,
) -> Result<()> {
    let owner = describe_target(conn, target)
        .await
        .map_err(internal_error)?
        .ok_or_else(not_found)?;
    // Generated source names such as `_product:foo` are not build flavors.
    let name = package.as_str();
    let source: PackageName = name
        .parse()
        .or_else(|error| {
            name.split_once(':')
                .map_or(Err(error), |(base, _)| base.parse())
        })
        .map_err(internal_error)?;
    PgPackages
        .get_by_name(conn, owner.project_id, &source)
        .await
        .map_err(internal_error)?
        .ok_or_else(not_found)?;
    Ok(())
}

enum Remaining {
    Repository(IntoIter<String>),
    Package {
        producer: Producer,
        names: IntoIter<FileName>,
    },
}

impl Remaining {
    fn is_empty(&self) -> bool {
        match self {
            Self::Repository(names) => names.as_slice().is_empty(),
            Self::Package { names, .. } => names.as_slice().is_empty(),
        }
    }
}

struct Batches {
    state: RepostoreHandle,
    target: Target,
    ready: IntoIter<Entry>,
    remaining: Remaining,
}

impl Batches {
    async fn next(&mut self) -> io::Result<Option<Entry>> {
        if let Some(entry) = self.ready.next() {
            return Ok(Some(entry));
        }
        if self.remaining.is_empty() {
            return Ok(None);
        }
        self.ready = self
            .open_next()
            .await
            .map_err(|error| {
                io::Error::other(format!(
                    "could not open cpio batch: {}",
                    Result::<()>::Err(error).into_response().status()
                ))
            })?
            .into_iter();
        Ok(self.ready.next())
    }

    // The lock and the DB connection are released before any body bytes are yielded.
    async fn open_next(&mut self) -> Result<Vec<Entry>> {
        let _view = read_view(&self.state, &self.target).await?;
        let mut conn = self
            .state
            .db
            .pool()
            .acquire()
            .await
            .map_err(internal_error)?;
        match &mut self.remaining {
            Remaining::Repository(names) => {
                open_repository_batch(&self.state, &self.target, &mut conn, names).await
            }
            Remaining::Package { producer, names } => {
                open_package_batch(&self.state, &self.target, &mut conn, producer, names).await
            }
        }
    }
}

fn response(
    state: RepostoreHandle,
    target: Target,
    ready: Vec<Entry>,
    remaining: Remaining,
) -> Response {
    let batches = Batches {
        state,
        target,
        ready: ready.into_iter(),
        remaining,
    };
    let entries = stream::try_unfold(batches, |mut batches| async move {
        Ok(batches.next().await?.map(|entry| (entry, batches)))
    });
    (
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/x-cpio"),
        )],
        Body::from_stream(cpio::archive(entries)),
    )
        .into_response()
}

async fn open_repository_batch(
    state: &RepostoreState,
    target: &Target,
    conn: &mut PgConnection,
    names: &mut IntoIter<String>,
) -> Result<Vec<Entry>> {
    let mut ready = Vec::with_capacity(names.len().min(BATCH_SIZE));
    for name in names.by_ref().take(BATCH_SIZE) {
        let entry = PgBinaries
            .resolve_full_by_package_name(conn, target, &name)
            .await
            .map_err(internal_error)?;
        if let Some(entry) = entry
            && let Some(reader) = open_member(state, target, &entry.binary).await
        {
            ready.push(Entry::File {
                name: entry.name,
                reader,
            });
        } else {
            ready.push(Entry::Unavailable(name));
        }
    }
    Ok(ready)
}

async fn open_package_batch(
    state: &RepostoreState,
    target: &Target,
    conn: &mut PgConnection,
    producer: &Producer,
    names: &mut IntoIter<FileName>,
) -> Result<Vec<Entry>> {
    let wanted = &names.as_slice()[..names.len().min(BATCH_SIZE)];
    let mut current = vec![None; wanted.len()];
    for row in PgBinaries
        .list_package(conn, target, producer)
        .await
        .map_err(internal_error)?
    {
        if let Ok(index) = wanted.binary_search(&row.file.filename) {
            current[index] = Some(row);
        }
    }

    let mut ready = Vec::with_capacity(current.len());
    for (row, name) in current.into_iter().zip(names) {
        let reader = match row {
            Some(row) => open_member(state, target, &row).await,
            None => None,
        };
        ready.push(package_entry(name, reader));
    }
    Ok(ready)
}

fn package_entry(name: FileName, reader: Option<ObjectReader>) -> Entry {
    match reader {
        Some(reader) => Entry::File { name, reader },
        None => Entry::Unavailable(name.into()),
    }
}

async fn open_member(
    state: &RepostoreState,
    target: &Target,
    binary: &Binary,
) -> Option<ObjectReader> {
    // Open the producer, not the `:full` link, and pin the fd before unlocking.
    let path = RepoLayout::producer(target.repository_id, &target.arch, &binary.package)
        .and_then(|dir| dir.join(binary.file.filename.as_str()));
    let reader = match path {
        Ok(path) => state.volume.open_object(&path).await,
        Err(error) => Err(error),
    };
    match reader {
        Ok(reader) if reader.len() == binary.file.size => Some(reader),
        Ok(reader) => {
            tracing::warn!(
                binary_id = binary.id,
                expected = binary.file.size,
                actual = reader.len(),
                "indexed cpio member size differs"
            );
            None
        }
        Err(error) => {
            tracing::warn!(binary_id = binary.id, %error, "indexed cpio member could not be opened");
            None
        }
    }
}
