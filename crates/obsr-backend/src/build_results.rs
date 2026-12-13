use std::future::Future;

use obsr_db::build::binaries::{Binary, BinaryRepository, FullBinary, PgBinaries};
use obsr_db::build::{self, BuildError};
use obsr_model::types::{FileName, MultibuildName, Producer, Prpa};
use obsr_model::xml::ResultList;
use obsr_model::xml::result::BuildRepoStatus;

use crate::download::response_body;
use crate::{Backend, BackendError, ByteRange, Download, DownloadBody, RepositoryFile};

mod overlay;
mod status;

pub use status::ResultQuery;
pub(crate) use status::last_outcomes;

/// Reads build status and opens package or repository files.
pub trait BuildResults: Send + Sync {
    /// Reads repository and package statuses after applying the requested filters.
    ///
    /// # Errors
    ///
    /// Returns an error if the selected build scope is missing or cannot be read.
    fn status(
        &self,
        query: &ResultQuery,
    ) -> impl Future<Output = Result<ResultList, BackendError>> + Send;

    /// Reads the scheduler state without applying publication status.
    ///
    /// A target without a snapshot reports `unknown`. The scheduler does not
    /// produce a build ID, so `build_id` is always absent.
    ///
    /// # Errors
    ///
    /// Returns an error if the target does not exist or its state cannot be read.
    fn repository_status(
        &self,
        prpa: &Prpa,
    ) -> impl Future<Output = Result<BuildRepoStatus, BackendError>> + Send;

    /// Lists a package or multibuild flavor's indexed results in filename order.
    ///
    /// # Errors
    ///
    /// Returns an error if the target does not exist or the index cannot be read.
    fn list_binaries(
        &self,
        prpa: &Prpa,
        package: &MultibuildName,
    ) -> impl Future<Output = Result<Vec<Binary>, BackendError>> + Send;

    /// Lists selected binaries in canonical `:full` name order.
    ///
    /// Use [`FullBinary::listed_name`] for the OBS `_repository` filename.
    ///
    /// # Errors
    ///
    /// Returns an error if the target does not exist or the index cannot be read.
    fn list_repository(
        &self,
        prpa: &Prpa,
    ) -> impl Future<Output = Result<Vec<FullBinary>, BackendError>> + Send;

    /// Opens a file produced by one package or flavor.
    ///
    /// # Errors
    ///
    /// Returns an error if the file is absent, the range is unsatisfiable, or storage fails.
    fn open_binary(
        &self,
        prpa: &Prpa,
        package: &MultibuildName,
        name: &FileName,
        range: Option<ByteRange>,
    ) -> impl Future<Output = Result<Download, BackendError>> + Send;

    /// Opens a repository file without returning its resolved name.
    ///
    /// See [`BuildResults::open_repository_file`] for name resolution.
    ///
    /// # Errors
    ///
    /// Returns an error if the file is absent, the range is unsatisfiable, or storage fails.
    fn open_repository_binary(
        &self,
        prpa: &Prpa,
        name: &FileName,
        range: Option<ByteRange>,
    ) -> impl Future<Output = Result<Download, BackendError>> + Send;

    /// Opens a file by its OBS `_repository` filename or selected binary package name.
    ///
    /// Builds use canonical `:full` filenames and uploads use their original names
    /// (see [`FullBinary::listed_name`]). If no filename matches, storage tries the
    /// package name in `:full`. Older uploads and `.meta` or `.iso` files remain
    /// downloadable even when not listed.
    ///
    /// # Errors
    ///
    /// Returns an error if the file is absent, the range is unsatisfiable, or storage fails.
    fn open_repository_file(
        &self,
        prpa: &Prpa,
        name: &FileName,
        range: Option<ByteRange>,
    ) -> impl Future<Output = Result<RepositoryFile, BackendError>> + Send;

    /// Streams a cpio archive of selected binaries in request order, including duplicates.
    ///
    /// An empty `binaries` list selects the entire `:full` view. Module filters
    /// are accepted but do not narrow results until OBSR stores module metadata.
    ///
    /// # Errors
    ///
    /// Returns an error if the target is absent or storage cannot open the archive.
    fn open_repository_cpio(
        &self,
        prpa: &Prpa,
        binaries: &[String],
        modules: &[String],
    ) -> impl Future<Output = Result<DownloadBody, BackendError>> + Send;

    /// Streams a cpio archive of a package or flavor's artifacts in filename order.
    ///
    /// An empty `binaries` list selects all artifacts except `_ccache.tar`.
    ///
    /// # Errors
    ///
    /// Returns an error if the target is absent or storage cannot open the archive.
    fn open_package_cpio(
        &self,
        prpa: &Prpa,
        package: &MultibuildName,
        binaries: &[FileName],
    ) -> impl Future<Output = Result<DownloadBody, BackendError>> + Send;
}

impl BuildResults for Backend {
    async fn status(&self, query: &ResultQuery) -> Result<ResultList, BackendError> {
        status::status(self, query).await
    }

    async fn repository_status(&self, prpa: &Prpa) -> Result<BuildRepoStatus, BackendError> {
        status::repository_status(self, prpa).await
    }

    async fn list_binaries(
        &self,
        prpa: &Prpa,
        package: &MultibuildName,
    ) -> Result<Vec<Binary>, BackendError> {
        let mut conn = self.db.pool().acquire().await.map_err(BuildError::from)?;
        let target = build::resolve_target(&mut conn, prpa)
            .await?
            .ok_or_else(BackendError::not_found)?;
        let producer = Producer::Package(package.clone());
        Ok(PgBinaries
            .list_package(&mut conn, &target, &producer)
            .await?)
    }

    async fn list_repository(&self, prpa: &Prpa) -> Result<Vec<FullBinary>, BackendError> {
        let mut conn = self.db.pool().acquire().await.map_err(BuildError::from)?;
        let target = build::resolve_target(&mut conn, prpa)
            .await?
            .ok_or_else(BackendError::not_found)?;
        Ok(PgBinaries.list_full(&mut conn, &target).await?)
    }

    async fn open_binary(
        &self,
        prpa: &Prpa,
        package: &MultibuildName,
        name: &FileName,
        range: Option<ByteRange>,
    ) -> Result<Download, BackendError> {
        let response = self
            .storage
            .get_binary(prpa, package, name, range.map(ByteRange::into_storage))
            .await
            .map_err(BackendError::storage)?;
        Download::from_response(response)
    }

    async fn open_repository_binary(
        &self,
        prpa: &Prpa,
        name: &FileName,
        range: Option<ByteRange>,
    ) -> Result<Download, BackendError> {
        Ok(self.open_repository_file(prpa, name, range).await?.download)
    }

    async fn open_repository_file(
        &self,
        prpa: &Prpa,
        name: &FileName,
        range: Option<ByteRange>,
    ) -> Result<RepositoryFile, BackendError> {
        let response = self
            .storage
            .get_repository_binary(prpa, name, range.map(ByteRange::into_storage))
            .await
            .map_err(BackendError::storage)?;
        RepositoryFile::from_response(response, name)
    }

    async fn open_repository_cpio(
        &self,
        prpa: &Prpa,
        binaries: &[String],
        modules: &[String],
    ) -> Result<DownloadBody, BackendError> {
        self.storage
            .get_repository_cpio(prpa, binaries, modules)
            .await
            .map(response_body)
            .map_err(BackendError::storage)
    }

    async fn open_package_cpio(
        &self,
        prpa: &Prpa,
        package: &MultibuildName,
        binaries: &[FileName],
    ) -> Result<DownloadBody, BackendError> {
        self.storage
            .get_package_cpio(prpa, package, binaries)
            .await
            .map(response_body)
            .map_err(BackendError::storage)
    }
}
