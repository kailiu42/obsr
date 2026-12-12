use futures_util::future::BoxFuture;
use obsr_backend::WorkerStatusService;
use obsr_model::xml::WorkerStatus;

use super::BuildReadError;

/// Object-safe access to the global worker and scheduler snapshot.
pub trait WorkerStatusReads: Send + Sync {
    /// Read the unfiltered snapshot; the HTTP layer applies project visibility.
    fn worker_status(&self) -> BoxFuture<'_, Result<WorkerStatus, BuildReadError>>;
}

impl<T: WorkerStatusService> WorkerStatusReads for T {
    fn worker_status(&self) -> BoxFuture<'_, Result<WorkerStatus, BuildReadError>> {
        Box::pin(async move { Ok(WorkerStatusService::worker_status(self).await?) })
    }
}
