use futures_util::future::BoxFuture;
use obsr_api::{WorkerStatusReads, build::BuildReadError};
use obsr_model::xml::WorkerStatus;

pub struct Workers(pub WorkerStatus);

impl WorkerStatusReads for Workers {
    fn worker_status(&self) -> BoxFuture<'_, Result<WorkerStatus, BuildReadError>> {
        Box::pin(async { Ok(self.0.clone()) })
    }
}
