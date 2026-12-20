use std::future::Future;
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::task::JoinHandle;
use tokio::time;
use tokio_util::sync::CancellationToken;

pub(crate) const DEADLINE: Duration = Duration::from_secs(20);

pub(crate) struct Server {
    shutdown: CancellationToken,
    task: JoinHandle<Result<()>>,
}

impl Server {
    pub(crate) fn spawn<Fut>(serve: impl FnOnce(CancellationToken) -> Fut) -> Self
    where
        Fut: Future<Output = Result<()>> + Send + 'static,
    {
        let shutdown = CancellationToken::new();
        let task = tokio::spawn(serve(shutdown.clone()));
        Self { shutdown, task }
    }

    pub(crate) async fn stop(mut self) -> Result<()> {
        self.shutdown.cancel();
        time::timeout(DEADLINE, &mut self.task)
            .await
            .context("stop fixture server")??
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}
