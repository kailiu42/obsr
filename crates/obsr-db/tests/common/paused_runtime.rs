use std::future::Future;

use obsr_db::pool::{Db, DbOptions};
use obsr_db::testing::TestDb;

pub(super) struct PausedQueueRuntime(Option<tokio::runtime::Runtime>);

impl Drop for PausedQueueRuntime {
    fn drop(&mut self) {
        if let Some(runtime) = self.0.take() {
            runtime.shutdown_background();
        }
    }
}

pub(super) async fn run_with_paused_queue_cleanup<F, T>(
    test: &TestDb,
    operation: impl FnOnce(Db) -> F + Send + 'static,
) -> (PausedQueueRuntime, T)
where
    F: Future<Output = T>,
    T: Send + 'static,
{
    let options = DbOptions::new(test.url());
    tokio::task::spawn_blocking(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("start isolated queue runtime");
        let result = runtime.block_on(async {
            let db = Db::connect(&options)
                .await
                .expect("open independent database pool for rejected queue operation");
            operation(db).await
        });
        // Keep the connection alive but leave SQLx's deferred rollback unpolled
        // while the caller checks the row from the fixture's pool.
        (PausedQueueRuntime(Some(runtime)), result)
    })
    .await
    .expect("run rejected queue operation on isolated runtime")
}
