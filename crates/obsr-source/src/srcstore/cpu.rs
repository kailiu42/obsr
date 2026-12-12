use std::sync::{Arc, LazyLock};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

// Recipe parsing and link worktrees share one budget, including cancelled
// requests whose blocking jobs haven't returned yet.
pub(crate) async fn acquire() -> OwnedSemaphorePermit {
    static SLOTS: LazyLock<Arc<Semaphore>> = LazyLock::new(|| {
        let threads = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
        Arc::new(Semaphore::new(threads))
    });
    SLOTS
        .clone()
        .acquire_owned()
        .await
        .expect("source CPU semaphore is never closed")
}
