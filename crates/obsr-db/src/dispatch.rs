//! Lease-based dispatch shared by task and build queues.

use std::future::Future;
use std::time::Duration;

use crate::lease::Claim;

/// Claims, renews, and recovers leased work without holding a processing transaction.
pub trait DispatchQueue: Sync {
    /// Work carried by a claim.
    type Item: Send + Sync;
    /// Filter used when claiming work.
    type Selector: Sync + ?Sized;
    /// Backend-measured lease expiration and any accompanying renewal information.
    type Renewal: Send + Sync;
    /// Authority required to recover expired work, or `()` for an unfenced queue.
    type ReapFence: Sync;
    /// Backend errors, including loss of the lease.
    type Error: std::error::Error + Send + Sync + 'static;

    /// Claims up to `limit` ready items matching `selector` on behalf of `owner`.
    ///
    /// # Errors
    ///
    /// Returns an error if the lease duration is invalid or the backend cannot claim work.
    fn claim(
        &self,
        selector: &Self::Selector,
        limit: u32,
        lease: Duration,
        owner: &str,
    ) -> impl Future<Output = Result<Vec<Claim<Self::Item>>, Self::Error>> + Send;

    /// Renews a live attempt and reports its effective expiration as measured by the backend.
    ///
    /// # Errors
    ///
    /// Returns an error if the attempt lost its lease, the duration is invalid, or renewal fails.
    fn renew(
        &self,
        claim: &Claim<Self::Item>,
        lease: Duration,
    ) -> impl Future<Output = Result<Self::Renewal, Self::Error>> + Send;

    /// Recovers up to `limit` expired attempts under `fence` and returns the number handled.
    ///
    /// # Errors
    ///
    /// Returns an error if the fence is no longer valid or the backend cannot recover expired work.
    fn requeue_expired(
        &self,
        fence: &Self::ReapFence,
        limit: u32,
    ) -> impl Future<Output = Result<u64, Self::Error>> + Send;
}
