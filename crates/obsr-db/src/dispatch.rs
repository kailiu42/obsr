//! Lease-based dispatch shared by task and build queues.

use std::future::Future;
use std::time::Duration;

use time::OffsetDateTime;

use crate::lease::Claim;

/// Claims, renews, and recovers leased work without holding a processing transaction.
pub trait DispatchQueue: Sync {
    /// Work carried by a claim.
    type Item: Send + Sync;
    /// Filter used when claiming work.
    type Selector: Sync + ?Sized;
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

    /// Renews a live attempt and returns the new expiration as measured by the backend.
    ///
    /// # Errors
    ///
    /// Returns an error if the attempt lost its lease, the duration is invalid, or renewal fails.
    fn renew(
        &self,
        claim: &Claim<Self::Item>,
        lease: Duration,
    ) -> impl Future<Output = Result<OffsetDateTime, Self::Error>> + Send;

    /// Recovers up to `limit` expired attempts and returns the number handled.
    ///
    /// # Errors
    ///
    /// Returns an error if the backend cannot recover expired work.
    fn requeue_expired(&self, limit: u32) -> impl Future<Output = Result<u64, Self::Error>> + Send;
}
