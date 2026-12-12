/// Whether an expired durable lease has no fresh heartbeat for this assignment.
///
/// `last_seen` is `None` if Redis is unavailable or the assignment is absent.
/// Heartbeat times and TTL are in seconds. A heartbeat dated in the future is
/// still fresh, accommodating clock skew between replicas.
#[must_use]
pub fn reap_ready(expired: bool, last_seen: Option<i64>, now: i64, ttl: u64) -> bool {
    expired && last_seen.is_none_or(|seen| now >= seen && now.abs_diff(seen) >= ttl)
}
