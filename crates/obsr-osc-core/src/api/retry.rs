use std::time::Duration;

use reqwest::StatusCode;
use reqwest::header::{HeaderMap, RETRY_AFTER};

/// Bounded exponential delays for transient HTTP retries and long-poll restarts.
#[derive(Clone, Copy, Debug)]
pub struct RetryPolicy {
    initial: Duration,
    max: Duration,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self::new(Duration::from_secs(1), Duration::from_secs(30))
    }
}

impl RetryPolicy {
    /// Start at `initial` (or `max`, if smaller) and double the delay on each retry.
    pub fn new(initial: Duration, max: Duration) -> Self {
        Self {
            initial: initial.min(max),
            max,
        }
    }

    pub(crate) fn delay(&self, retry: u32) -> Duration {
        let mut delay = self.initial;
        if delay.is_zero() {
            return delay;
        }
        let mut exponent = retry.saturating_sub(1);
        while exponent > 0 && delay < self.max {
            // Multiply in chunks so even factors larger than u32 work for small durations.
            let shift = exponent.min(u32::BITS - 1);
            delay = delay.saturating_mul(1 << shift).min(self.max);
            exponent -= shift;
        }
        delay
    }

    fn effective_delay(&self, retry: u32, retry_after: Option<Duration>) -> Duration {
        self.delay(retry)
            .max(retry_after.unwrap_or_default())
            .min(self.max)
    }

    pub(crate) async fn backoff(
        &self,
        retry: u32,
        retry_after: Option<Duration>,
        status: Option<StatusCode>,
    ) {
        let delay = self.effective_delay(retry, retry_after);
        tracing::debug!(
            retry,
            delay_ms = delay.as_millis(),
            ?status,
            "retrying OBS request"
        );
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
    }
}

pub(crate) fn retry_after(headers: &HeaderMap) -> Option<Duration> {
    let value = headers.get(RETRY_AFTER)?.to_str().ok()?;
    if !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    value.parse().ok().map(Duration::from_secs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use reqwest::header::HeaderValue;

    #[test]
    fn exponential_delay_caps_without_overflow() {
        let policy = RetryPolicy::default();
        assert_eq!(
            [1, 2, 3, 4, 5, 6, 7, u32::MAX].map(|retry| policy.delay(retry)),
            [1, 2, 4, 8, 16, 30, 30, 30].map(Duration::from_secs)
        );

        let policy = RetryPolicy::new(Duration::from_nanos(1), Duration::from_secs(10));
        assert_eq!(policy.delay(33), Duration::from_nanos(1 << 32));
        let policy = RetryPolicy::new(Duration::from_secs(10), Duration::from_secs(2));
        assert_eq!(policy.delay(1), Duration::from_secs(2));
    }

    #[test]
    fn numeric_retry_after_can_raise_delay_up_to_the_cap() {
        let policy = RetryPolicy::default();
        for (value, seconds, delay) in [
            ("7", Some(7), 7),
            ("3600", Some(3600), 30),
            ("0", Some(0), 4),
            ("Wed, 21 Oct 2015 07:28:00 GMT", None, 4),
            ("invalid", None, 4),
            ("+9", None, 4),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(RETRY_AFTER, HeaderValue::from_static(value));
            let retry_after = retry_after(&headers);
            assert_eq!(retry_after, seconds.map(Duration::from_secs), "{value}");
            assert_eq!(
                policy.effective_delay(3, retry_after),
                Duration::from_secs(delay),
                "{value}"
            );
        }
    }
}
