use std::{
    hash::{BuildHasher, RandomState},
    time::Duration,
};

use reqwest::header::HeaderValue;

use super::DataPlaneError;

/// Limits consecutive failures without forward progress, not total requests.
#[derive(Debug, Clone, Copy)]
pub struct RetryPolicy {
    pub max_stalled_attempts: u32,
    pub initial_backoff: Duration,
    pub max_backoff: Duration,
    pub max_retry_after: Duration,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_stalled_attempts: 6,
            initial_backoff: Duration::from_millis(500),
            max_backoff: Duration::from_secs(30),
            max_retry_after: Duration::from_secs(60),
        }
    }
}

pub(super) fn decimal(value: &HeaderValue) -> Option<u64> {
    let bytes = value.as_bytes();
    if bytes.len() > 20 || !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    value.to_str().ok()?.parse().ok()
}

pub(super) struct Retry<'a> {
    policy: &'a RetryPolicy,
    stalled: u32,
}

impl<'a> Retry<'a> {
    pub fn new(policy: &'a RetryPolicy) -> Self {
        Self { policy, stalled: 0 }
    }

    pub fn progress(&mut self) {
        self.stalled = 0;
    }

    fn delay(&self, error: &DataPlaneError) -> Duration {
        if let DataPlaneError::Status {
            retry_after: Some(delay),
            ..
        } = error
        {
            return (*delay).min(self.policy.max_retry_after);
        }
        let scale = 1u32 << self.stalled.saturating_sub(1).min(31);
        let cap = self
            .policy
            .initial_backoff
            .saturating_mul(scale)
            .min(self.policy.max_backoff);
        let sample = RandomState::new().hash_one(self.stalled);
        let nanos = cap.as_nanos().min(u128::from(u64::MAX));
        Duration::from_nanos(((u128::from(sample) * nanos) >> 64) as u64)
    }

    pub async fn failed(&mut self, error: DataPlaneError) -> Result<(), DataPlaneError> {
        self.stalled = self.stalled.saturating_add(1);
        if !error.is_retryable() || self.stalled >= self.policy.max_stalled_attempts {
            return Err(error);
        }
        let delay = self.delay(&error);
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use reqwest::StatusCode;

    #[test]
    fn strict_seconds_and_offsets() {
        for text in [
            "",
            "-1",
            "+1",
            " 1",
            "1 ",
            "18446744073709551616",
            "000000000000000000001",
        ] {
            assert_eq!(decimal(&HeaderValue::from_static(text)), None);
        }
        assert_eq!(
            decimal(&HeaderValue::from_static("18446744073709551615")),
            Some(u64::MAX)
        );
    }

    #[test]
    fn retry_statuses_and_caps() {
        let policy = RetryPolicy::default();
        let mut retry = Retry::new(&policy);
        retry.stalled = u32::MAX;
        for code in [
            307, 400, 401, 403, 404, 408, 409, 413, 429, 500, 501, 502, 503, 504, 507,
        ] {
            let error = DataPlaneError::Status {
                status: StatusCode::from_u16(code).expect("status"),
                retry_after: None,
            };
            assert_eq!(
                error.is_retryable(),
                matches!(code, 408 | 429 | 500 | 502 | 503 | 504 | 507)
            );
            assert!(retry.delay(&error) <= policy.max_backoff);
        }
        let busy = DataPlaneError::Status {
            status: StatusCode::SERVICE_UNAVAILABLE,
            retry_after: Some(Duration::MAX),
        };
        assert_eq!(retry.delay(&busy), policy.max_retry_after);
    }

    #[tokio::test]
    async fn progress_resets_only_the_stall_budget() {
        let policy = RetryPolicy {
            max_stalled_attempts: 2,
            initial_backoff: Duration::ZERO,
            ..RetryPolicy::default()
        };
        let mut retry = Retry::new(&policy);
        retry
            .failed(DataPlaneError::Timeout)
            .await
            .expect("first failure");
        retry.progress();
        retry
            .failed(DataPlaneError::Transport)
            .await
            .expect("fresh budget");
        assert!(matches!(
            retry.failed(DataPlaneError::Timeout).await,
            Err(DataPlaneError::Timeout)
        ));
    }
}
