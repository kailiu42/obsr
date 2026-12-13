use std::fmt::Display;
use std::num::NonZeroU32;
use std::time::Duration;

use testcontainers_modules::testcontainers::{
    ContainerAsync, ContainerRequest, Image, TestcontainersError, core::error::ClientError,
    runners::AsyncRunner,
};

struct PullRetry {
    attempts: NonZeroU32,
    initial_backoff: Duration,
}

impl PullRetry {
    const DEFAULT: Self = Self {
        attempts: NonZeroU32::new(3).expect("at least one attempt"),
        initial_backoff: Duration::from_secs(2),
    };
}

async fn retry_transient<T, E: Display, Fut: Future<Output = Result<T, E>>>(
    label: &str,
    policy: PullRetry,
    is_transient: impl Fn(&E) -> bool,
    mut op: impl FnMut() -> Fut,
) -> Result<T, E> {
    let mut backoff = policy.initial_backoff;
    for attempt in 1..policy.attempts.get() {
        match op().await {
            Err(error) if is_transient(&error) => {
                tracing::warn!(label, attempt, %error, ?backoff, "retrying image pull");
                tokio::time::sleep(backoff).await;
                backoff *= 2;
            }
            result => return result,
        }
    }
    op().await
}

// The runner pulls after a create returned 404. Later failures may already
// have a live container, so only a failed pull is safe to replay.
fn is_pull_failure(error: &TestcontainersError) -> bool {
    matches!(
        error,
        TestcontainersError::Client(ClientError::PullImage { .. })
    )
}

pub(crate) async fn start_with_pull_retry<I: Image>(
    label: &str,
    mut build: impl FnMut() -> ContainerRequest<I>,
) -> ContainerAsync<I> {
    retry_transient(label, PullRetry::DEFAULT, is_pull_failure, || {
        build().start()
    })
    .await
    .unwrap_or_else(|error| {
        if is_pull_failure(&error) {
            let attempts = PullRetry::DEFAULT.attempts;
            panic!("{label} failed after {attempts} attempts: {error:?}");
        }
        panic!("{label}: {error:?}");
    })
}

#[cfg(test)]
mod tests {
    use std::future::ready;

    use testcontainers_modules::testcontainers::{bollard, core::error::WaitContainerError};

    use super::*;

    const POLICY: PullRetry = PullRetry {
        initial_backoff: Duration::ZERO,
        ..PullRetry::DEFAULT
    };

    #[tokio::test]
    async fn recovers_on_last_attempt() {
        let mut results = [Err("pull"), Err("pull"), Ok("started")].into_iter();
        let result = retry_transient(
            "fixture",
            POLICY,
            |error| *error == "pull",
            || ready(results.next().expect("unexpected extra start")),
        )
        .await;
        assert_eq!(result, Ok("started"));
    }

    #[tokio::test]
    async fn stops_immediately_on_permanent_error() {
        let mut calls = 0;
        let result = retry_transient(
            "fixture",
            POLICY,
            |error| *error == "pull",
            || {
                calls += 1;
                ready(Err::<(), _>("startup timeout"))
            },
        )
        .await;
        assert_eq!(result, Err("startup timeout"));
        assert_eq!(calls, 1);
    }

    #[tokio::test]
    async fn returns_last_error_when_pulls_keep_failing() {
        let mut calls = 0;
        let result = retry_transient(
            "fixture",
            POLICY,
            |_| true,
            || {
                calls += 1;
                ready(Err::<(), _>(calls))
            },
        )
        .await;
        assert_eq!(calls, 3);
        assert_eq!(result, Err(3));
    }

    #[test]
    fn retries_interrupted_pull_but_not_startup_timeout() {
        let pull = ClientError::PullImage {
            descriptor: "postgres:17".into(),
            err: bollard::errors::Error::IOError {
                err: std::io::Error::other("bytes remaining on stream"),
            },
        };
        assert!(is_pull_failure(&pull.into()));
        assert!(!is_pull_failure(&WaitContainerError::StartupTimeout.into()));
    }
}
