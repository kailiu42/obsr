use std::{net::IpAddr, time::Duration};

use axum::http::{HeaderValue, StatusCode, header};
use governor::{DefaultKeyedRateLimiter, Quota, RateLimiter, clock::Clock};
use obsr_config::components::{RateLimitConfig, RateLimitQuota};
use obsr_model::types::Login;

use crate::{auth::Principal, error::ApiError};

pub(crate) struct RateLimits(Option<Buckets>);

struct Buckets {
    authenticated: DefaultKeyedRateLimiter<Login>,
    anonymous: DefaultKeyedRateLimiter<Option<IpAddr>>,
}

impl RateLimits {
    pub(crate) fn new(config: &RateLimitConfig) -> Self {
        Self(config.enabled.then(|| Buckets {
            authenticated: RateLimiter::keyed(quota(config.authenticated)),
            anonymous: RateLimiter::keyed(quota(config.anonymous)),
        }))
    }

    pub(crate) fn retain_recent(&self) {
        if let Some(buckets) = &self.0 {
            buckets.authenticated.retain_recent();
            buckets.anonymous.retain_recent();
        }
    }

    pub(crate) fn check(
        &self,
        principal: Option<&Principal>,
        ip: Option<IpAddr>,
    ) -> Result<(), ApiError> {
        let Some(buckets) = &self.0 else {
            return Ok(());
        };
        let wait = match principal {
            Some(Principal::User { login, .. }) => wait(&buckets.authenticated, login),
            _ => wait(&buckets.anonymous, &ip),
        };
        wait.map_err(|delay| {
            let seconds = delay.as_secs() + u64::from(delay.subsec_nanos() != 0);
            ApiError::new(
                StatusCode::TOO_MANY_REQUESTS,
                "too_many_requests",
                "Too many requests",
            )
            .header(header::RETRY_AFTER, HeaderValue::from(seconds.max(1)))
        })
    }
}

fn quota(config: RateLimitQuota) -> Quota {
    Quota::per_second(config.per_second).allow_burst(config.burst)
}

fn wait<K: Clone + std::hash::Hash + Eq>(
    bucket: &DefaultKeyedRateLimiter<K>,
    key: &K,
) -> Result<(), Duration> {
    bucket
        .check_key(key)
        .map_err(|deny| deny.wait_time_from(bucket.clock().now()))
}
