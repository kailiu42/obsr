//! Historical metrics projected from an operator-configured Prometheus service.

use std::fmt;
use std::time::Duration;

use reqwest::{Client, Url, redirect::Policy};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use super::{DiagnosticError, Diagnostics, Snapshot, Source, SourceState};

const MAX_RESPONSE_BYTES: usize = 16 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(2);
const SOURCE: &str = "prometheus";

/// The diagnostic metric families available to operators.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MetricComponent {
    /// Sum of the mean scheduler lookat queue depths.
    Queue,
    /// Increase in failed background tasks recorded by the database queue.
    Failure,
    /// Mean scheduler check duration.
    Schedule,
    /// Increase in worker job rejections recorded by the dispatcher.
    Reject,
    /// Increase in dispatcher matching skips across all reasons, not a count of unique jobs.
    MatchSkips,
    /// Increase in Redis errors.
    Redis,
    /// Lowest free space observed on a source or repository storage volume.
    Space,
    /// Increase in API HTTP requests.
    Requests,
}

impl MetricComponent {
    fn query(self, window: MetricWindow) -> String {
        let span = window.span();
        match self {
            Self::Queue => format!("sum(avg_over_time(obsr_scheduler_lookat_queue[{span}]))"),
            Self::Failure => format!("sum(increase(obsr_db_tasks_failed_total[{span}]))"),
            Self::Schedule => format!(
                "sum(increase(obsr_scheduler_check_seconds_sum[{span}])) / \
                 sum(increase(obsr_scheduler_check_seconds_count[{span}]))"
            ),
            Self::Reject => format!("sum(increase(obsr_dispatcher_rejected_jobs_total[{span}]))"),
            Self::MatchSkips => format!("sum(increase(obsr_dispatcher_match_skips_total[{span}]))"),
            Self::Redis => format!("sum(increase(obsr_db_redis_errors_total[{span}]))"),
            Self::Space => format!(
                "min(min_over_time({{__name__=~\"obsr_(srcstore|repostore)_volume_free_bytes\"}}[{span}]))"
            ),
            Self::Requests => format!("sum(increase(obsr_api_http_requests_total[{span}]))"),
        }
    }

    fn unit(self) -> MetricUnit {
        match self {
            Self::Queue
            | Self::Failure
            | Self::Reject
            | Self::MatchSkips
            | Self::Redis
            | Self::Requests => MetricUnit::Count,
            Self::Schedule => MetricUnit::Seconds,
            Self::Space => MetricUnit::Bytes,
        }
    }
}

/// The lookback periods accepted by the historical metric reader.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MetricWindow {
    /// Five minutes.
    #[serde(rename = "5m")]
    FiveMinutes,
    /// Fifteen minutes.
    #[serde(rename = "15m")]
    FifteenMinutes,
    /// One hour.
    #[serde(rename = "1h")]
    OneHour,
}

impl MetricWindow {
    fn span(self) -> &'static str {
        match self {
            Self::FiveMinutes => "5m",
            Self::FifteenMinutes => "15m",
            Self::OneHour => "1h",
        }
    }
}

/// Unit of a projected historical metric.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MetricUnit {
    /// A count; window averages or estimated increases can be fractional.
    Count,
    /// Duration in seconds.
    Seconds,
    /// Space in bytes.
    Bytes,
}

/// The value for one allowlisted metric over one historical window.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
#[non_exhaustive]
pub struct MetricObservation {
    /// The selected metric.
    pub component: MetricComponent,
    /// Historical lookback ending at the source observation time.
    pub window: MetricWindow,
    /// Unit of `value`.
    pub unit: MetricUnit,
    /// The aggregate, or `None` when there was no usable historical evidence.
    pub value: Option<f64>,
}

/// Reusable historical metrics client for one trusted startup-configured monitoring service.
#[derive(Clone)]
pub struct PrometheusMetrics {
    client: Client,
    endpoint: Url,
}

impl fmt::Debug for PrometheusMetrics {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrometheusMetrics").finish_non_exhaustive()
    }
}

impl PrometheusMetrics {
    /// Configures the client without contacting the monitoring service.
    ///
    /// `base_url` is the trusted Prometheus service base, including any path prefix.
    ///
    /// # Errors
    ///
    /// Returns a safe error for an invalid HTTP(S) base URL or client initialization failure.
    pub fn new(base_url: &str) -> Result<Self, DiagnosticError> {
        let mut endpoint = Url::parse(base_url).map_err(|_| DiagnosticError::InvalidInput)?;
        if !matches!(endpoint.scheme(), "http" | "https")
            || !endpoint.has_host()
            || !endpoint.username().is_empty()
            || endpoint.password().is_some()
            || endpoint.query().is_some()
            || endpoint.fragment().is_some()
        {
            return Err(DiagnosticError::InvalidInput);
        }
        endpoint
            .path_segments_mut()
            .map_err(|_| DiagnosticError::InvalidInput)?
            .pop_if_empty()
            .extend(["api", "v1", "query"]);

        let client = Client::builder()
            .redirect(Policy::none())
            .no_proxy()
            .timeout(REQUEST_TIMEOUT)
            .build()
            .map_err(|_| DiagnosticError::Unavailable)?;
        Ok(Self { client, endpoint })
    }

    async fn observe(&self, component: MetricComponent, window: MetricWindow) -> Option<Reading> {
        let query = component.query(window);
        let mut response = self
            .client
            .post(self.endpoint.clone())
            .form(&[("query", query.as_str()), ("timeout", "1s")])
            .send()
            .await
            .ok()?;
        if !response.status().is_success()
            || response
                .content_length()
                .is_some_and(|len| len > MAX_RESPONSE_BYTES as u64)
        {
            return None;
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.ok()? {
            if chunk.len() > MAX_RESPONSE_BYTES - body.len() {
                return None;
            }
            body.extend_from_slice(&chunk);
        }
        Reading::decode(&body)
    }
}

impl Diagnostics<'_> {
    /// Reads one historical aggregate without exposing monitoring addresses, labels, or queries.
    pub async fn metrics(
        &self,
        component: MetricComponent,
        window: MetricWindow,
    ) -> Snapshot<MetricObservation> {
        let reading = match self.metrics {
            Some(metrics) => metrics.observe(component, window).await,
            None => None,
        };
        let (value, source) = match reading {
            Some(reading) => (
                Some(reading.value),
                Source::new(SOURCE, Some(reading.evaluated_at), SourceState::Fresh),
            ),
            None => (None, Source::new(SOURCE, None, SourceState::Unavailable)),
        };
        self.snapshot(
            MetricObservation {
                component,
                window,
                unit: component.unit(),
                value,
            },
            vec![source],
            None,
        )
    }
}

#[derive(Debug)]
struct Reading {
    evaluated_at: OffsetDateTime,
    value: f64,
}

#[derive(Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum QueryResponse<'a> {
    Success {
        #[serde(borrow)]
        data: QueryData<'a>,
    },
    Error,
}

#[derive(Deserialize)]
#[serde(tag = "resultType", content = "result", rename_all = "snake_case")]
enum QueryData<'a> {
    Vector(#[serde(borrow)] [QuerySample<'a>; 1]),
}

#[derive(Deserialize)]
struct QuerySample<'a> {
    #[serde(borrow)]
    value: (f64, &'a str),
}

impl Reading {
    fn decode(body: &[u8]) -> Option<Self> {
        let QueryResponse::Success {
            data: QueryData::Vector([sample]),
        } = serde_json::from_slice(body).ok()?
        else {
            return None;
        };
        let value: f64 = sample.value.1.parse().ok()?;
        if !value.is_finite() || value < 0.0 {
            return None;
        }
        let timestamp = time::SignedDuration::checked_seconds_f64(sample.value.0)?;
        let evaluated_at =
            OffsetDateTime::from_unix_timestamp_nanos(timestamp.whole_nanoseconds()).ok()?;
        // The source's instant-query timestamp is the evaluation time, not a scrape timestamp.
        Some(Self {
            evaluated_at,
            value,
        })
    }
}

#[cfg(test)]
mod diagnostics {
    use super::*;
    use wiremock::matchers::{body_string_contains, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn reads_zero_matching_skips_without_treating_missing_history_as_zero() {
        let server = MockServer::start().await;
        let metrics =
            PrometheusMetrics::new(&format!("{}/monitor/", server.uri())).expect("metrics client");
        Mock::given(method("POST"))
            .and(path("/monitor/api/v1/query"))
            .and(body_string_contains(
                "query=sum%28increase%28obsr_dispatcher_match_skips_total%5B15m%5D%29%29",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_raw(
                r#"{"status":"success","data":{"resultType":"vector","result":[{"metric":{"instance":"private"},"value":[1760000000.5,"0"]}]}}"#,
                "application/json",
            ))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/monitor/api/v1/query"))
            .and(body_string_contains(
                "query=sum%28increase%28obsr_dispatcher_match_skips_total%5B5m%5D%29%29",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_raw(
                r#"{"status":"success","data":{"resultType":"vector","result":[]}}"#,
                "application/json",
            ))
            .expect(1)
            .mount(&server)
            .await;

        let zero = metrics
            .observe(MetricComponent::MatchSkips, MetricWindow::FifteenMinutes)
            .await
            .expect("monitored zero");
        assert_eq!(zero.value, 0.0);
        assert_eq!(
            zero.evaluated_at.unix_timestamp_nanos(),
            1_760_000_000_500_000_000
        );
        assert!(
            metrics
                .observe(MetricComponent::MatchSkips, MetricWindow::FiveMinutes)
                .await
                .is_none()
        );
    }

    #[tokio::test]
    async fn does_not_follow_a_monitoring_redirect() {
        let server = MockServer::start().await;
        let metrics = PrometheusMetrics::new(&server.uri()).expect("metrics client");
        Mock::given(path("/api/v1/query"))
            .respond_with(
                ResponseTemplate::new(307)
                    .insert_header("location", format!("{}/private", server.uri())),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(path("/private"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&server)
            .await;

        assert!(
            metrics
                .observe(MetricComponent::Space, MetricWindow::OneHour)
                .await
                .is_none()
        );
    }

    #[tokio::test]
    async fn discards_an_oversize_chunked_success_response() {
        let server = MockServer::start().await;
        let metrics = PrometheusMetrics::new(&server.uri()).expect("metrics client");
        let mut body = String::from(
            r#"{"status":"success","data":{"resultType":"vector","result":[{"value":[1760000000,"3"]}]}}"#,
        );
        body.extend(std::iter::repeat_n(' ', MAX_RESPONSE_BYTES));
        Mock::given(path("/api/v1/query"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("transfer-encoding", "chunked")
                    .set_body_raw(body, "application/json"),
            )
            .expect(1)
            .mount(&server)
            .await;

        assert!(
            metrics
                .observe(MetricComponent::Requests, MetricWindow::OneHour)
                .await
                .is_none()
        );
    }

    #[test]
    fn refuses_non_finite_or_ambiguous_metrics() {
        for body in [
            r#"{"status":"success","data":{"resultType":"vector","result":[{"value":[1760000000,"NaN"]}]}}"#,
            r#"{"status":"success","data":{"resultType":"vector","result":[{"value":[1760000000,"1"]},{"value":[1760000000,"2"]}]}}"#,
            r#"{"status":"success","data":{"resultType":"matrix","result":[{"values":[[1760000000,"1"]]}]}}"#,
        ] {
            assert!(Reading::decode(body.as_bytes()).is_none(), "{body}");
        }
    }
}
