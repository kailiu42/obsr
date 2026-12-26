//! Development diagnostics use explicit grants and separate, read-only data sources.

mod kube;
mod redact;

use std::{env, num::NonZeroU32, path::PathBuf, sync::Arc, time::Duration};

use anyhow::ensure;
use axum::http::StatusCode;
use governor::{DefaultKeyedRateLimiter, Quota, RateLimiter};
use obsr_config::components::{McpConfig, McpDevDebugConfig};
use obsr_db::dev_diagnostics::{self, Visibility};
use obsr_model::types::Login;
use serde_json::{Value, json};
use sqlx::{
    PgPool,
    postgres::{PgConnectOptions, PgPoolOptions},
};
use time::OffsetDateTime;
use tokio::sync::OnceCell;
use url::form_urlencoded;

use super::{Mode, Params, diag, pages::NativePage};
use crate::authz::Subject;

const FLAG: &str = "OBSR_API_DEV_DEBUG";
const ENVIRONMENT: &str = "OBSR_DEPLOY_ENVIRONMENT";
const PG: &str = "postgresql_dev";
const KUBE: &str = "kubernetes_dev";
const INVALID: StatusCode = StatusCode::BAD_REQUEST;

pub(crate) struct DevDiagnostics {
    grants: Vec<Login>,
    kube: kube::Kube,
    postgres: Postgres,
    quota: DefaultKeyedRateLimiter<(Mode, i64)>,
}

struct Postgres {
    primary_options: Arc<PgConnectOptions>,
    username: String,
    password_file: PathBuf,
    pool: OnceCell<PgPool>,
}

pub(crate) fn configure(
    mcp: Option<&McpConfig>,
    primary: &PgPool,
) -> anyhow::Result<Option<DevDiagnostics>> {
    configured(mcp)?
        .map(|config| DevDiagnostics::new(config, primary))
        .transpose()
}

pub(crate) fn configured(mcp: Option<&McpConfig>) -> anyhow::Result<Option<&McpDevDebugConfig>> {
    let flag = optional_env(FLAG)?;
    let environment = optional_env(ENVIRONMENT)?;
    let config = mcp.and_then(|mcp| mcp.dev_debug.as_ref());
    enabled(flag.as_deref(), environment.as_deref(), config.is_some())?;
    Ok(config)
}

fn optional_env(name: &str) -> anyhow::Result<Option<String>> {
    match env::var(name) {
        Ok(value) => Ok(Some(value)),
        Err(env::VarError::NotPresent) => Ok(None),
        Err(env::VarError::NotUnicode(_)) => anyhow::bail!("{name} must be UTF-8"),
    }
}

fn enabled(
    flag: Option<&str>,
    environment: Option<&str>,
    configured: bool,
) -> anyhow::Result<bool> {
    let enabled = match flag {
        None | Some("false") => false,
        Some("true") => true,
        Some(_) => anyhow::bail!("{FLAG} must be true or false"),
    };
    ensure!(
        !enabled || matches!(environment, Some("dev" | "test")),
        "{FLAG} requires {ENVIRONMENT}=dev or test"
    );
    ensure!(enabled == configured, "{FLAG} and mcp.dev_debug must agree");
    Ok(enabled)
}

impl DevDiagnostics {
    fn new(config: &McpDevDebugConfig, primary: &PgPool) -> anyhow::Result<Self> {
        let primary_options = primary.connect_options();
        ensure!(
            config.database.username != primary_options.get_username(),
            "mcp.dev_debug.database.username must differ from the primary database user"
        );
        Ok(Self {
            grants: config.grants.clone(),
            kube: kube::Kube::new(config.kubernetes.clone()),
            postgres: Postgres {
                primary_options,
                username: config.database.username.clone(),
                password_file: config.database.password_file.clone(),
                pool: OnceCell::new(),
            },
            quota: RateLimiter::keyed(Quota::per_minute(
                NonZeroU32::new(5).expect("development quota is nonzero"),
            )),
        })
    }

    pub(super) fn allows(&self, subject: &Subject) -> bool {
        subject.is_admin()
            && subject
                .login()
                .is_some_and(|login| self.grants.contains(login))
    }

    pub(super) fn retain_recent(&self) {
        self.quota.retain_recent();
    }

    pub(super) fn check_quota(&self, mode: Mode, subject: i64) -> Result<(), StatusCode> {
        self.quota
            .check_key(&(mode, subject))
            .map_err(|_| StatusCode::TOO_MANY_REQUESTS)
    }

    pub(super) async fn fetch(
        &self,
        action: &str,
        params: &Params,
        limit: usize,
        boundary: Option<String>,
    ) -> Result<NativePage, StatusCode> {
        match action {
            "pg_activity" | "pg_locks" | "pg_backlog" => {
                let limit = u32::try_from(limit)
                    .ok()
                    .and_then(NonZeroU32::new)
                    .ok_or(INVALID)?;
                match self.postgres.read(action, limit).await {
                    Ok((result, partial)) => respond(PG, result, partial, None, false),
                    Err(()) => diag::unavailable(PG).map(Into::into),
                }
            }
            "pods" | "events" | "container_log" => {
                let query = {
                    let mut query = form_urlencoded::Serializer::new(String::new());
                    for (key, value) in params {
                        if !matches!(key.as_str(), "page_limit" | "cursor") {
                            query.append_pair(key, value);
                        }
                    }
                    if action != "container_log" {
                        query.append_pair("page_limit", &limit.to_string());
                        if let Some(boundary) = boundary {
                            query.append_pair("cursor", &boundary);
                        }
                    }
                    query.finish()
                };
                match self.kube.read(action, &query).await {
                    Ok(page) => respond(KUBE, page.result, false, page.next_cursor, page.truncated),
                    Err(kube::KubeError::BadRequest) => Err(INVALID),
                    Err(kube::KubeError::Forbidden) => Err(StatusCode::FORBIDDEN),
                    Err(kube::KubeError::NotFound) => Err(StatusCode::NOT_FOUND),
                    Err(kube::KubeError::Unavailable) => diag::unavailable(KUBE).map(Into::into),
                }
            }
            _ => Err(StatusCode::NOT_FOUND),
        }
    }
}

impl Postgres {
    async fn pool(&self) -> Result<&PgPool, ()> {
        self.pool
            .get_or_try_init(|| async {
                let password = tokio::fs::read_to_string(&self.password_file)
                    .await
                    .map_err(|_| ())?;
                let password = password.trim_end_matches(['\r', '\n']);
                if password.is_empty() || password.contains('\0') {
                    return Err(());
                }
                // Preserve the main server/database and TLS configuration, but
                // replace both credentials before this option can open a connection.
                let options = (*self.primary_options)
                    .clone()
                    .username(&self.username)
                    .password(password)
                    .application_name("obsr-api-dev-diagnostics");
                Ok(PgPoolOptions::new()
                    .max_connections(2)
                    .acquire_timeout(Duration::from_secs(1))
                    .connect_lazy_with(options))
            })
            .await
    }

    async fn read(&self, action: &str, limit: NonZeroU32) -> Result<(Value, bool), ()> {
        let pool = self.pool().await?;
        match action {
            "pg_activity" => {
                let sample = dev_diagnostics::activity(pool, limit)
                    .await
                    .map_err(|_| ())?;
                let items = sample
                    .buckets
                    .into_iter()
                    .map(|bucket| {
                        json!({
                            "state": bucket.state,
                            "wait_type": bucket.wait_type,
                            "duration_bucket": bucket.duration_bucket,
                            "session_count": bucket.session_count,
                        })
                    })
                    .collect::<Vec<_>>();
                Ok((
                    json!({"items": items}),
                    sample.visibility == Visibility::Partial,
                ))
            }
            "pg_locks" => {
                let sample = dev_diagnostics::locks(pool, limit).await.map_err(|_| ())?;
                let items = sample.buckets.into_iter().map(|bucket| json!({
                    "mode": bucket.mode, "granted": bucket.granted, "lock_count": bucket.lock_count,
                })).collect::<Vec<_>>();
                Ok((
                    json!({"items": items}),
                    sample.visibility == Visibility::Partial,
                ))
            }
            "pg_backlog" => {
                let sample = dev_diagnostics::backlog(pool, limit)
                    .await
                    .map_err(|_| ())?;
                let jobs = sample
                    .jobs
                    .into_iter()
                    .map(|bucket| {
                        json!({
                            "state": bucket.state, "job_count": bucket.job_count,
                        })
                    })
                    .collect::<Vec<_>>();
                let events = sample.events.into_iter().map(|bucket| json!({
                    "pending_events": bucket.pending_events, "consumer_count": bucket.consumer_count,
                })).collect::<Vec<_>>();
                Ok((json!({"jobs": jobs, "events": events}), false))
            }
            _ => Err(()),
        }
    }
}

fn respond(
    source: &str,
    result: Value,
    partial: bool,
    boundary: Option<String>,
    truncated: bool,
) -> Result<NativePage, StatusCode> {
    let as_of = diag::timestamp(OffsetDateTime::now_utc())?;
    Ok(NativePage {
        status: StatusCode::OK,
        data: json!({
            "as_of": as_of,
            "sources": [{"name": source, "state": "fresh", "observed_at": as_of}],
            "partial": partial,
            "result": result,
        }),
        boundary,
        truncated,
    })
}

#[cfg(test)]
mod tests {
    use super::enabled;

    #[test]
    fn startup_requires_explicit_development_environment_and_matching_config() {
        for env in [
            None,
            Some(""),
            Some("staging"),
            Some("production"),
            Some("other"),
        ] {
            assert!(!enabled(None, env, false).expect("default off"));
            assert!(enabled(Some("true"), env, true).is_err());
        }
        for env in ["dev", "test"] {
            assert!(enabled(Some("true"), Some(env), true).expect("explicit opt-in"));
            assert!(!enabled(Some("false"), Some(env), false).expect("explicit off"));
            assert!(enabled(Some("true"), Some(env), false).is_err());
            assert!(enabled(None, Some(env), true).is_err());
            assert!(enabled(Some("false"), Some(env), true).is_err());
            for flag in ["", "1", "True", " true"] {
                assert!(enabled(Some(flag), Some(env), false).is_err());
            }
        }
    }
}
