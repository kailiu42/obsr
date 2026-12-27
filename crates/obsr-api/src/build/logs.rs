//! Completed log reads shared by the OBS and UI APIs.

use obsr_backend::{BackendErrorKind, ByteRange, LogEntry, LogSelect, YoctoDownloadKey};
use obsr_db::build::jobs::JobAttempt;
use obsr_model::types::{MultibuildName, Prpa};

use super::{BuildReadError, LogBody, yocto};
use crate::{app::AppState, auth::Principal, error::ApiError};

enum Origin {
    Distribution,
    Yocto(Option<YoctoDownloadKey>),
}

/// The worker's live stream contains an entire batch. Wait for reconciliation
/// instead: only the imported unit archive has trusted per-unit byte bounds.
pub(crate) async fn wait_for_archive(
    state: &AppState,
    principal: &Principal,
    target: &Prpa,
    unit: &MultibuildName,
    job: JobAttempt,
) -> Result<bool, ApiError> {
    tokio::select! {
        biased;
        () = state.build_shutdown.cancelled() => Ok(false),
        result = async {
            loop {
                tokio::time::sleep(state.sse.options().log_poll_interval).await;
                let Some(selection) =
                    yocto::log_selection(state, principal, target, unit, LogSelect::Last).await?
                else {
                    return Ok(false);
                };
                if selection.archived == Some(job) {
                    return Ok(true);
                }
                if selection.pending != Some(job) {
                    return Ok(false);
                }
            }
        } => result,
    }
}

pub(crate) struct Archive<'a> {
    state: &'a AppState,
    target: &'a Prpa,
    unit: &'a MultibuildName,
    which: LogSelect,
    origin: Origin,
}

impl<'a> Archive<'a> {
    pub(crate) fn distribution(
        state: &'a AppState,
        target: &'a Prpa,
        unit: &'a MultibuildName,
        which: LogSelect,
    ) -> Self {
        Self {
            state,
            target,
            unit,
            which,
            origin: Origin::Distribution,
        }
    }

    pub(crate) fn yocto(
        state: &'a AppState,
        target: &'a Prpa,
        unit: &'a MultibuildName,
        which: LogSelect,
        authorized: Option<JobAttempt>,
    ) -> Self {
        Self {
            state,
            target,
            unit,
            which,
            origin: Origin::Yocto(
                authorized.map(|job| YoctoDownloadKey::new(target.clone(), unit.clone(), job)),
            ),
        }
    }

    pub(crate) async fn entry(&self) -> Result<LogEntry, BuildReadError> {
        match &self.origin {
            Origin::Distribution => {
                self.state
                    .builds
                    .as_deref()
                    .ok_or(BuildReadError::Kind(BackendErrorKind::Unavailable))?
                    .archived_log_entry(self.target, self.unit, self.which)
                    .await
            }
            Origin::Yocto(Some(key)) => Ok(self
                .state
                .worker_components
                .as_deref()
                .ok_or(BuildReadError::Kind(BackendErrorKind::Unavailable))?
                .head_yocto_log(key, self.which)
                .await?),
            Origin::Yocto(None) => Err(BuildReadError::Kind(BackendErrorKind::NotFound)),
        }
    }

    pub(crate) async fn open(&self, range: Option<ByteRange>) -> Result<LogBody, BuildReadError> {
        match &self.origin {
            Origin::Distribution => {
                self.state
                    .builds
                    .as_deref()
                    .ok_or(BuildReadError::Kind(BackendErrorKind::Unavailable))?
                    .archived_log(self.target, self.unit, self.which, range)
                    .await
            }
            Origin::Yocto(Some(key)) => {
                let log = self
                    .state
                    .worker_components
                    .as_deref()
                    .ok_or(BuildReadError::Kind(BackendErrorKind::Unavailable))?
                    .open_yocto_log(key, self.which, range)
                    .await?;
                Ok(LogBody {
                    len: log.len,
                    content_range: log.content_range,
                    body: log.body,
                })
            }
            Origin::Yocto(None) => Err(BuildReadError::Kind(BackendErrorKind::NotFound)),
        }
    }
}
