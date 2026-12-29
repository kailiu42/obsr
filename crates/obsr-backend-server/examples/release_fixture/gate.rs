use std::sync::{Arc, Mutex};

use anyhow::{Context, Result, bail, ensure};
use axum::body::{Body, to_bytes};
use axum::extract::Request;
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::{IntoResponse as _, Response};
use obsr_db::build::transfers::Lease;
use obsr_storage_client::ShardId;
use obsr_storage_client::routes::TRANSFER_PREPARE_VIEWS_PATH;
use obsr_storage_client::server::response::ApiError;
use obsr_storage_client::v1::MAX_PACKAGE_JSON_BYTES;
use obsr_storage_client::v1::transfer::TransferAttempt;
use tokio::sync::{Notify, oneshot};
use tokio::time::{self, Instant};
use tokio_util::sync::CancellationToken;

use crate::fixture_server::DEADLINE;
use crate::protocol::ReleasePause;

pub(super) struct Gate {
    stop: CancellationToken,
    state: Mutex<State>,
    paused: Notify,
}

enum State {
    Idle,
    Armed(Option<Observed>),
    Paused {
        lease: Lease,
        release: Option<oneshot::Sender<()>>,
        deadline: Instant,
    },
    Resumed,
}

struct Observed {
    lease: Lease,
    prepared: ShardId,
}

impl Gate {
    pub(super) fn new(stop: CancellationToken) -> Self {
        Self {
            stop,
            state: Mutex::new(State::Idle),
            paused: Notify::new(),
        }
    }

    pub(super) fn arm(&self) -> Result<()> {
        let mut state = self.state.lock().expect("fixture gate lock poisoned");
        ensure!(matches!(*state, State::Idle), "fixture gate already armed");
        *state = State::Armed(None);
        Ok(())
    }

    pub(super) async fn wait(&self) -> Result<ReleasePause> {
        time::timeout(DEADLINE, async {
            loop {
                let notified = self.paused.notified();
                {
                    let state = self.state.lock().expect("fixture gate lock poisoned");
                    match &*state {
                        State::Paused { lease, .. } => return Ok(pause(lease)),
                        State::Armed(_) => {}
                        State::Idle | State::Resumed => bail!("fixture gate is not armed"),
                    }
                }
                notified.await;
            }
        })
        .await
        .context("waiting for both destination repository prepares")?
    }

    pub(super) fn resume(&self, want: ReleasePause) -> Result<()> {
        let mut state = self.state.lock().expect("fixture gate lock poisoned");
        let State::Paused {
            lease,
            release,
            deadline,
        } = &mut *state
        else {
            bail!("fixture gate is not paused");
        };
        ensure!(
            want == pause(lease),
            "resume does not match the held transfer attempt"
        );
        ensure!(
            !self.stop.is_cancelled() && Instant::now() < *deadline,
            "fixture pause expired without resuming"
        );
        release
            .take()
            .context("prepared response was abandoned")?
            .send(())
            .map_err(|()| anyhow::anyhow!("prepared response was abandoned"))?;
        *state = State::Resumed;
        Ok(())
    }

    pub(super) fn unsettled(&self) -> Option<Lease> {
        let mut state = self.state.lock().expect("fixture gate lock poisoned");
        match std::mem::replace(&mut *state, State::Resumed) {
            State::Paused { lease, .. } | State::Armed(Some(Observed { lease, .. })) => Some(lease),
            _ => None,
        }
    }

    fn prepared(
        &self,
        shard: ShardId,
        lease: Lease,
    ) -> Result<Option<(oneshot::Receiver<()>, Instant)>, ApiError> {
        let mut state = self.state.lock().expect("fixture gate lock poisoned");
        if self.stop.is_cancelled() {
            return Err(rejected("fixture stopped before release verification"));
        }
        match &*state {
            State::Idle | State::Resumed => Ok(None),
            State::Paused { .. } => Err(rejected("fixture already holds a release attempt")),
            State::Armed(None) => {
                *state = State::Armed(Some(Observed {
                    lease,
                    prepared: shard,
                }));
                Ok(None)
            }
            State::Armed(Some(active)) if active.lease != lease => {
                Err(rejected("unexpected release attempt"))
            }
            State::Armed(Some(active)) if active.prepared == shard => {
                Err(rejected("repeated repository prepare response"))
            }
            State::Armed(Some(_)) => {
                let (release, wait) = oneshot::channel();
                let deadline = Instant::now() + DEADLINE;
                *state = State::Paused {
                    lease,
                    release: Some(release),
                    deadline,
                };
                self.paused.notify_one();
                Ok(Some((wait, deadline)))
            }
        }
    }

    pub(super) async fn prepare(
        self: Arc<Self>,
        shard: ShardId,
        request: Request,
        next: Next,
    ) -> Response {
        if request.uri().path() != TRANSFER_PREPARE_VIEWS_PATH {
            return next.run(request).await;
        }
        match self.prepare_response(shard, request, next).await {
            Ok(response) => response,
            Err(error) => error.into_response(),
        }
    }

    async fn prepare_response(
        &self,
        shard: ShardId,
        request: Request,
        next: Next,
    ) -> Result<Response, ApiError> {
        let (parts, body) = request.into_parts();
        let body = to_bytes(body, MAX_PACKAGE_JSON_BYTES)
            .await
            .map_err(|_| rejected("could not read transfer attempt"))?;
        let response = next
            .run(Request::from_parts(parts, Body::from(body.clone())))
            .await;
        if !response.status().is_success() {
            return Ok(response);
        }
        let attempt: TransferAttempt = serde_json::from_slice(&body)
            .map_err(|_| rejected("could not decode transfer attempt"))?;
        let lease = Lease {
            id: attempt.transfer_id,
            attempt: attempt.attempt,
            owner: attempt.owner,
        };
        if let Some((resume, deadline)) = self.prepared(shard, lease)? {
            // The coordinator requests source trees first and prepares repository
            // shards sequentially. Holding this successful second response keeps
            // verify and settlement from observing any complete receipt set.
            tokio::select! {
                biased;
                () = self.stop.cancelled() => {
                    return Err(rejected("fixture stopped before release verification"));
                }
                () = time::sleep_until(deadline) => {
                    self.stop.cancel();
                    return Err(rejected("fixture pause expired without resuming"));
                }
                result = resume => {
                    result.map_err(|_| rejected("fixture abandoned the preparation"))?;
                }
            }
        }
        Ok(response)
    }
}

fn pause(lease: &Lease) -> ReleasePause {
    ReleasePause {
        transfer_id: lease.id,
        attempt: lease.attempt,
    }
}

fn rejected(message: &'static str) -> ApiError {
    // A peer transfer conflict tells the real coordinator to abort the attempt.
    ApiError::new(StatusCode::CONFLICT, "transfer_conflict", message)
}
