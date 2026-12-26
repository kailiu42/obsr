use std::{
    sync::{Mutex, MutexGuard},
    time::Instant,
};

use axum::{body::HttpBody as _, http::StatusCode, response::Response};
use uuid::Uuid;

use crate::{
    catalog::{Action, DEV_DIAG, WriteAction},
    upstream::Mode,
};

pub(crate) struct Audit {
    pub(crate) trace_id: Uuid,
    pub(crate) subject_id: Option<i64>,
    pub(crate) rpc: Option<&'static str>,
    pub(crate) action: Option<Action>,
    pub(crate) write: Option<WriteAction>,
    pub(crate) request_bytes: usize,
    pub(crate) upstream_bytes: usize,
    pub(crate) upstream_status: Option<StatusCode>,
    pub(crate) dev_hidden: bool,
    pub(crate) write_hidden: bool,
    pub(crate) write_outcome_unknown: bool,
    pub(crate) dev_counts: Option<(usize, Option<usize>)>,
    mode: Mode,
    start: Instant,
    status: Option<StatusCode>,
    response_bytes: Option<u64>,
    streaming: bool,
}

impl Audit {
    pub(crate) fn new(mode: Mode) -> Self {
        Self {
            mode,
            trace_id: Uuid::new_v4(),
            start: Instant::now(),
            subject_id: None,
            rpc: None,
            action: None,
            write: None,
            request_bytes: 0,
            upstream_bytes: 0,
            upstream_status: None,
            dev_hidden: false,
            write_hidden: false,
            write_outcome_unknown: false,
            dev_counts: None,
            status: None,
            response_bytes: None,
            streaming: false,
        }
    }

    pub(crate) fn lock(audit: &Mutex<Self>) -> MutexGuard<'_, Self> {
        audit
            .lock()
            .expect("MCP audit updates must not panic while locked")
    }

    pub(crate) fn finish(&mut self, response: &Response, streaming: bool) {
        self.status = Some(response.status());
        self.response_bytes = response.body().size_hint().exact();
        self.streaming = streaming;
    }

    pub(crate) fn complete_call(&mut self, status: StatusCode, bytes: usize) {
        self.upstream_bytes += bytes;
        self.upstream_status = Some(status);
    }
}

impl Drop for Audit {
    fn drop(&mut self) {
        let denied = |status| {
            matches!(
                status,
                Some(StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN)
            )
        };
        let authorization = if self.dev_hidden
            || self.write_hidden
            || denied(self.status)
            || denied(self.upstream_status)
        {
            "denied"
        } else if self.subject_id.is_some() {
            "allowed"
        } else {
            "not_verified"
        };
        if let Some(action) = self.action.filter(|action| action.tool == DEV_DIAG) {
            tracing::info!(
                tool = action.tool,
                action = action.name,
                subject_id = self.subject_id,
                authorization,
                status = self
                    .upstream_status
                    .or(self.status)
                    .map(|status| status.as_u16()),
                entries = self.dev_counts.map(|(entries, _)| entries),
                omitted_lines = self.dev_counts.and_then(|(_, omitted)| omitted),
                "MCP dev diagnostic read"
            );
        }
        tracing::info!(
                trace_id = %self.trace_id,
                mode = self.mode.name(),
                subject_id = self.subject_id,
                rpc = self.rpc,
                tool = self.action.map(|action| action.tool).or(self.write.map(|action| action.tool)),
                action = self.action.map(|action| action.name).or(self.write.map(|action| action.name)),
                object = self.action.map(|action| action.target).or(self.write.map(|action| action.target)),
                authorization,
                http_status = self.status.map(|s| s.as_u16()),
                upstream_status = self.upstream_status.map(|s| s.as_u16()),
                request_bytes = self.request_bytes,
                response_bytes = self.response_bytes,
                upstream_bytes = self.upstream_bytes,
                elapsed_ms = self.start.elapsed().as_millis(),
                write_hidden = self.write_hidden,
                write_outcome_unknown = self.write_outcome_unknown,
                cancelled = self.status.is_none() || (self.streaming && self.upstream_status.is_none()),
                "MCP request"
        );
    }
}
