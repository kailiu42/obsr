use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::extract::{Request, State};
use axum::http::{Method, header};
use axum::middleware::Next;
use axum::response::Response;
use sqlx::PgPool;

use super::write_audit::{WriteAudit, WriteAuditWindow};

#[derive(Clone, Default)]
pub(super) struct PeerRequests(Arc<Counts>);

#[derive(Default)]
struct Counts {
    gets: AtomicUsize,
    ranged_gets: AtomicUsize,
    non_reads: AtomicUsize,
}

#[derive(Clone, Copy)]
struct PeerSnapshot {
    gets: usize,
    ranged_gets: usize,
    non_reads: usize,
}

impl PeerRequests {
    fn snapshot(&self) -> PeerSnapshot {
        PeerSnapshot {
            gets: self.0.gets.load(Ordering::Relaxed),
            ranged_gets: self.0.ranged_gets.load(Ordering::Relaxed),
            non_reads: self.0.non_reads.load(Ordering::Relaxed),
        }
    }
}

pub(super) async fn observe_peer(
    State(requests): State<PeerRequests>,
    request: Request,
    next: Next,
) -> Response {
    match *request.method() {
        Method::GET => {
            requests.0.gets.fetch_add(1, Ordering::Relaxed);
            if request.headers().contains_key(header::RANGE) {
                requests.0.ranged_gets.fetch_add(1, Ordering::Relaxed);
            }
        }
        Method::HEAD => {}
        _ => {
            requests.0.non_reads.fetch_add(1, Ordering::Relaxed);
        }
    }
    next.run(request).await
}

pub(super) struct PeerWriteAudit<'a> {
    audit: WriteAudit<'a, 2>,
    peer: &'a PeerRequests,
}

impl<'a> PeerWriteAudit<'a> {
    pub(super) async fn install(
        pool: &'a PgPool,
        roots: [&'a Path; 2],
        peer: &'a PeerRequests,
    ) -> Self {
        Self {
            audit: WriteAudit::install(pool, roots).await,
            peer,
        }
    }

    pub(super) async fn begin(&self) -> Window<'_> {
        Window {
            audit: self.audit.begin().await,
            peer: self.peer,
            before: self.peer.snapshot(),
        }
    }
}

pub(super) struct Window<'a> {
    audit: WriteAuditWindow<'a, 2>,
    peer: &'a PeerRequests,
    before: PeerSnapshot,
}

pub(super) struct ReadCounts {
    pub(super) gets: usize,
    pub(super) ranged_gets: usize,
}

impl Window<'_> {
    pub(super) async fn assert_no_writes(self) -> ReadCounts {
        self.audit.assert_no_writes().await;
        let peer = self.peer.snapshot();
        assert_eq!(
            peer.non_reads, self.before.non_reads,
            "unexpected non-GET/HEAD peer requests"
        );
        ReadCounts {
            gets: peer.gets - self.before.gets,
            ranged_gets: peer.ranged_gets - self.before.ranged_gets,
        }
    }
}
