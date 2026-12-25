use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::SystemTime;

use axum::extract::{Request, State};
use axum::http::{Method, header};
use axum::middleware::Next;
use axum::response::Response;
use sqlx::PgPool;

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

pub(super) struct WriteAudit<'a> {
    pool: &'a PgPool,
    roots: [&'a Path; 2],
    peer: &'a PeerRequests,
}

impl<'a> WriteAudit<'a> {
    pub(super) async fn install(
        pool: &'a PgPool,
        roots: [&'a Path; 2],
        peer: &'a PeerRequests,
    ) -> Self {
        // Statement triggers also catch writes that affect zero rows, such as upserts
        // hitting ON CONFLICT DO NOTHING. Keep the audit table out of public.
        sqlx::raw_sql(
            "
            CREATE SCHEMA pure_read_audit;
            CREATE UNLOGGED TABLE pure_read_audit.dml (
                relation text NOT NULL,
                operation text NOT NULL
            );
            CREATE FUNCTION pure_read_audit.record_dml() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                INSERT INTO pure_read_audit.dml VALUES (TG_TABLE_NAME, TG_OP);
                RETURN NULL;
            END;
            $$;
            DO $$
            DECLARE relation record;
            BEGIN
                FOR relation IN
                    SELECT c.relname
                    FROM pg_class c JOIN pg_namespace n ON c.relnamespace = n.oid
                    WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p')
                LOOP
                    EXECUTE format(
                        'CREATE TRIGGER pure_read_dml
                         AFTER INSERT OR UPDATE OR DELETE OR TRUNCATE ON public.%I
                         FOR EACH STATEMENT EXECUTE FUNCTION pure_read_audit.record_dml()',
                        relation.relname
                    );
                END LOOP;
            END;
            $$;
            ",
        )
        .execute(pool)
        .await
        .expect("install PostgreSQL statement-level write audit");
        Self { pool, roots, peer }
    }

    pub(super) async fn begin(&self) -> Window<'_> {
        sqlx::query("TRUNCATE pure_read_audit.dml")
            .execute(self.pool)
            .await
            .expect("reset write audit after fixture setup");
        Window {
            audit: self,
            volumes: self.roots.map(volume_snapshot),
            peer: self.peer.snapshot(),
        }
    }
}

pub(super) struct Window<'a> {
    audit: &'a WriteAudit<'a>,
    volumes: [VolumeSnapshot; 2],
    peer: PeerSnapshot,
}

pub(super) struct ReadCounts {
    pub(super) gets: usize,
    pub(super) ranged_gets: usize,
}

impl Window<'_> {
    pub(super) async fn assert_no_writes(self) -> ReadCounts {
        let dml: Vec<(String, String)> =
            sqlx::query_as("SELECT relation, operation FROM pure_read_audit.dml ORDER BY 1, 2")
                .fetch_all(self.audit.pool)
                .await
                .expect("read exact PostgreSQL write audit");
        assert!(dml.is_empty(), "unexpected PostgreSQL DML: {dml:?}");
        for (root, before) in self.audit.roots.into_iter().zip(self.volumes) {
            assert_eq!(
                volume_snapshot(root),
                before,
                "source volume changed: {}",
                root.display()
            );
        }
        let peer = self.audit.peer.snapshot();
        assert_eq!(
            peer.non_reads, self.peer.non_reads,
            "unexpected non-GET/HEAD peer requests"
        );
        ReadCounts {
            gets: peer.gets - self.peer.gets,
            ranged_gets: peer.ranged_gets - self.peer.ranged_gets,
        }
    }
}

type VolumeSnapshot = BTreeMap<PathBuf, (u64, SystemTime)>;

fn volume_snapshot(root: &Path) -> VolumeSnapshot {
    fn walk(root: &Path, relative: &Path, entries: &mut VolumeSnapshot) {
        let path = root.join(relative);
        let metadata = fs::symlink_metadata(&path).expect("stat source volume entry");
        entries.insert(
            relative.to_path_buf(),
            (
                metadata.len(),
                metadata.modified().expect("source volume entry mtime"),
            ),
        );
        if metadata.is_dir() {
            for child in fs::read_dir(path).expect("read source volume directory") {
                let child = child.expect("read source volume entry");
                walk(root, &relative.join(child.file_name()), entries);
            }
        }
    }

    let mut entries = BTreeMap::new();
    walk(root, Path::new(""), &mut entries);
    entries
}
