use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use sqlx::PgPool;

/// Audits committed DML in an isolated test database and snapshots source volumes.
pub struct WriteAudit<'a, const N: usize> {
    pool: &'a PgPool,
    roots: [&'a Path; N],
}

impl<'a, const N: usize> WriteAudit<'a, N> {
    /// Installs statement triggers on all existing public tables in the test database.
    ///
    /// # Panics
    ///
    /// Panics if the triggers cannot be installed.
    pub async fn install(pool: &'a PgPool, roots: [&'a Path; N]) -> Self {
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
        Self { pool, roots }
    }

    /// Clears setup DML and takes baseline volume snapshots. Windows must not overlap.
    ///
    /// # Panics
    ///
    /// Panics if the audit log cannot be reset or a source volume cannot be read.
    pub async fn begin(&self) -> WriteAuditWindow<'_, N> {
        sqlx::query("TRUNCATE pure_read_audit.dml")
            .execute(self.pool)
            .await
            .expect("reset write audit after fixture setup");
        WriteAuditWindow {
            audit: self,
            volumes: self.roots.map(volume_snapshot),
        }
    }
}

/// A measurement window for one or more pure reads.
pub struct WriteAuditWindow<'a, const N: usize> {
    audit: &'a WriteAudit<'a, N>,
    volumes: [VolumeSnapshot; N],
}

impl<const N: usize> WriteAuditWindow<'_, N> {
    /// Asserts that no DML committed and no volume entries changed in this window.
    ///
    /// # Panics
    ///
    /// Panics on any recorded DML, snapshot difference, or failure to read either audit.
    pub async fn assert_no_writes(self) {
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
