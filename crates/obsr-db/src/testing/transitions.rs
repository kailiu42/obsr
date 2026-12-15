use obsr_model::types::TransferState;
use sqlx::PgPool;

use crate::build::jobs::BuildJobState;
use crate::pool::Db;
use crate::publish::PublishState;
use crate::sign::SignTaskState;
use crate::transitions::StateMachine;

const INSTALL: &str = r#"
    CREATE TABLE IF NOT EXISTS public.obsr_testing_transitions (
        seq bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        machine text NOT NULL,
        from_state text,
        to_state text NOT NULL
    );

    CREATE OR REPLACE FUNCTION public.obsr_testing_record_transition()
    RETURNS trigger LANGUAGE plpgsql AS $$
    DECLARE
        prior_state text;
    BEGIN
        IF TG_OP = 'UPDATE' THEN
            prior_state := OLD.state;
        END IF;
        INSERT INTO public.obsr_testing_transitions (machine, from_state, to_state)
        VALUES (TG_TABLE_NAME, prior_state, NEW.state);
        RETURN NULL;
    END
    $$;

    CREATE OR REPLACE TRIGGER obsr_testing_transition_insert
        AFTER INSERT ON public.build_jobs FOR EACH ROW
        EXECUTE FUNCTION public.obsr_testing_record_transition();
    CREATE OR REPLACE TRIGGER obsr_testing_transition_update
        AFTER UPDATE ON public.build_jobs FOR EACH ROW
        WHEN (OLD.state IS DISTINCT FROM NEW.state)
        EXECUTE FUNCTION public.obsr_testing_record_transition();

    CREATE OR REPLACE TRIGGER obsr_testing_transition_insert
        AFTER INSERT ON public.sign_tasks FOR EACH ROW
        EXECUTE FUNCTION public.obsr_testing_record_transition();
    CREATE OR REPLACE TRIGGER obsr_testing_transition_update
        AFTER UPDATE ON public.sign_tasks FOR EACH ROW
        WHEN (OLD.state IS DISTINCT FROM NEW.state)
        EXECUTE FUNCTION public.obsr_testing_record_transition();

    CREATE OR REPLACE TRIGGER obsr_testing_transition_insert
        AFTER INSERT ON public.published_repos FOR EACH ROW
        EXECUTE FUNCTION public.obsr_testing_record_transition();
    CREATE OR REPLACE TRIGGER obsr_testing_transition_update
        AFTER UPDATE ON public.published_repos FOR EACH ROW
        WHEN (OLD.state IS DISTINCT FROM NEW.state)
        EXECUTE FUNCTION public.obsr_testing_record_transition();

    CREATE OR REPLACE TRIGGER obsr_testing_transition_insert
        AFTER INSERT ON public.artifact_transfers FOR EACH ROW
        EXECUTE FUNCTION public.obsr_testing_record_transition();
    CREATE OR REPLACE TRIGGER obsr_testing_transition_update
        AFTER UPDATE ON public.artifact_transfers FOR EACH ROW
        WHEN (OLD.state IS DISTINCT FROM NEW.state)
        EXECUTE FUNCTION public.obsr_testing_record_transition();
"#;

/// Collects inserted states and state changes across sessions in one isolated database.
#[derive(Debug)]
pub struct TransitionRecorder {
    pool: PgPool,
}

impl TransitionRecorder {
    /// Installs the recorder transactionally in a migrated test fixture.
    ///
    /// Install before starting fixture writers. Reinstalling sequentially is safe
    /// and preserves undrained records. All handles share the same database log,
    /// which lives until the fixture is removed.
    ///
    /// # Errors
    ///
    /// Returns a database error if the recorder cannot be installed.
    pub async fn install(db: &Db) -> Result<Self, sqlx::Error> {
        let mut tx = db.pool().begin().await?;
        sqlx::raw_sql(INSTALL).execute(&mut *tx).await?;
        tx.commit().await?;
        Ok(Self {
            pool: db.pool().clone(),
        })
    }

    /// Atomically drains visible records in sequence assignment order, not commit order.
    ///
    /// Use one draining consumer per fixture. Records commit or roll back with
    /// the writes that produced them. To attribute records to a test step, await
    /// completion of that step's transactions before draining.
    ///
    /// # Errors
    ///
    /// Returns a database error if the drain fails.
    pub async fn take(&self) -> Result<Vec<RecordedTransition>, sqlx::Error> {
        // The log table exists only after runtime installation in a test fixture.
        sqlx::query_as::<_, RecordedTransition>(
            r#"WITH drained AS (
                   DELETE FROM public.obsr_testing_transitions
                   RETURNING seq, machine, from_state, to_state
               )
               SELECT machine, from_state AS "from", to_state AS "to"
               FROM drained ORDER BY seq"#,
        )
        .fetch_all(&self.pool)
        .await
    }
}

/// An insertion or state change observed by the recorder.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
#[non_exhaustive]
pub struct RecordedTransition {
    /// Table containing the changed row.
    pub machine: String,
    /// Previous state, or `None` for an insertion.
    pub from: Option<String>,
    /// Inserted or updated state.
    pub to: String,
}

impl RecordedTransition {
    /// Checks an insertion against initial states, or an update against allowed transitions.
    #[must_use]
    pub fn is_allowed(&self) -> bool {
        match self.machine.as_str() {
            BuildJobState::MACHINE => self.is_allowed_for::<BuildJobState>(),
            SignTaskState::MACHINE => self.is_allowed_for::<SignTaskState>(),
            PublishState::MACHINE => self.is_allowed_for::<PublishState>(),
            TransferState::MACHINE => self.is_allowed_for::<TransferState>(),
            _ => false,
        }
    }

    fn is_allowed_for<S: StateMachine>(&self) -> bool {
        let Some(to) = S::from_db_str(&self.to) else {
            return false;
        };
        match self.from.as_deref() {
            None => S::INITIAL.contains(&to),
            Some(from) => S::from_db_str(from).is_some_and(|from| S::allows(from, to)),
        }
    }
}
