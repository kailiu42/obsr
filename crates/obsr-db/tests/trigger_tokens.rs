#![cfg(feature = "testing")]

use std::error::Error;
use std::fmt::Debug;
use std::future::Future;
use std::pin::{Pin, pin};
use std::time::Duration;

use obsr_db::auth::trigger_tokens::{
    MessageDigest, NewTriggerToken, PgTriggerTokens, TokenChange, TokenDigest, TokenSeal,
    TokenState, TriggerError, TriggerRequest, TriggerResult, TriggerTarget, TriggerToken,
    TriggerTokenRepository,
};
use obsr_db::source::packages::{PackageRepository, PgPackages};
use obsr_db::source::projects::{PgProjects, ProjectRepository};
use obsr_db::testing::TestDb;
use obsr_model::types::{TriggerInvocationId, TriggerOperation, TriggerTokenId};
use sqlx::{PgPool, PgTransaction};
use time::OffsetDateTime;
use tokio::time::timeout;

const OLD_KEY: &str = "trigger-old";
const NEW_KEY: &str = "trigger-new";
const DESCRIPTION: &str = "fixture-description-marker";
const CIPHERTEXT: &[u8] = b"one-distinct-fixture-ciphertext-not-a-real-secret";
const NONCE: [u8; 12] = *b"nonce-marker";
const DEADLINE: Duration = Duration::from_secs(5);

struct Fixture {
    db: TestDb,
    owner: i64,
    project: i64,
    package: i64,
}

impl Fixture {
    async fn start() -> Self {
        let db = TestDb::start().await;
        let mut tx = db.db().pool().begin().await.expect("begin trigger fixture");
        let owner = sqlx::query_scalar("INSERT INTO users (login) VALUES ('owner') RETURNING id")
            .fetch_one(&mut *tx)
            .await
            .expect("seed token owner");
        sqlx::query(
            "INSERT INTO storage_shards (kind, name, internal_url, external_url, is_default)
             VALUES ('src', 'default', 'https://src.test', 'https://src.test', true),
                    ('repo', 'default', 'https://repo.test', 'https://repo.test', true)",
        )
        .execute(&mut *tx)
        .await
        .expect("seed default storage shards");
        let project = PgProjects
            .create(&mut tx, &"TriggerProject".parse().expect("valid project"))
            .await
            .expect("seed target project")
            .id;
        let package = create_package(&mut tx, project, "pkg").await;
        tx.commit().await.expect("commit trigger fixture");
        Self {
            db,
            owner,
            project,
            package,
        }
    }

    fn pool(&self) -> &PgPool {
        self.db.db().pool()
    }

    async fn issue(
        &self,
        operation: TriggerOperation,
        binding: Option<TriggerTarget>,
        tag: u8,
    ) -> TriggerToken {
        let mut tx = self.pool().begin().await.expect("begin issuance");
        let id = self
            .create(&mut tx, operation, binding, tag)
            .await
            .expect("issue sealed trigger token");
        tx.commit().await.expect("commit issuance");
        self.token(id).await
    }

    async fn create(
        &self,
        tx: &mut PgTransaction<'_>,
        operation: TriggerOperation,
        binding: Option<TriggerTarget>,
        tag: u8,
    ) -> Result<TriggerTokenId, TriggerError> {
        let id = PgTriggerTokens.reserve_id(tx).await?;
        PgTriggerTokens
            .create(
                tx,
                &NewTriggerToken {
                    id,
                    owner_id: self.owner,
                    binding,
                    operation,
                    description: DESCRIPTION,
                    digest: TokenDigest([tag; 32]),
                    seal: seal(OLD_KEY),
                },
            )
            .await?;
        Ok(id)
    }

    async fn token(&self, id: TriggerTokenId) -> TriggerToken {
        let mut conn = self.pool().acquire().await.expect("acquire token reader");
        PgTriggerTokens
            .list(&mut conn, self.owner)
            .await
            .expect("list owner tokens")
            .into_iter()
            .find(|token| token.id == id)
            .expect("issued token is present in its owner's management list")
    }

    async fn submit(&self, request: TriggerRequest) -> Result<TriggerInvocationId, TriggerError> {
        let mut tx = self.pool().begin().await.expect("begin admission");
        let result = PgTriggerTokens.start(&mut tx, request).await;
        if result.is_ok() {
            tx.commit().await.expect("commit admission");
        } else {
            tx.rollback().await.expect("roll back rejected admission");
        }
        result
    }

    async fn audit(&self, token_id: TriggerTokenId) -> Vec<Audit> {
        sqlx::query_as(
            "SELECT id, token_id, project_id, package_id, started_at, finished_at, result::text AS result, message_digest
             FROM trigger_invocations WHERE token_id = $1 ORDER BY id",
        )
        .bind(token_id.get())
        .fetch_all(self.pool())
        .await
        .expect("read persisted invocations for the token")
    }

    async fn activity(&self, id: TriggerTokenId) -> (String, Option<OffsetDateTime>) {
        sqlx::query_as("SELECT state::text, triggered_at FROM trigger_tokens WHERE id = $1")
            .bind(id.get())
            .fetch_one(self.pool())
            .await
            .expect("read persistent token state and activity, including revocations")
    }
}

#[derive(Debug, PartialEq, sqlx::FromRow)]
struct Audit {
    id: i64,
    token_id: i64,
    project_id: Option<i64>,
    package_id: Option<i64>,
    started_at: OffsetDateTime,
    finished_at: Option<OffsetDateTime>,
    result: String,
    message_digest: Option<Vec<u8>>,
}

fn seal(key_id: &str) -> TokenSeal {
    let mut ciphertext = CIPHERTEXT.to_vec();
    ciphertext.extend(key_id.as_bytes());
    TokenSeal {
        ciphertext,
        nonce: NONCE,
        key_id: key_id.to_owned(),
    }
}

fn request(
    token: &TriggerToken,
    package_id: i64,
    message_digest: Option<MessageDigest>,
) -> TriggerRequest {
    TriggerRequest {
        token_id: token.id,
        owner_id: token.owner_id,
        version: token.version,
        operation: token.operation,
        target: TriggerTarget::Package(package_id),
        message_digest,
    }
}

async fn create_package(tx: &mut PgTransaction<'_>, project_id: i64, name: &str) -> i64 {
    PgPackages
        .create(tx, project_id, &name.parse().expect("valid package name"))
        .await
        .expect("create target package")
        .id
}

async fn backend_pid(tx: &mut PgTransaction<'_>) -> i32 {
    sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut **tx)
        .await
        .expect("read PostgreSQL backend ID")
}

async fn wait_until_blocked<T: Debug>(
    blocker: &mut PgTransaction<'_>,
    waiter: i32,
    operation: Pin<&mut impl Future<Output = T>>,
) {
    let blocker_pid = backend_pid(blocker).await;
    tokio::select! {
        result = operation => {
            panic!("backend {waiter} finished without waiting for {blocker_pid}: {result:?}");
        }
        () = async {
            while !sqlx::query_scalar::<_, bool>("SELECT $1 = ANY(pg_blocking_pids($2))")
                .bind(blocker_pid)
                .bind(waiter)
                .fetch_one(&mut **blocker)
                .await
                .expect("observe PostgreSQL lock dependency")
            {
                // The database round trip yields to the waiting operation.
            }
        } => {}
    }
}

async fn commit_while_waiting<T: Debug>(
    mut blocker: PgTransaction<'_>,
    waiter: i32,
    operation: impl Future<Output = T>,
) -> T {
    timeout(DEADLINE, async {
        let mut operation = pin!(operation);
        wait_until_blocked(&mut blocker, waiter, operation.as_mut()).await;
        blocker
            .commit()
            .await
            .expect("commit while waiter is blocked");
        operation.await
    })
    .await
    .expect("waiter must block until the first transaction commits, then finish")
}

#[tokio::test]
async fn project_rebuild_records_one_target_and_waits_for_archival() {
    let f = Fixture::start().await;
    let global = f.issue(TriggerOperation::Rebuild, None, 1).await;
    let bound = f
        .issue(
            TriggerOperation::Rebuild,
            Some(TriggerTarget::Package(f.package)),
            2,
        )
        .await;
    let service = f.issue(TriggerOperation::Runservice, None, 3).await;
    let release = f.issue(TriggerOperation::Release, None, 4).await;
    let project = |token: &TriggerToken, message_digest| TriggerRequest {
        token_id: token.id,
        owner_id: token.owner_id,
        operation: token.operation,
        version: token.version,
        target: TriggerTarget::Project(f.project),
        message_digest,
    };
    for rejected in [
        project(&bound, None),
        project(&bound, Some(MessageDigest([1; 32]))),
        project(&global, Some(MessageDigest([2; 32]))),
        project(&service, None),
        project(&release, None),
    ] {
        assert_eq!(f.submit(rejected).await, Err(TriggerError::Invalid));
        assert!(f.audit(rejected.token_id).await.is_empty());
        assert_eq!(f.token(rejected.token_id).await.triggered_at, None);
    }

    let rebuild = project(&global, None);
    let id = f
        .submit(rebuild)
        .await
        .expect("admit whole-project rebuild");
    let audit = f.audit(global.id).await;
    assert_eq!(audit.len(), 1);
    assert_eq!(audit[0].id, id.get());
    assert_eq!(audit[0].project_id, Some(f.project));
    assert_eq!(audit[0].package_id, None);
    assert_eq!(audit[0].message_digest, None);
    let started = Some(audit[0].started_at);
    assert_eq!(f.token(global.id).await.triggered_at, started);

    let mut archive = f.pool().begin().await.expect("begin project archival");
    PgProjects
        .soft_delete(&mut archive, f.project)
        .await
        .expect("archive project");
    let mut admission = f.pool().begin().await.expect("begin concurrent rebuild");
    let pid = backend_pid(&mut admission).await;
    let result =
        commit_while_waiting(archive, pid, PgTriggerTokens.start(&mut admission, rebuild)).await;
    assert_eq!(result, Err(TriggerError::Target));
    admission.rollback().await.expect("end rejected admission");
    assert_eq!(f.audit(global.id).await, audit);
    assert_eq!(f.token(global.id).await.triggered_at, started);
    f.db.close().await;
}

#[tokio::test]
async fn scmsync_admits_only_the_exact_binding_and_rejects_signed_unbound_calls() {
    let f = Fixture::start().await;
    let project_binding = Some(TriggerTarget::Project(f.project));
    let package_binding = Some(TriggerTarget::Package(f.package));
    let project = f.issue(TriggerOperation::Scmsync, project_binding, 1).await;
    let package = f.issue(TriggerOperation::Scmsync, package_binding, 2).await;
    let global = f.issue(TriggerOperation::Scmsync, None, 3).await;
    assert_eq!(project.binding, project_binding);
    assert_eq!(package.binding, package_binding);

    let mut tx = f.pool().begin().await.expect("begin scmsync scope checks");
    for operation in [
        TriggerOperation::Rebuild,
        TriggerOperation::Release,
        TriggerOperation::Runservice,
    ] {
        assert_eq!(
            f.create(&mut tx, operation, project_binding, 4).await,
            Err(TriggerError::Invalid)
        );
    }
    let another_project = PgProjects
        .create(
            &mut tx,
            &"OtherProject".parse().expect("valid project name"),
        )
        .await
        .expect("create a different live project")
        .id;
    let another_package = create_package(&mut tx, f.project, "other").await;
    tx.commit().await.expect("commit additional live targets");

    let signed = Some(MessageDigest([5; 32]));
    let project_request = TriggerRequest {
        target: TriggerTarget::Project(f.project),
        ..request(&project, f.package, signed)
    };
    let package_request = request(&package, f.package, signed);
    for rejected in [
        TriggerRequest {
            target: TriggerTarget::Package(f.package),
            ..project_request
        },
        TriggerRequest {
            target: TriggerTarget::Project(another_project),
            ..project_request
        },
        TriggerRequest {
            target: TriggerTarget::Project(f.project),
            ..package_request
        },
        TriggerRequest {
            target: TriggerTarget::Package(another_package),
            ..package_request
        },
        TriggerRequest {
            target: TriggerTarget::Project(f.project),
            ..request(&global, f.package, signed)
        },
        request(&global, f.package, signed),
    ] {
        assert_eq!(f.submit(rejected).await, Err(TriggerError::Invalid));
        assert!(f.audit(rejected.token_id).await.is_empty());
    }

    let unsigned = TriggerRequest {
        message_digest: None,
        ..project_request
    };
    let first = f
        .submit(project_request)
        .await
        .expect("admit signed project");
    assert_eq!(
        f.submit(project_request).await,
        Err(TriggerError::Duplicate)
    );
    for _ in 0..2 {
        f.submit(unsigned).await.expect("admit unsigned project");
    }
    f.submit(package_request)
        .await
        .expect("admit signed package with the same digest but different token");
    f.submit(TriggerRequest {
        target: TriggerTarget::Project(f.project),
        ..request(&global, f.package, None)
    })
    .await
    .expect("admit unsigned project with the unbound token");

    let audit = f.audit(project.id).await;
    assert_eq!(audit.len(), 3);
    assert_eq!(audit[0].id, first.get());
    for (row, digest) in audit.iter().zip([Some([5; 32].as_slice()), None, None]) {
        assert_eq!(row.project_id, Some(f.project));
        assert_eq!(row.package_id, None);
        assert_eq!(row.message_digest.as_deref(), digest);
    }
    let package_audit = f.audit(package.id).await;
    assert_eq!(package_audit.len(), 1);
    assert_eq!(package_audit[0].project_id, None);
    assert_eq!(package_audit[0].package_id, Some(f.package));

    let mut archive = f.pool().begin().await.expect("begin archival");
    PgProjects
        .soft_delete(&mut archive, f.project)
        .await
        .expect("archive the bound project");
    let replacement = PgProjects
        .create(
            &mut archive,
            &"TriggerProject".parse().expect("valid project name"),
        )
        .await
        .expect("recreate the project name")
        .id;
    assert_ne!(replacement, f.project);
    archive
        .commit()
        .await
        .expect("commit archival and recreation");
    assert_eq!(f.submit(unsigned).await, Err(TriggerError::Target));
    assert_eq!(
        f.submit(TriggerRequest {
            target: TriggerTarget::Project(replacement),
            ..unsigned
        })
        .await,
        Err(TriggerError::Invalid)
    );
    assert_eq!(f.audit(project.id).await, audit);
    f.db.close().await;
}

#[tokio::test]
async fn concurrent_edits_use_the_locked_version_and_report_skipped_writes() {
    let f = Fixture::start().await;
    let token = f.issue(TriggerOperation::Rebuild, None, 1).await;
    let mut disable = f.pool().begin().await.expect("begin disable");
    PgTriggerTokens
        .update(&mut disable, f.owner, token.id, TokenChange::Disable)
        .await
        .expect("disable before editing");
    let mut edit = f.pool().begin().await.expect("begin concurrent edit");
    let pid = backend_pid(&mut edit).await;
    commit_while_waiting(
        disable,
        pid,
        PgTriggerTokens.update(
            &mut edit,
            f.owner,
            token.id,
            TokenChange::Describe("changed"),
        ),
    )
    .await
    .expect("edit the committed disabled version");
    edit.commit().await.expect("commit edit");
    let edited = f.token(token.id).await;
    assert_eq!(edited.state, TokenState::Disabled);
    assert_eq!(edited.description, "changed");
    assert_eq!(edited.version, token.version + 2);

    // Induce a zero-row write after the lock without racing a second writer past it.
    let mut tx = f.pool().begin().await.expect("begin skipped update");
    sqlx::raw_sql(
        "CREATE FUNCTION skip_edit() RETURNS trigger LANGUAGE plpgsql AS
            $$ BEGIN RETURN NULL; END $$;
         CREATE TRIGGER skip_edit BEFORE UPDATE ON trigger_tokens
            FOR EACH ROW EXECUTE FUNCTION skip_edit()",
    )
    .execute(&mut *tx)
    .await
    .expect("suppress updates in this transaction");
    assert_eq!(
        PgTriggerTokens
            .update(&mut tx, f.owner, token.id, TokenChange::Enable)
            .await,
        Err(TriggerError::Conflict)
    );
    tx.rollback().await.expect("remove fault injection");
    assert_eq!(f.token(token.id).await, edited);
    f.db.close().await;
}

#[tokio::test]
async fn disabling_or_revoking_before_admission_leaves_no_invocation() {
    let f = Fixture::start().await;
    for (tag, change, state) in [
        (1, TokenChange::Disable, "disabled"),
        (2, TokenChange::Revoke, "revoked"),
    ] {
        let token = f
            .issue(
                TriggerOperation::Rebuild,
                Some(TriggerTarget::Package(f.package)),
                tag,
            )
            .await;
        let mut update = f.pool().begin().await.expect("begin state change");
        PgTriggerTokens
            .update(&mut update, f.owner, token.id, change)
            .await
            .expect("change token state without committing");
        let mut admission = f.pool().begin().await.expect("begin concurrent admission");
        let pid = backend_pid(&mut admission).await;
        let result = commit_while_waiting(
            update,
            pid,
            PgTriggerTokens.start(&mut admission, request(&token, f.package, None)),
        )
        .await;
        assert!(result.is_err(), "{state:?} token must not be admitted");
        admission.rollback().await.expect("end rejected admission");
        assert_eq!(f.activity(token.id).await, (state.to_owned(), None));
        assert!(f.audit(token.id).await.is_empty());
        if state == "disabled" {
            let stored = f.token(token.id).await;
            assert_eq!(stored.state, TokenState::Disabled);
            assert!(matches!(
                f.submit(request(&stored, f.package, None)).await,
                Err(TriggerError::Disabled)
            ));
            let mut enable = f.pool().begin().await.expect("begin re-enable");
            PgTriggerTokens
                .update(&mut enable, f.owner, token.id, TokenChange::Enable)
                .await
                .expect("re-enable a disabled token");
            enable.commit().await.expect("commit re-enable");
            let enabled = f.token(token.id).await;
            f.submit(request(&enabled, f.package, None))
                .await
                .expect("an enabled token is usable again");
        }
    }
    f.db.close().await;
}

#[tokio::test]
async fn admission_that_commits_first_survives_later_disabling_or_revocation() {
    let f = Fixture::start().await;
    for (tag, change, state) in [
        (1, TokenChange::Disable, "disabled"),
        (2, TokenChange::Revoke, "revoked"),
    ] {
        let token = f
            .issue(
                TriggerOperation::Runservice,
                Some(TriggerTarget::Package(f.package)),
                tag,
            )
            .await;
        let mut admission = f.pool().begin().await.expect("begin admission");
        let invocation = PgTriggerTokens
            .start(&mut admission, request(&token, f.package, None))
            .await
            .expect("accept without committing yet");
        let mut update = f
            .pool()
            .begin()
            .await
            .expect("begin concurrent state change");
        let pid = backend_pid(&mut update).await;
        commit_while_waiting(
            admission,
            pid,
            PgTriggerTokens.update(&mut update, f.owner, token.id, change),
        )
        .await
        .expect("change state after admission commits");
        update.commit().await.expect("commit state change");

        let audit = f.audit(token.id).await;
        let [row] = audit.as_slice() else {
            panic!("exactly the pre-change invocation must survive");
        };
        assert_eq!(row.id, invocation.get());
        assert_eq!(row.result, "started");
        assert_eq!(
            f.activity(token.id).await,
            (state.to_owned(), Some(row.started_at))
        );

        let mut finish = f
            .pool()
            .begin()
            .await
            .expect("begin independent settlement");
        PgTriggerTokens
            .finish(&mut finish, invocation, TriggerResult::Succeeded)
            .await
            .expect("settle accepted work even after disabling or revocation");
        finish.commit().await.expect("commit settlement");
        assert_eq!(f.audit(token.id).await[0].result, "succeeded");
        assert!(f.submit(request(&token, f.package, None)).await.is_err());
        assert_eq!(f.audit(token.id).await.len(), 1);
        assert_eq!(
            f.activity(token.id).await,
            (state.to_owned(), Some(row.started_at))
        );
    }
    f.db.close().await;
}

#[tokio::test]
async fn resealing_checks_version_and_serializes_with_revocation() {
    let f = Fixture::start().await;
    let token = f
        .issue(
            TriggerOperation::Release,
            Some(TriggerTarget::Package(f.package)),
            1,
        )
        .await;
    let replacement = TokenSeal {
        nonce: [71; 12],
        ..seal(NEW_KEY)
    };
    let mut rotate = f.pool().begin().await.expect("begin reseal");
    assert_eq!(
        PgTriggerTokens
            .key_ids(&mut rotate)
            .await
            .expect("read referenced keys"),
        [OLD_KEY]
    );
    PgTriggerTokens
        .reseal(&mut rotate, f.owner, token.id, token.version, &replacement)
        .await
        .expect("reseal with the current version");
    let sealed = PgTriggerTokens
        .sealed(&mut rotate, token.id)
        .await
        .expect("read rotated material")
        .expect("resealed token still has its material");
    assert_eq!(sealed.seal.key_id, NEW_KEY);
    assert_eq!(sealed.seal.ciphertext, replacement.ciphertext);
    assert_eq!(sealed.seal.nonce, replacement.nonce);
    assert!(sealed.token.version > token.version);
    let looked_up = PgTriggerTokens
        .lookup(&mut rotate, TokenDigest([1; 32]))
        .await
        .expect("reseal preserves digest lookup")
        .expect("the unchanged digest still resolves");
    assert_eq!(looked_up.id, token.id);
    assert_eq!(looked_up.version, sealed.token.version);
    assert_eq!(
        PgTriggerTokens
            .key_ids(&mut rotate)
            .await
            .expect("read referenced keys"),
        [NEW_KEY]
    );
    assert!(
        PgTriggerTokens
            .reseal(
                &mut rotate,
                f.owner,
                token.id,
                token.version,
                &seal(OLD_KEY)
            )
            .await
            .is_err()
    );
    let mut revoke = f.pool().begin().await.expect("begin concurrent revocation");
    let pid = backend_pid(&mut revoke).await;
    commit_while_waiting(
        rotate,
        pid,
        PgTriggerTokens.update(&mut revoke, f.owner, token.id, TokenChange::Revoke),
    )
    .await
    .expect("revocation wins after reseal commits");
    revoke.commit().await.expect("commit revocation");
    assert_revoked(&f, token.id, 1).await;

    let token = f
        .issue(
            TriggerOperation::Release,
            Some(TriggerTarget::Package(f.package)),
            2,
        )
        .await;
    let mut disable = f.pool().begin().await.expect("begin disabling the token");
    PgTriggerTokens
        .update(&mut disable, f.owner, token.id, TokenChange::Disable)
        .await
        .expect("disable before revoking");
    assert_eq!(
        PgTriggerTokens
            .key_ids(&mut disable)
            .await
            .expect("read referenced keys"),
        [OLD_KEY],
        "a disabled token still needs its sealing key"
    );
    disable
        .commit()
        .await
        .expect("commit disable before revocation");
    let token = f.token(token.id).await;
    let mut revoke = f.pool().begin().await.expect("begin revocation");
    PgTriggerTokens
        .update(&mut revoke, f.owner, token.id, TokenChange::Revoke)
        .await
        .expect("revoke before the concurrent reseal");
    let mut rotate = f.pool().begin().await.expect("begin concurrent reseal");
    let pid = backend_pid(&mut rotate).await;
    assert!(
        commit_while_waiting(
            revoke,
            pid,
            PgTriggerTokens.reseal(&mut rotate, f.owner, token.id, token.version, &replacement),
        )
        .await
        .is_err()
    );
    rotate.rollback().await.expect("end rejected reseal");
    assert_revoked(&f, token.id, 2).await;
    f.db.close().await;
}

async fn assert_revoked(f: &Fixture, id: TriggerTokenId, tag: u8) {
    let (version, revoked_at, erased): (i64, Option<OffsetDateTime>, bool) = sqlx::query_as(
        "SELECT version, revoked_at, ciphertext IS NULL AND nonce IS NULL AND key_id IS NULL
         FROM trigger_tokens WHERE id = $1 AND state = 'revoked'",
    )
    .bind(id.get())
    .fetch_one(f.pool())
    .await
    .expect("inspect persistent credential erasure");
    let revoked_at = revoked_at.expect("revocation records its time");
    assert!(erased, "revocation must erase all sealed material");
    let mut tx = f
        .pool()
        .begin()
        .await
        .expect("begin checks of the revoked token");
    assert!(
        PgTriggerTokens
            .list(&mut tx, f.owner)
            .await
            .expect("list after revocation")
            .iter()
            .all(|token| token.id != id)
    );
    assert!(
        PgTriggerTokens
            .lookup(&mut tx, TokenDigest([tag; 32]))
            .await
            .expect("look up revoked digest")
            .is_none()
    );
    assert!(
        PgTriggerTokens
            .sealed(&mut tx, id)
            .await
            .expect("read revoked seal")
            .is_none()
    );
    assert!(
        PgTriggerTokens
            .key_ids(&mut tx)
            .await
            .expect("read referenced keys")
            .is_empty()
    );
    assert!(
        PgTriggerTokens
            .update(&mut tx, f.owner, id, TokenChange::Enable)
            .await
            .is_err()
    );
    assert!(
        PgTriggerTokens
            .reseal(&mut tx, f.owner, id, version, &seal(NEW_KEY))
            .await
            .is_err()
    );
    tx.commit()
        .await
        .expect("end checks of terminal revocation");
    let after_retries: OffsetDateTime = sqlx::query_scalar(
        "SELECT revoked_at FROM trigger_tokens WHERE id = $1 AND state = 'revoked'",
    )
    .bind(id.get())
    .fetch_one(f.pool())
    .await
    .expect("read durable revocation time");
    assert_eq!(after_retries, revoked_at);
}

#[tokio::test]
async fn admission_revalidates_owner_target_operation_and_version() {
    let f = Fixture::start().await;
    let bound = f
        .issue(
            TriggerOperation::Rebuild,
            Some(TriggerTarget::Package(f.package)),
            1,
        )
        .await;
    let global = f.issue(TriggerOperation::Release, None, 2).await;
    let stranger: i64 =
        sqlx::query_scalar("INSERT INTO users (login) VALUES ('stranger') RETURNING id")
            .fetch_one(f.pool())
            .await
            .expect("seed another active user");
    let mut tx = f.pool().begin().await.expect("begin management checks");
    assert!(
        PgTriggerTokens
            .list(&mut tx, stranger)
            .await
            .expect("list other user tokens")
            .is_empty()
    );
    assert!(
        PgTriggerTokens
            .update(
                &mut tx,
                stranger,
                bound.id,
                TokenChange::Describe("unowned change")
            )
            .await
            .is_err()
    );
    assert!(
        PgTriggerTokens
            .reseal(&mut tx, stranger, bound.id, bound.version, &seal(NEW_KEY))
            .await
            .is_err()
    );
    tx.commit().await.expect("commit owner-isolation checks");
    assert_eq!(f.token(bound.id).await.description, DESCRIPTION);

    let mut tx = f
        .pool()
        .begin()
        .await
        .expect("begin description and target setup");
    let other = create_package(&mut tx, f.project, "other").await;
    PgTriggerTokens
        .update(
            &mut tx,
            f.owner,
            bound.id,
            TokenChange::Describe("updated description"),
        )
        .await
        .expect("owner can edit the description");
    PgTriggerTokens
        .reseal(&mut tx, f.owner, global.id, global.version, &seal(NEW_KEY))
        .await
        .expect("advance another token's version while keeping it enabled");
    tx.commit()
        .await
        .expect("commit description and target setup");
    let current = f.token(bound.id).await;
    assert_eq!(current.description, "updated description");
    assert_eq!(current.owner_id, f.owner);
    assert_eq!(current.binding, Some(TriggerTarget::Package(f.package)));
    assert_eq!(current.operation, TriggerOperation::Rebuild);
    let fresh_global = f.token(global.id).await;
    for rejected in [
        request(&global, f.package, None),
        request(&fresh_global, f.package, Some(MessageDigest([11; 32]))),
        request(&current, other, None),
        TriggerRequest {
            owner_id: stranger,
            ..request(&current, f.package, None)
        },
        TriggerRequest {
            operation: TriggerOperation::Release,
            ..request(&current, f.package, None)
        },
    ] {
        assert!(
            f.submit(rejected).await.is_err(),
            "admission accepted a stale or mismatched request"
        );
    }

    let mut tx = f.pool().begin().await.expect("begin archived target setup");
    PgPackages
        .soft_delete(&mut tx, f.package)
        .await
        .expect("archive the bound package");
    let replacement = create_package(&mut tx, f.project, "pkg").await;
    assert_ne!(replacement, f.package);
    tx.commit().await.expect("commit same-name replacement");
    assert!(
        f.submit(request(&current, f.package, None)).await.is_err(),
        "archived package must be rejected"
    );
    assert!(
        f.submit(request(&current, replacement, None))
            .await
            .is_err(),
        "same-name replacement must not inherit the binding"
    );
    assert!(f.audit(current.id).await.is_empty());
    assert_eq!(f.token(current.id).await.triggered_at, None);
    assert_eq!(
        f.token(current.id).await.binding,
        Some(TriggerTarget::Package(f.package))
    );

    let global = fresh_global;
    let global_invocation = f
        .submit(request(&global, replacement, None))
        .await
        .expect("an unbound token may target the live replacement");
    let baseline = f.audit(global.id).await;
    assert_eq!(baseline[0].id, global_invocation.get());
    assert_eq!(baseline[0].package_id, Some(replacement));

    let mut tx = f.pool().begin().await.expect("begin suspension");
    sqlx::query("UPDATE users SET suspended_at = clock_timestamp() WHERE id = $1")
        .bind(f.owner)
        .execute(&mut *tx)
        .await
        .expect("suspend the token owner");
    tx.commit().await.expect("commit suspension");
    assert!(
        f.submit(request(&global, replacement, None)).await.is_err(),
        "suspended owner's token must be rejected"
    );
    let mut tx = f
        .pool()
        .begin()
        .await
        .expect("begin issuance for suspended owner");
    assert!(
        f.create(&mut tx, TriggerOperation::Release, None, 3)
            .await
            .is_err()
    );
    tx.rollback()
        .await
        .expect("end rejected issuance for suspended owner");

    let mut tx = f
        .pool()
        .begin()
        .await
        .expect("begin archived project setup");
    sqlx::query("UPDATE users SET suspended_at = NULL WHERE id = $1")
        .bind(f.owner)
        .execute(&mut *tx)
        .await
        .expect("restore active owner");
    PgProjects
        .soft_delete(&mut tx, f.project)
        .await
        .expect("archive target project");
    // Isolate the project liveness check even if the package row itself looks live.
    sqlx::query(
        "UPDATE packages SET deleted_at = NULL, deleted_with_project = false WHERE id = $1",
    )
    .bind(replacement)
    .execute(&mut *tx)
    .await
    .expect("expose a live-looking package within the archived project");
    tx.commit().await.expect("commit archived project setup");
    assert!(
        f.submit(request(&global, replacement, None)).await.is_err(),
        "archived project must prevent admission"
    );
    assert_eq!(f.audit(global.id).await, baseline);
    assert_eq!(
        f.token(global.id).await.triggered_at,
        Some(baseline[0].started_at)
    );
    let mut tx = f
        .pool()
        .begin()
        .await
        .expect("begin issuance for archived targets");
    for package in [f.package, replacement] {
        assert!(
            f.create(
                &mut tx,
                TriggerOperation::Release,
                Some(TriggerTarget::Package(package)),
                3
            )
            .await
            .is_err()
        );
    }
    tx.rollback()
        .await
        .expect("end rejected issuance for archived targets");
    for (statement, id, code) in [
        ("DELETE FROM users WHERE id = $1", f.owner, "23503"),
        ("DELETE FROM packages WHERE id = $1", f.package, "23503"),
        (
            "UPDATE trigger_tokens SET package_id = NULL WHERE id = $1",
            bound.id.get(),
            "23514",
        ),
    ] {
        let error = sqlx::query(statement)
            .bind(id)
            .execute(f.pool())
            .await
            .expect_err("a direct SQL writer must not orphan a token or widen its scope");
        assert_eq!(
            error.as_database_error().and_then(|e| e.code()).as_deref(),
            Some(code)
        );
    }
    f.db.close().await;
}

async fn seed_replay(f: &Fixture, id: TriggerTokenId, tag: u8, age_seconds: i32) {
    sqlx::query(
        "INSERT INTO trigger_invocations (token_id, package_id, started_at, message_digest)
         VALUES ($1, $2, clock_timestamp() - make_interval(secs => $3::integer), $4)",
    )
    .bind(id.get())
    .bind(f.package)
    .bind(age_seconds)
    .bind(&[tag; 32][..])
    .execute(f.pool())
    .await
    .expect("seed a signed invocation at a controlled age");
}

#[tokio::test]
async fn same_signed_message_is_admitted_once_per_window_but_other_runs_are_independent() {
    let f = Fixture::start().await;
    let token = f
        .issue(
            TriggerOperation::Runservice,
            Some(TriggerTarget::Package(f.package)),
            1,
        )
        .await;
    let signed = || request(&token, f.package, Some(MessageDigest([3; 32])));
    let mut first = f.pool().begin().await.expect("begin first submission");
    let accepted = PgTriggerTokens
        .start(&mut first, signed())
        .await
        .expect("start the first signed message");
    let mut second = f
        .pool()
        .begin()
        .await
        .expect("begin concurrent duplicate submission");
    let pid = backend_pid(&mut second).await;
    let duplicate =
        commit_while_waiting(first, pid, PgTriggerTokens.start(&mut second, signed())).await;
    assert!(matches!(duplicate, Err(TriggerError::Duplicate)));
    second
        .rollback()
        .await
        .expect("end the concurrent duplicate");
    let initial = f.audit(token.id).await;
    assert_eq!(initial.len(), 1);
    assert_eq!(initial[0].id, accepted.get());
    assert_eq!(
        f.token(token.id).await.triggered_at,
        Some(initial[0].started_at)
    );

    // Leave time for the round trip while still exercising the edge of the five-minute window.
    seed_replay(&f, token.id, 5, 290).await;
    assert!(matches!(
        timeout(
            DEADLINE,
            f.submit(request(&token, f.package, Some(MessageDigest([5; 32]))))
        )
        .await
        .expect("check within the remaining window"),
        Err(TriggerError::Duplicate)
    ));
    assert_eq!(
        f.token(token.id).await.triggered_at,
        Some(initial[0].started_at)
    );

    f.submit(request(&token, f.package, Some(MessageDigest([4; 32]))))
        .await
        .expect("a different signed message is independent");
    for _ in 0..2 {
        f.submit(request(&token, f.package, None))
            .await
            .expect("ordinary reruns are not deduplicated");
    }
    seed_replay(&f, token.id, 6, 300).await;
    let mut holder = f.pool().begin().await.expect("begin holding token row");
    sqlx::query("SELECT id FROM trigger_tokens WHERE id = $1 FOR UPDATE")
        .bind(token.id.get())
        .fetch_one(&mut *holder)
        .await
        .expect("lock the token without changing its version");
    let mut retry = f
        .pool()
        .begin()
        .await
        .expect("begin admission after replay window");
    let pid = backend_pid(&mut retry).await;
    let (retried, before_release) = timeout(DEADLINE, async {
        let mut admission = pin!(PgTriggerTokens.start(
            &mut retry,
            request(&token, f.package, Some(MessageDigest([6; 32]))),
        ));
        wait_until_blocked(&mut holder, pid, admission.as_mut()).await;
        let before_release: OffsetDateTime = sqlx::query_scalar("SELECT clock_timestamp()")
            .fetch_one(&mut *holder)
            .await
            .expect("sample PostgreSQL time before releasing the lock");
        holder.commit().await.expect("release the token row");
        (
            admission
                .await
                .expect("same message can rerun after a full window"),
            before_release,
        )
    })
    .await
    .expect("admission waits for the lock and resumes");
    retry
        .commit()
        .await
        .expect("commit retry after the replay window");
    let audit = f.audit(token.id).await;
    assert_eq!(audit.len(), 7);
    assert_eq!(audit[2].message_digest.as_deref(), Some([4; 32].as_slice()));
    assert_eq!(audit[3].message_digest, None);
    assert_eq!(audit[4].message_digest, None);
    assert_eq!(audit[6].id, retried.get());
    assert_eq!(audit[6].message_digest.as_deref(), Some([6; 32].as_slice()));
    assert!(
        audit[6].started_at >= before_release,
        "record acceptance time after acquiring the token lock"
    );
    assert_eq!(
        f.token(token.id).await.triggered_at,
        Some(audit[6].started_at)
    );
    f.db.close().await;
}

#[tokio::test]
async fn failed_admission_transaction_does_not_advance_activity_or_consume_replay_window() {
    let f = Fixture::start().await;
    let token = f
        .issue(
            TriggerOperation::Rebuild,
            Some(TriggerTarget::Package(f.package)),
            1,
        )
        .await;
    let first = f
        .submit(request(&token, f.package, None))
        .await
        .expect("commit baseline admission");
    let baseline = f.token(token.id).await.triggered_at;
    let signed = || request(&token, f.package, Some(MessageDigest([87; 32])));
    let mut tx = f.pool().begin().await.expect("begin aborting transaction");
    PgTriggerTokens
        .start(&mut tx, signed())
        .await
        .expect("stage a new invocation");
    let fault = sqlx::query("SELECT 1 / 0")
        .execute(&mut *tx)
        .await
        .expect_err("fail later work in the admission transaction");
    assert_eq!(
        fault
            .as_database_error()
            .and_then(|error| error.code())
            .as_deref(),
        Some("22012")
    );
    tx.rollback().await.expect("roll back failed admission");
    assert_eq!(f.token(token.id).await.triggered_at, baseline);
    let audit = f.audit(token.id).await;
    assert_eq!(audit.len(), 1);
    assert_eq!(audit[0].id, first.get());
    f.submit(signed())
        .await
        .expect("a failed transaction did not consume replay eligibility");
    assert_eq!(f.audit(token.id).await.len(), 2);
    f.db.close().await;
}

#[tokio::test]
async fn audit_keeps_only_minimal_fields_and_settlement_does_not_overwrite_terminal_results() {
    let f = Fixture::start().await;
    let token = f
        .issue(
            TriggerOperation::Rebuild,
            Some(TriggerTarget::Package(f.package)),
            1,
        )
        .await;
    let columns: Vec<String> = sqlx::query_scalar(
        "SELECT column_name FROM information_schema.columns
         WHERE table_schema = 'public' AND table_name = 'trigger_invocations'
         ORDER BY column_name",
    )
    .fetch_all(f.pool())
    .await
    .expect("inspect audit columns for unintended payload storage");
    assert_eq!(
        columns,
        [
            "finished_at",
            "id",
            "message_digest",
            "package_id",
            "project_id",
            "result",
            "started_at",
            "token_id"
        ]
    );
    for (tag, terminal, opposing, persisted) in [
        (
            9,
            TriggerResult::Succeeded,
            TriggerResult::Failed,
            "succeeded",
        ),
        (
            10,
            TriggerResult::Failed,
            TriggerResult::Succeeded,
            "failed",
        ),
    ] {
        let invocation = f
            .submit(request(&token, f.package, Some(MessageDigest([tag; 32]))))
            .await
            .expect("admit signed invocation");
        let mut started = f
            .audit(token.id)
            .await
            .pop()
            .expect("read the new audit row");
        assert_eq!(started.id, invocation.get());
        assert_eq!(started.token_id, token.id.get());
        assert_eq!(started.package_id, Some(f.package));
        assert_eq!(started.project_id, None);
        assert_eq!(started.result, "started");
        assert_eq!(started.finished_at, None);
        assert_eq!(
            started.message_digest.as_deref(),
            Some([tag; 32].as_slice())
        );
        assert_eq!(
            f.token(token.id).await.triggered_at,
            Some(started.started_at)
        );
        let mut tx = f.pool().begin().await.expect("begin first settlement");
        PgTriggerTokens
            .finish(&mut tx, invocation, terminal)
            .await
            .expect("settle started invocation");
        let mut conflict = f.pool().begin().await.expect("begin competing settlement");
        let pid = backend_pid(&mut conflict).await;
        let result = commit_while_waiting(
            tx,
            pid,
            PgTriggerTokens.finish(&mut conflict, invocation, opposing),
        )
        .await;
        assert!(matches!(result, Err(TriggerError::Conflict)));
        conflict
            .rollback()
            .await
            .expect("end conflicting settlement");
        let finished_at = f
            .audit(token.id)
            .await
            .pop()
            .expect("read terminal invocation")
            .finished_at
            .expect("settlement sets finished_at");
        assert!(finished_at >= started.started_at);
        started.result = persisted.to_owned();
        started.finished_at = Some(finished_at);

        let mut tx = f.pool().begin().await.expect("begin settlement retries");
        PgTriggerTokens
            .finish(&mut tx, invocation, terminal)
            .await
            .expect("retrying the same result is idempotent");
        tx.commit().await.expect("commit settlement retries");
        assert_eq!(f.audit(token.id).await.last(), Some(&started));
    }
    f.db.close().await;
}

#[tokio::test]
async fn sealed_material_and_digest_constraint_failures_are_redacted() {
    let f = Fixture::start().await;
    let token = f
        .issue(
            TriggerOperation::Runservice,
            Some(TriggerTarget::Package(f.package)),
            153,
        )
        .await;
    let mut tx = f.pool().begin().await.expect("begin redaction checks");
    let other_owner: i64 =
        sqlx::query_scalar("INSERT INTO users (login) VALUES ('other-owner') RETURNING id")
            .fetch_one(&mut *tx)
            .await
            .expect("seed a separate owner for the duplicate digest");
    let material = PgTriggerTokens
        .sealed(&mut tx, token.id)
        .await
        .expect("read sealed token")
        .expect("live token has a seal");
    let found = PgTriggerTokens
        .lookup(&mut tx, TokenDigest([153; 32]))
        .await
        .expect("find token by digest")
        .expect("issued digest resolves a token");
    assert_eq!(found.id, token.id);
    assert_eq!(material.token.id, token.id);
    assert_eq!(material.seal.key_id, OLD_KEY);
    assert_eq!(material.seal.nonce, NONCE);
    let id = PgTriggerTokens
        .reserve_id(&mut tx)
        .await
        .expect("reserve second token ID");
    let duplicate = NewTriggerToken {
        id,
        owner_id: other_owner,
        binding: Some(TriggerTarget::Package(f.package)),
        operation: TriggerOperation::Rebuild,
        description: DESCRIPTION,
        digest: TokenDigest([153; 32]),
        seal: seal(OLD_KEY),
    };
    let signed = request(&token, f.package, Some(MessageDigest([153; 32])));
    let edit = TokenChange::Describe(DESCRIPTION);
    assert_redacted(&format!(
        "{material:?} {found:?} {duplicate:?} {signed:?} {edit:?}"
    ));
    assert_redacted(&format!(
        "{:?} {:?} {:?}",
        material.seal,
        duplicate.digest,
        MessageDigest([153; 32])
    ));
    let error = PgTriggerTokens
        .create(&mut tx, &duplicate)
        .await
        .expect_err("token digest is unique across owners and operations");
    let mut cause: Option<&dyn Error> = Some(&error);
    while let Some(error) = cause {
        assert_redacted(&format!("{error:?} {error}"));
        cause = error.source();
    }
    tx.rollback().await.expect("roll back duplicate issuance");
    assert_eq!(
        f.token(token.id).await.operation,
        TriggerOperation::Runservice
    );
    f.db.close().await;
}

fn assert_redacted(rendered: &str) {
    let ciphertext = seal(OLD_KEY).ciphertext;
    for sensitive in [
        DESCRIPTION.to_owned(),
        OLD_KEY.to_owned(),
        str::from_utf8(&ciphertext)
            .expect("fixture ciphertext is ASCII")
            .to_owned(),
        format!("{ciphertext:?}"),
        String::from_utf8(NONCE.to_vec()).expect("fixture nonce is ASCII"),
        format!("{NONCE:?}"),
        format!("{:?}", [153; 32]),
        "99".repeat(32),
    ] {
        assert!(
            !rendered.contains(&sensitive),
            "diagnostic output disclosed trigger token material"
        );
    }
}
