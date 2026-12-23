//! HTTP acceptance for Release tokens against real PostgreSQL and storage shards.

#[path = "support/source.rs"]
pub mod support;

use std::{fmt::Write as _, num::NonZeroU32, pin::pin, sync::Arc};

use anyhow::{Context, Result, bail};
use axum::{
    Router,
    body::{Body, Bytes},
    http::{Method, Request, StatusCode, header},
};
use obsr_api::Api;
use obsr_backend::{Backend, source::BackendSourceService, testing::TestRelease};
use obsr_db::{
    build::{
        Target,
        binaries::{Binary, BinaryRepository as _, FullBinary, PgBinaries},
        resolve_target,
        transfers::PgTransfers,
    },
    events::EventConsumer,
    source::{
        packages::{PackageRepository as _, PgPackages},
        projects::{PgProjects, ProjectRepository as _},
        revisions::{PgSources, RevisionSelector, SourceRepository as _, SourceRevision},
        scm,
    },
    testing::TestDb,
};
use obsr_model::{
    events::{
        ArtifactTransferredV1, EventPayload as _, RepoFinishedV2, SourceChange, SourceChangedV1,
    },
    types::{PackageName, Producer, Prpa, TransferState},
};
use serde::Deserialize as _;
use sha2::{Digest as _, Sha256};
use sqlx::{PgConnection, PgPool};
use support::{ADMIN, ALICE, BOB, SourceApi, TestResponse, TriggerRing};
use wiremock::MockServer;

const RING: TriggerRing<'static> = TriggerRing {
    active: "release",
    keys: &[("release", [0x52; 32])],
};
const MAINTAINER: &str = r#"<person userid="alice" role="maintainer"/>"#;
const SOURCE_BYTES: &[u8] = b"Name: package\nVersion: 1\nRelease: 1\n";
const SCM_URL: &str = "https://git.example.invalid/source.git";
const EVENT_BATCH: NonZeroU32 = NonZeroU32::new(64).unwrap();

#[tokio::test]
async fn generic_release_writes_only_the_explicit_configured_target() -> Result<()> {
    let mut fixture = Fixture::start().await?;
    fixture.set_roles(1, MAINTAINER).await;
    let before = fixture.state(0).await?;
    let cursor = fixture.event_cursor().await?;
    let token = fixture.issue().await;

    invoke(&fixture.router, &token, &fixture.release_uri())
        .await
        .assert_error(StatusCode::FORBIDDEN, "permission_denied");
    let scenario = fixture.storage.scenario();
    let selected = &fixture.targets[1].prpa;
    let uri = format!(
        "/trigger?repository={}&arch={}&targetproject={}&targetrepository={}",
        scenario.source_repository,
        selected.arch(),
        selected.project(),
        selected.repository()
    );
    invoke(&fixture.router, &token, &uri).await.assert_ok();

    let transfers = fixture.release_ids().await?;
    assert_eq!(transfers.len(), 1);
    let released = fixture.state(1).await?;
    fixture
        .assert_released(transfers[0], &[(1, &released)])
        .await?;
    assert_eq!(fixture.state(0).await?, before, "excluded target changed");
    assert_unwritten(&mut fixture.storage, 0).await?;
    assert_handoffs(&cursor, &[fixture.targets[1].handoff()?]).await?;
    fixture.assert_audit(&token, &["succeeded"]).await?;
    fixture.close().await
}

#[tokio::test]
async fn dedicated_release_is_idempotent_until_a_destination_head_changes() -> Result<()> {
    let fixture = Fixture::start().await?;
    fixture.grant_targets().await;
    let scenario = fixture.storage.scenario();
    let source_meta = format!(
        "/source/{}/{}/_meta",
        scenario.source_project, fixture.package
    );
    let source_file = fixture.source_file(&scenario.source_project);
    let protected = fixture.read(&source_meta, ADMIN).await;
    // An authenticated non-reader exercises source protection, not the bearer challenge.
    fixture
        .call(Method::GET, &source_file, BOB, "")
        .await
        .assert_error(StatusCode::FORBIDDEN, "source_access_no_permission");
    let cursor = fixture.event_cursor().await?;
    let handoffs = [fixture.targets[0].handoff()?, fixture.targets[1].handoff()?];
    let token = fixture.issue().await;
    let uri = fixture.release_uri();

    invoke(&fixture.router, &token, &uri).await.assert_ok();
    let transfers = fixture.release_ids().await?;
    assert_eq!(transfers.len(), 1);
    let committed = fixture.states().await?;
    fixture
        .assert_released(transfers[0], &[(0, &committed[0]), (1, &committed[1])])
        .await?;
    assert_handoffs(&cursor, &handoffs).await?;

    invoke(&fixture.router, &token, &uri).await.assert_ok();
    assert_eq!(fixture.release_ids().await?, transfers);
    assert_eq!(fixture.states().await?, committed, "retry wrote live data");
    assert_handoffs(&cursor, &[]).await?;

    let edited_file = fixture.source_file(fixture.targets[0].prpa.project().as_str());
    let edit = "Name: destination-edit\nVersion: 1\nRelease: 1\n";
    fixture
        .call(Method::PUT, &edited_file, ALICE, edit)
        .await
        .assert_status(StatusCode::OK);
    assert_eq!(
        fixture.read(&edited_file, ALICE).await.as_ref(),
        edit.as_bytes()
    );
    let edited = fixture.states().await?;
    assert_ne!(edited[0].revisions.last(), committed[0].revisions.last());

    invoke(&fixture.router, &token, &uri).await.assert_ok();
    let fresh = fixture.release_ids().await?;
    assert_eq!(fresh.len(), 2, "changed HEAD did not cause a fresh release");
    assert_eq!(fresh[0], transfers[0]);
    let released = fixture.states().await?;
    for (after, before) in released.iter().zip(&edited) {
        assert!(after.revisions.starts_with(&before.revisions));
        assert_eq!(after.revisions.len(), before.revisions.len() + 1);
        assert!(after.generation > before.generation);
    }
    fixture
        .assert_released(fresh[1], &[(0, &released[0]), (1, &released[1])])
        .await?;
    assert_handoffs(&cursor, &handoffs).await?;
    assert_eq!(fixture.read(&source_meta, ADMIN).await, protected);
    fixture
        .call(Method::GET, &source_file, BOB, "")
        .await
        .assert_error(StatusCode::FORBIDDEN, "source_access_no_permission");
    fixture
        .assert_audit(&token, &["succeeded", "succeeded", "succeeded"])
        .await?;
    fixture.close().await
}

#[tokio::test]
async fn release_accepts_package_scmsync_source() -> Result<()> {
    release_from_scmsync_source(ScmScope::Package).await
}

#[tokio::test]
async fn release_accepts_project_scmsync_source() -> Result<()> {
    release_from_scmsync_source(ScmScope::Project).await
}

#[tokio::test]
async fn release_rejects_package_scmsync_destination() -> Result<()> {
    reject_scmsync_destination(ScmScope::Package).await
}

#[tokio::test]
async fn release_rejects_project_scmsync_destination() -> Result<()> {
    reject_scmsync_destination(ScmScope::Project).await
}

enum ScmScope {
    Package,
    Project,
}

async fn release_from_scmsync_source(scope: ScmScope) -> Result<()> {
    let fixture = Fixture::start().await?;
    fixture.grant_targets().await;
    fixture
        .register_scm(scope, fixture.source_project_id, fixture.source_package_id)
        .await?;
    let source = fixture.source_revision().await?;
    let cursor = fixture.event_cursor().await?;
    let token = fixture.issue().await;

    invoke(&fixture.router, &token, &fixture.release_uri())
        .await
        .assert_ok();

    let transfers = fixture.release_ids().await?;
    assert_eq!(transfers.len(), 1);
    let released = fixture.states().await?;
    fixture
        .assert_released(transfers[0], &[(0, &released[0]), (1, &released[1])])
        .await?;
    assert_eq!(
        fixture.source_revision().await?,
        source,
        "release changed the scmsync source revision"
    );
    assert_handoffs(
        &cursor,
        &[fixture.targets[0].handoff()?, fixture.targets[1].handoff()?],
    )
    .await?;
    fixture.assert_audit(&token, &["succeeded"]).await?;
    fixture.close().await
}

async fn reject_scmsync_destination(scope: ScmScope) -> Result<()> {
    let fixture = Fixture::start().await?;
    fixture.grant_targets().await;
    let cursor = fixture.event_cursor().await?;
    let token = fixture.issue().await;
    let uri = fixture.release_uri();

    invoke(&fixture.router, &token, &uri).await.assert_ok();
    let transfers = fixture.release_ids().await?;
    assert_eq!(transfers.len(), 1);
    let committed = fixture.states().await?;
    fixture
        .assert_released(transfers[0], &[(0, &committed[0]), (1, &committed[1])])
        .await?;
    assert_handoffs(
        &cursor,
        &[fixture.targets[0].handoff()?, fixture.targets[1].handoff()?],
    )
    .await?;
    fixture
        .register_scm(
            scope,
            fixture.targets[1].project_id,
            committed[1].package_id.context("released package")?,
        )
        .await?;

    invoke(&fixture.router, &token, &uri)
        .await
        .assert_error(StatusCode::FORBIDDEN, "scmsync_read_only");

    assert_eq!(
        fixture.states().await?,
        committed,
        "rejected release changed target live state"
    );
    assert_eq!(
        fixture.all_release_ids().await?,
        transfers,
        "rejected release created a transfer"
    );
    assert_handoffs(&cursor, &[]).await?;
    fixture.assert_audit(&token, &["succeeded"]).await?;
    fixture.close().await
}

#[tokio::test]
async fn settlement_rejects_revoked_second_target_permissions() -> Result<()> {
    rejects_competing_edit(CompetingEdit::RevokeMaintainer).await
}

#[tokio::test]
async fn settlement_rejects_advanced_second_target_generation() -> Result<()> {
    rejects_competing_edit(CompetingEdit::AdvanceGeneration).await
}

#[tokio::test]
async fn settlement_rejects_new_package_scmsync_registration() -> Result<()> {
    let mut fixture = Fixture::start().await?;
    fixture.grant_targets().await;
    let token = fixture.issue().await;
    let uri = fixture.release_uri();
    invoke(&fixture.router, &token, &uri).await.assert_ok();
    let committed = fixture.release_ids().await?;
    assert_eq!(committed.len(), 1);

    // Change a destination HEAD so the next invocation stages a new release
    // rather than returning the committed result of the first one.
    let first_file = fixture.source_file(fixture.targets[0].prpa.project().as_str());
    fixture
        .call(
            Method::PUT,
            &first_file,
            ALICE,
            "Name: destination-edit\nVersion: 1\nRelease: 1\n",
        )
        .await
        .assert_status(StatusCode::OK);
    let before = fixture.states().await?;
    let artifacts = [
        live_artifacts(&mut fixture.storage, 0).await?,
        live_artifacts(&mut fixture.storage, 1).await?,
    ];
    let kinds = [
        SourceChangedV1::TYPE.to_owned(),
        RepoFinishedV2::TYPE.to_owned(),
        ArtifactTransferredV1::TYPE.to_owned(),
    ];
    let last_event: i64 = sqlx::query_scalar("SELECT COALESCE(MAX(id), 0) FROM events")
        .fetch_one(fixture.pool())
        .await?;

    let second = &fixture.targets[1];
    let package_id = before[1].package_id.context("released target package")?;
    let package_meta = format!(
        "/source/{}/{}/_meta",
        second.prpa.project(),
        fixture.package
    );
    fixture.storage.arm().await?;
    let (id, response) = {
        let mut request = pin!(invoke(&fixture.router, &token, &uri));
        let pause = tokio::select! {
            pause = fixture.storage.wait_paused() => pause?,
            response = &mut request => bail!(
                "trigger finished before settlement pause: {} {}",
                response.status,
                response.text()
            ),
        };
        fixture
            .call(
                Method::PUT,
                &package_meta,
                ADMIN,
                format!("<package><scmsync>{SCM_URL}</scmsync></package>"),
            )
            .await
            .assert_ok();
        let id = pause.transfer_id;
        fixture.storage.resume(pause).await?;
        (id, request.await)
    };

    let mut conn = fixture.pool().acquire().await?;
    let source = scm::find_source(&mut conn, second.project_id, Some(package_id))
        .await?
        .context("persisted package SCM registration")?;
    assert_eq!(source.url, SCM_URL.parse()?);
    drop(conn);

    assert_eq!(fixture.states().await?, before);
    for (index, expected) in artifacts.into_iter().enumerate() {
        assert_eq!(
            live_artifacts(&mut fixture.storage, index).await?,
            expected,
            "target {index} served different source or RPM bytes"
        );
    }
    assert_eq!(fixture.release_ids().await?, committed);
    let attempt = PgTransfers.get(fixture.pool(), id).await?;
    assert_eq!(attempt.state, TransferState::Aborted);
    assert!(PgTransfers.results(fixture.pool(), id).await?.is_empty());
    // Inspect the isolated outbox directly; a consumer may wait for the global
    // transaction watermark even after this fixture's writes have committed.
    let events: Vec<(String, i16, serde_json::Value)> = sqlx::query_as(
        "SELECT kind, version, payload FROM events WHERE id > $1 AND kind = ANY($2)",
    )
    .bind(last_event)
    .bind(&kinds[..])
    .fetch_all(fixture.pool())
    .await?;
    let [(kind, version, payload)] = events.as_slice() else {
        bail!("expected only the metadata event, got {events:?}");
    };
    assert_eq!(kind, SourceChangedV1::TYPE);
    assert_eq!(u16::try_from(*version)?, SourceChangedV1::VERSION);
    assert_eq!(
        SourceChangedV1::deserialize(payload)?,
        SourceChangedV1::new(
            second.prpa.project().clone(),
            fixture.package.clone(),
            SourceChange::Meta,
        )
    );
    fixture
        .assert_audit(&token, &["succeeded", "failed"])
        .await?;
    response.assert_error(StatusCode::CONFLICT, "release_stale");
    fixture.close().await
}

enum CompetingEdit {
    RevokeMaintainer,
    AdvanceGeneration,
}

async fn rejects_competing_edit(edit: CompetingEdit) -> Result<()> {
    let mut fixture = Fixture::start().await?;
    fixture.grant_targets().await;
    let cursor = fixture.event_cursor().await?;
    let token = fixture.issue().await;
    let uri = fixture.release_uri();
    let mut expected = fixture.states().await?;
    let second = &fixture.targets[1];
    let second_meta = second.meta_uri();

    fixture.storage.arm().await?;
    let (id, attempt, revoked) = {
        let mut request = pin!(invoke(&fixture.router, &token, &uri));
        let pause = tokio::select! {
            pause = fixture.storage.wait_paused() => pause?,
            response = &mut request => bail!(
                "trigger finished before settlement pause: {} {}",
                response.status,
                response.text()
            ),
        };
        assert_eq!(
            fixture.states().await?,
            expected,
            "staging changed live state"
        );
        for index in 0..2 {
            assert_unwritten(&mut fixture.storage, index).await?;
        }

        let revoked = match edit {
            CompetingEdit::RevokeMaintainer => {
                let granted = fixture.read(&second_meta, ADMIN).await;
                fixture.set_roles(1, "").await;
                let revoked = fixture.read(&second_meta, ADMIN).await;
                assert_ne!(revoked, granted, "revocation did not change metadata");
                Some(revoked)
            }
            CompetingEdit::AdvanceGeneration => {
                let mut tx = fixture.pool().begin().await?;
                let generation = expected[1].generation;
                let advanced = PgBinaries
                    .update_full_entries(&mut tx, &second.target, &[], generation)
                    .await?;
                tx.commit().await?;
                assert!(advanced > generation);
                expected[1].generation = advanced;
                None
            }
        };

        let (id, attempt) = (pause.transfer_id, pause.attempt);
        fixture.storage.resume(pause).await?;
        request
            .await
            .assert_error(StatusCode::CONFLICT, "transfer_conflict");
        (id, attempt, revoked)
    };

    let transfer = PgTransfers.get(fixture.pool(), id).await?;
    assert_eq!(transfer.attempt, attempt);
    assert_eq!(transfer.state, TransferState::Aborted);
    assert!(PgTransfers.results(fixture.pool(), id).await?.is_empty());
    assert_eq!(
        fixture.states().await?,
        expected,
        "aborted release changed live state or discarded the external edit"
    );
    for index in 0..2 {
        assert_unwritten(&mut fixture.storage, index).await?;
    }
    if let Some(revoked) = revoked {
        assert_eq!(fixture.read(&second_meta, ADMIN).await, revoked);
    }
    assert_handoffs(&cursor, &[]).await?;
    fixture.assert_audit(&token, &["failed"]).await?;
    fixture.close().await
}

struct Token {
    id: i64,
    value: String,
}

async fn invoke(router: &Router, token: &Token, uri: &str) -> TestResponse {
    SourceApi::send_to(
        router,
        Request::post(uri)
            .header(header::AUTHORIZATION, format!("Token {}", token.value))
            .body(Body::empty())
            .expect("release trigger request"),
    )
    .await
}

struct Destination {
    prpa: Prpa,
    project_id: i64,
    target: Target,
}

impl Destination {
    async fn resolve(conn: &mut PgConnection, prpa: Prpa) -> Result<Self> {
        let project = PgProjects
            .get_by_name(conn, prpa.project())
            .await?
            .context("destination project")?;
        let target = resolve_target(conn, &prpa)
            .await?
            .context("destination repository")?;
        Ok(Self {
            prpa,
            project_id: project.id,
            target,
        })
    }

    fn meta_uri(&self) -> String {
        format!("/source/{}/_meta", self.prpa.project())
    }

    fn handoff(&self) -> Result<RepoFinishedV2> {
        Ok(RepoFinishedV2::new(
            self.prpa.clone(),
            self.target.repository_id.try_into()?,
            None,
        ))
    }
}

#[derive(Debug, PartialEq, Eq)]
struct LiveState {
    package_id: Option<i64>,
    revisions: Vec<i64>,
    generation: i64,
    binaries: Vec<Binary>,
    full: Vec<FullBinary>,
}

struct Fixture {
    router: Router,
    _idp: MockServer,
    storage: TestRelease,
    database: TestDb,
    source_project_id: i64,
    source_package_id: i64,
    package: PackageName,
    producer: Producer,
    targets: [Destination; 2],
}

impl Fixture {
    async fn start() -> Result<Self> {
        let database = TestDb::start().await;
        let storage = TestRelease::start(database.url()).await?;
        let scenario = storage.scenario();
        let db = database.db();
        let (idp, config) = SourceApi::identity_with_keys(RING).await;
        let sources = BackendSourceService::connect(db.clone(), &scenario.token_path)?;
        let backend = Backend::connect(db.clone(), &scenario.token_path)?;
        let router = Api::new(&config, db.pool().clone(), None, Arc::new(sources))?
            .with_build_reads(Arc::new(backend))
            .router();

        // The fixture seeds a separate service-test actor. Resolve Alice through
        // OIDC before assigning her local roles through package metadata.
        SourceApi::call_on(&router, Method::GET, "/source", Some(ALICE), "")
            .await
            .assert_status(StatusCode::OK);
        SourceApi::call_on(
            &router,
            Method::PUT,
            &format!(
                "/source/{}/{}/_meta",
                scenario.source_project, scenario.package
            ),
            Some(ADMIN),
            format!(
                r#"<package>{MAINTAINER}<person userid="alice" role="reader"/>
                    <sourceaccess><disable/></sourceaccess></package>"#
            ),
        )
        .await
        .assert_ok();

        let mut conn = db.pool().acquire().await?;
        let project = PgProjects
            .get_by_name(&mut conn, &scenario.source_project.parse()?)
            .await?
            .context("source project")?;
        let package = scenario.package.parse()?;
        let source_package = PgPackages
            .get_by_name(&mut conn, project.id, &package)
            .await?
            .context("source package")?;
        let coordinates = |index: usize| -> Result<Prpa> {
            let target = &scenario.targets[index];
            Ok(Prpa::new(
                target.project.parse()?,
                target.repository.parse()?,
                scenario.arch.parse()?,
            ))
        };
        let targets = [
            Destination::resolve(&mut conn, coordinates(0)?).await?,
            Destination::resolve(&mut conn, coordinates(1)?).await?,
        ];
        let producer = Producer::Package(scenario.package.parse()?);
        drop(conn);
        Ok(Self {
            router,
            _idp: idp,
            storage,
            database,
            source_project_id: project.id,
            source_package_id: source_package.id,
            package,
            producer,
            targets,
        })
    }

    fn pool(&self) -> &PgPool {
        self.database.db().pool()
    }

    fn release_uri(&self) -> String {
        format!(
            "/trigger/release?repository={}",
            self.storage.scenario().source_repository
        )
    }

    fn source_file(&self, project: &str) -> String {
        format!(
            "/source/{project}/{}/{}",
            self.package,
            self.storage.scenario().source_file
        )
    }

    async fn call(
        &self,
        method: Method,
        uri: &str,
        bearer: &str,
        body: impl Into<Body>,
    ) -> TestResponse {
        SourceApi::call_on(&self.router, method, uri, Some(bearer), body).await
    }

    async fn read(&self, uri: &str, bearer: &str) -> Bytes {
        let response = self.call(Method::GET, uri, bearer, "").await;
        response.assert_status(StatusCode::OK);
        response.body
    }

    async fn set_roles(&self, index: usize, roles: &str) {
        let destination = &self.targets[index];
        let repo = destination.prpa.repository();
        let arch = destination.prpa.arch();
        self.call(
            Method::PUT,
            &destination.meta_uri(),
            ADMIN,
            format!(
                r#"<project>{roles}<repository name="{repo}"><arch>{arch}</arch></repository></project>"#
            ),
        )
        .await
        .assert_ok();
    }

    async fn grant_targets(&self) {
        for index in 0..self.targets.len() {
            self.set_roles(index, MAINTAINER).await;
        }
    }

    async fn register_scm(&self, scope: ScmScope, project_id: i64, package_id: i64) -> Result<()> {
        let package_id = match scope {
            ScmScope::Package => Some(package_id),
            ScmScope::Project => None,
        };
        let url = SCM_URL.parse()?;
        let mut tx = self.pool().begin().await?;
        scm::set_source(&mut tx, project_id, package_id, &url).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn source_revision(&self) -> Result<SourceRevision> {
        let mut conn = self.pool().acquire().await?;
        PgSources
            .get_revision(&mut conn, self.source_package_id, RevisionSelector::Latest)
            .await?
            .context("release source revision")
    }

    async fn issue(&self) -> Token {
        let project = &self.storage.scenario().source_project;
        let (id, value) = self
            .call(
                Method::POST,
                &format!(
                    "/person/alice/token?operation=release&project={project}&package={}",
                    self.package
                ),
                ALICE,
                "",
            )
            .await
            .issued_trigger_token();
        Token { id, value }
    }

    async fn event_cursor(&self) -> Result<EventConsumer> {
        let kinds = [RepoFinishedV2::TYPE.to_owned()];
        let cursor =
            EventConsumer::register(self.pool(), "http-release-settlement", Some(&kinds)).await?;
        cursor.begin(EVENT_BATCH).await?.commit().await?;
        Ok(cursor)
    }

    async fn release_ids(&self) -> Result<Vec<i64>> {
        Ok(PgTransfers
            .released(self.pool(), self.source_package_id)
            .await?
            .into_iter()
            .map(|transfer| transfer.id)
            .collect())
    }

    async fn all_release_ids(&self) -> Result<Vec<i64>> {
        Ok(sqlx::query_scalar(
            "SELECT id FROM artifact_transfers WHERE kind = 'release' AND source_package_id = $1
             ORDER BY id",
        )
        .bind(self.source_package_id)
        .fetch_all(self.pool())
        .await?)
    }

    async fn state(&self, index: usize) -> Result<LiveState> {
        let mut conn = self.pool().acquire().await?;
        let destination = &self.targets[index];
        let package_id = PgPackages
            .get_by_name(&mut conn, destination.project_id, &self.package)
            .await?
            .map(|package| package.id);
        let revisions = if let Some(id) = package_id {
            PgSources
                .history(&mut conn, id)
                .await?
                .into_iter()
                .map(|revision| revision.id)
                .collect()
        } else {
            Vec::new()
        };
        let target = &destination.target;
        Ok(LiveState {
            package_id,
            revisions,
            generation: PgBinaries.full_generation(&mut conn, target).await?,
            binaries: PgBinaries
                .list_package(&mut conn, target, &self.producer)
                .await?,
            full: PgBinaries.list_full(&mut conn, target).await?,
        })
    }

    async fn states(&self) -> Result<[LiveState; 2]> {
        Ok([self.state(0).await?, self.state(1).await?])
    }

    async fn assert_released(&self, id: i64, expected: &[(usize, &LiveState)]) -> Result<()> {
        let results = PgTransfers.results(self.pool(), id).await?;
        assert_eq!(results.len(), expected.len(), "committed release targets");
        let filename = &self.storage.scenario().binary_file;
        for &(index, state) in expected {
            let destination = &self.targets[index];
            let result = results
                .iter()
                .find(|result| result.receipt.repository_id == destination.target.repository_id)
                .with_context(|| format!("missing committed result for {}", destination.prpa))?;
            assert_eq!(state.package_id, Some(result.package_id));
            assert_eq!(state.revisions.last(), Some(&result.revision_id));
            assert_eq!(state.generation, result.generation);
            let source = self
                .read(
                    &self.source_file(destination.prpa.project().as_str()),
                    ALICE,
                )
                .await;
            assert_eq!(
                source.as_ref(),
                SOURCE_BYTES,
                "source for {}",
                destination.prpa
            );

            let rpm = self
                .read(
                    &format!("/build/{}/{}/{filename}", destination.prpa, self.package),
                    ALICE,
                )
                .await;
            let binary = state
                .binaries
                .iter()
                .find(|binary| binary.file.filename.as_str() == filename)
                .context("live RPM record")?;
            assert_eq!(binary.file.size, u64::try_from(rpm.len())?);
            let mut digest = String::with_capacity(64);
            for byte in Sha256::digest(&rpm) {
                write!(digest, "{byte:02x}")?;
            }
            assert_eq!(
                digest,
                binary.file.sha256.as_str(),
                "RPM for {}",
                destination.prpa
            );
            assert!(
                result.files.iter().any(|file| {
                    file.binary_id == binary.id && file.sha256 == binary.file.sha256
                })
            );
            assert!(state.full.iter().any(|entry| entry.binary.id == binary.id));
        }
        Ok(())
    }

    async fn assert_audit(&self, token: &Token, expected: &[&str]) -> Result<()> {
        let outcomes: Vec<String> = sqlx::query_scalar(
            "SELECT result FROM trigger_invocations WHERE token_id = $1 ORDER BY id",
        )
        .bind(token.id)
        .fetch_all(self.pool())
        .await?;
        assert_eq!(outcomes, expected);
        Ok(())
    }

    async fn close(self) -> Result<()> {
        self.storage.close().await?;
        self.database.close().await;
        Ok(())
    }
}

async fn assert_unwritten(storage: &mut TestRelease, index: usize) -> Result<()> {
    assert!(
        storage.source(index).await?.is_none(),
        "target {index} exposed source"
    );
    assert!(
        storage.binary(index).await?.is_none(),
        "target {index} exposed an RPM"
    );
    Ok(())
}

async fn live_artifacts(storage: &mut TestRelease, index: usize) -> Result<(Vec<u8>, Vec<u8>)> {
    let source = storage.source(index).await?.context("target source")?;
    let binary = storage.binary(index).await?.context("target RPM")?;
    Ok((source, binary))
}

async fn assert_handoffs(cursor: &EventConsumer, expected: &[RepoFinishedV2]) -> Result<()> {
    let batch = cursor.begin(EVENT_BATCH).await?;
    let actual = batch
        .events()
        .iter()
        .map(|event| {
            assert_eq!(u16::try_from(event.version)?, RepoFinishedV2::VERSION);
            Ok(RepoFinishedV2::deserialize(&event.payload)?)
        })
        .collect::<Result<Vec<_>>>()?;
    assert_eq!(
        actual.len(),
        expected.len(),
        "publication handoffs: {actual:?}"
    );
    for event in expected {
        assert!(
            actual.contains(event),
            "missing handoff {event:?}: {actual:?}"
        );
    }
    batch.commit().await?;
    Ok(())
}
