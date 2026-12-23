//! Consumer contract for manual Release against real PostgreSQL and storage shards.
#![cfg(feature = "testing")]

use std::num::NonZeroU32;

use anyhow::{Context, Result, bail, ensure};
use obsr_backend::source::collaboration::SourcePackage;
use obsr_backend::source::release::{ReleaseAccess, ReleaseOptions, ReleasePreview, ReleaseResult};
use obsr_backend::source::{
    BackendSourceService, ServiceAccess, SourceErrorKind, SourceFuture, SourceService,
    SourceServiceError,
};
use obsr_backend::testing::TestRelease;
use obsr_db::build::binaries::{Binary, BinaryRepository as _, FullBinary, PgBinaries};
use obsr_db::build::transfers::PgTransfers;
use obsr_db::build::{Target, resolve_target};
use obsr_db::events::EventConsumer;
use obsr_db::publish::{PgPublishedRepos, PublishedRepoRepository as _};
use obsr_db::source::meta::PersonSpec;
use obsr_db::source::packages::{PackageRepository as _, PgPackages};
use obsr_db::source::projects::{PgProjects, ProjectError, ProjectRepository as _};
use obsr_db::source::revisions::{NewRevision, PgSources, SourceRepository as _};
use obsr_db::source::scm;
use obsr_db::testing::TestDb;
use obsr_model::events::{EventPayload as _, RepoFinishedV2};
use obsr_model::types::{
    Arch, LocalRole, Login, PackageName, Producer, ProjectName, Prpa, Rev, TransferState,
};
use obsr_storage_client::sign::openpgp::verify_binary_detached;
use obsr_storage_client::sign::rpm::{RpmHeaders, header_signature};
use serde::Deserialize as _;
use sqlx::PgTransaction;

const UNSIGNED_RPM: &[u8] = include_bytes!("../../obsr-repostore/tests/data/fixture-1.rpm");
const SPEC: &[u8] = b"Name: package\nVersion: 1\nRelease: 1\n";
const SCM_URL: &str = "https://git.example.invalid/source.git";
const CURSOR: &str = "release-fixture";
const EVENT_BATCH: NonZeroU32 = NonZeroU32::new(64).unwrap();

#[tokio::test]
async fn releases_all_targets_and_reuses_the_committed_result() -> Result<()> {
    let mut fixture = Fixture::start().await?;
    fixture.set_maintainer(0, true).await?;
    fixture.set_maintainer(1, true).await?;
    let (source_package_id, source_history) = {
        let mut tx = fixture.database.db().pool().begin().await?;
        let project = PgProjects
            .get_by_name(&mut tx, &fixture.request.source.project)
            .await?
            .context("release source project")?;
        let package = PgPackages
            .get_by_name(&mut tx, project.id, &fixture.request.source.package)
            .await?
            .context("release source package")?;
        let history = PgSources.history(&mut tx, package.id).await?;
        // Managing the already-built source must not make it ineligible for release.
        scm::set_source(&mut tx, project.id, Some(package.id), &SCM_URL.parse()?).await?;
        tx.commit().await?;
        (package.id, history)
    };
    let cursor = fixture.event_cursor().await?;

    // Prove that the event records the publication fence observed by settlement,
    // not the new binary index generation or a hardcoded null.
    let mut tx = fixture.database.db().pool().begin().await?;
    let publication = PgPublishedRepos
        .begin(&mut tx, fixture.targets[1].target.repository_id)
        .await?;
    tx.commit().await?;

    let result = fixture.release().await?;
    assert_eq!(
        result.targets.len(),
        2,
        "release must commit both destinations"
    );
    for index in 0..2 {
        fixture.assert_committed(index, &result).await?;
    }
    assert_handoffs(
        &cursor,
        &[
            fixture.targets[0].handoff(None)?,
            fixture.targets[1].handoff(Some(publication))?,
        ],
    )
    .await?;
    let committed = [fixture.state(0).await?, fixture.state(1).await?];

    let retry = fixture.release().await?;
    assert_eq!(
        retry.transfer_id, result.transfer_id,
        "retry created a new transfer"
    );
    assert_eq!(retry.targets.len(), result.targets.len());
    for (retry, original) in retry.targets.iter().zip(&result.targets) {
        assert_eq!(retry.package_id, original.package_id);
        assert_eq!(retry.revision_id, original.revision_id);
        assert_eq!(retry.generation, original.generation);
        assert_eq!(retry.receipt, original.receipt);
        assert_eq!(retry.files, original.files);
    }
    assert_eq!(
        [fixture.state(0).await?, fixture.state(1).await?],
        committed,
        "retry changed live revision history or reimported binaries"
    );
    let pool = fixture.database.db().pool();
    {
        let mut conn = pool.acquire().await?;
        assert_eq!(
            PgSources.history(&mut conn, source_package_id).await?,
            source_history,
            "release or replay changed the managed source's history"
        );
    }
    let reopened = EventConsumer::register(pool, CURSOR, None).await?;
    assert_no_events(&reopened).await?;
    fixture.close().await
}

#[tokio::test]
async fn releases_only_the_selected_target_without_access_to_the_other() -> Result<()> {
    let mut fixture = Fixture::start().await?;
    fixture.set_maintainer(1, true).await?;
    let other = fixture.state(0).await?;
    let cursor = fixture.event_cursor().await?;
    fixture.request.target_project = Some(fixture.targets[1].prpa.project().clone());
    fixture.request.target_repository = Some(fixture.targets[1].prpa.repository().clone());

    let result = fixture.release().await?;
    assert_eq!(
        result.targets.len(),
        1,
        "release included an unselected target"
    );
    fixture.assert_committed(1, &result).await?;
    assert_eq!(fixture.state(0).await?, other, "unselected target changed");
    assert_unreleased(&mut fixture.storage, 0).await?;
    assert_handoffs(&cursor, &[fixture.targets[1].handoff(None)?]).await?;
    fixture.close().await
}

#[tokio::test]
async fn release_is_atomic_when_the_second_target_loses_its_maintainer() -> Result<()> {
    rejects_competing_edit(CompetingEdit::RevokeMaintainer).await
}

#[tokio::test]
async fn release_is_atomic_when_generation_changes_on_the_second_target() -> Result<()> {
    rejects_competing_edit(CompetingEdit::AdvanceGeneration).await
}

#[tokio::test]
async fn release_is_atomic_when_the_second_target_package_becomes_managed() -> Result<()> {
    rejects_competing_edit(CompetingEdit::RegisterScm(ScmScope::Package)).await
}

#[tokio::test]
async fn release_is_atomic_when_the_second_target_project_becomes_managed() -> Result<()> {
    rejects_competing_edit(CompetingEdit::RegisterScm(ScmScope::Project)).await
}

enum ScmScope {
    Package,
    Project,
}

enum CompetingEdit {
    RevokeMaintainer,
    AdvanceGeneration,
    RegisterScm(ScmScope),
}

async fn rejects_competing_edit(edit: CompetingEdit) -> Result<()> {
    let mut fixture = Fixture::start().await?;
    fixture.set_maintainer(0, true).await?;
    fixture.set_maintainer(1, true).await?;
    if matches!(edit, CompetingEdit::RegisterScm(_)) {
        fixture.seed_destination(1).await?;
    }
    let cursor = fixture.event_cursor().await?;
    let mut expected = [fixture.state(0).await?, fixture.state(1).await?];

    fixture.storage.arm().await?;
    let mut release = fixture
        .service
        .release(&fixture.request, &fixture.actor, &MaintainerAccess);
    let pause = tokio::select! {
        pause = fixture.storage.wait_paused() => pause?,
        result = &mut release => bail!("release finished before the pause: {result:?}"),
    };
    assert_eq!(
        [fixture.state(0).await?, fixture.state(1).await?],
        expected,
        "staged targets became visible before settlement"
    );
    for index in 0..2 {
        assert_unreleased(&mut fixture.storage, index).await?;
    }

    let pool = fixture.database.db().pool();
    let second = &fixture.targets[1];
    let (code, registration) = match edit {
        CompetingEdit::RevokeMaintainer => {
            fixture.set_maintainer(1, false).await?;
            ("transfer_conflict", None)
        }
        CompetingEdit::AdvanceGeneration => {
            let mut external = pool.begin().await?;
            expected[1].generation = PgBinaries
                .update_full_entries(&mut external, &second.target, &[], expected[1].generation)
                .await?;
            external.commit().await?;
            ("transfer_conflict", None)
        }
        CompetingEdit::RegisterScm(ref scope) => {
            let package_id = match scope {
                ScmScope::Package => Some(expected[1].package_id.context("seeded destination")?),
                ScmScope::Project => None,
            };
            let mut external = pool.begin().await?;
            let url = SCM_URL.parse()?;
            let id = scm::set_source(&mut external, second.project_id, package_id, &url).await?;
            external.commit().await?;
            ("release_stale", Some((id, package_id, url)))
        }
    };

    let id = pause.transfer_id;
    let attempt = pause.attempt;
    fixture.storage.resume(pause).await?;
    let error = release.await.expect_err("stale release must fail");
    assert_eq!(error.kind, SourceErrorKind::Conflict, "{error}");
    assert_eq!(error.code, code, "{error}");
    let transfer = PgTransfers.get(pool, id).await?;
    assert_eq!(transfer.attempt, attempt, "a different attempt was settled");
    assert_eq!(transfer.state, TransferState::Aborted);
    assert!(PgTransfers.results(pool, id).await?.is_empty());

    assert_eq!(
        [fixture.state(0).await?, fixture.state(1).await?],
        expected,
        "failed release leaked a live write or rolled back the external edit"
    );
    for index in 0..2 {
        assert_unreleased(&mut fixture.storage, index).await?;
    }
    let mut conn = pool.acquire().await?;
    assert!(
        maintains(&mut conn, fixture.targets[0].project_id, &fixture.actor).await?,
        "failed release changed the first target's maintainer policy"
    );
    assert_eq!(
        maintains(&mut conn, second.project_id, &fixture.actor).await?,
        !matches!(edit, CompetingEdit::RevokeMaintainer),
        "settlement changed the independently committed maintainer policy"
    );
    if let Some((id, package_id, url)) = registration {
        let source =
            scm::find_managing_source(&mut conn, second.project_id, expected[1].package_id)
                .await?
                .context("settlement discarded the committed destination registration")?;
        assert_eq!(
            (source.id, source.package_id, source.url),
            (id, package_id, url)
        );
    }
    drop(conn);
    assert_no_events(&cursor).await?;
    fixture.close().await
}

struct Destination {
    prpa: Prpa,
    project_id: i64,
    target: Target,
}

impl Destination {
    async fn resolve(conn: &mut sqlx::PgConnection, prpa: Prpa) -> Result<Self> {
        let project = PgProjects
            .get_by_name(conn, prpa.project())
            .await?
            .context("destination project")?;
        let target = resolve_target(conn, &prpa)
            .await?
            .context("destination target")?;
        Ok(Self {
            prpa,
            project_id: project.id,
            target,
        })
    }

    fn handoff(&self, generation: Option<i64>) -> Result<RepoFinishedV2> {
        Ok(RepoFinishedV2::new(
            self.prpa.clone(),
            self.target.repository_id.try_into()?,
            generation.map(TryInto::try_into).transpose()?,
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
    storage: TestRelease,
    database: TestDb,
    service: BackendSourceService,
    request: ReleaseOptions,
    actor: Login,
    producer: Producer,
    targets: [Destination; 2],
}

impl Fixture {
    async fn start() -> Result<Self> {
        let database = TestDb::start().await;
        let storage = TestRelease::start(database.url()).await?;
        let scenario = storage.scenario();
        let service = BackendSourceService::connect(database.db().clone(), &scenario.token_path)?;
        let actor = scenario.actor.parse()?;
        let producer = Producer::Package(scenario.package.parse()?);
        let arch: Arch = scenario.arch.parse()?;
        let request = ReleaseOptions {
            source: SourcePackage {
                project: scenario.source_project.parse()?,
                package: scenario.package.parse()?,
            },
            repository: Some(scenario.source_repository.parse()?),
            target_project: None,
            target_repository: None,
            arch: Some(arch.clone()),
            flavor: None,
            rev: None,
            setrelease: None,
        };
        let mut conn = database.db().pool().acquire().await?;
        let coordinates = |index: usize| -> Result<Prpa> {
            let target = &scenario.targets[index];
            Ok(Prpa::new(
                target.project.parse()?,
                target.repository.parse()?,
                arch.clone(),
            ))
        };
        let targets = [
            Destination::resolve(&mut conn, coordinates(0)?).await?,
            Destination::resolve(&mut conn, coordinates(1)?).await?,
        ];
        drop(conn);
        Ok(Self {
            storage,
            database,
            service,
            request,
            actor,
            producer,
            targets,
        })
    }

    async fn set_maintainer(&self, index: usize, grant: bool) -> Result<()> {
        let project = self.targets[index].project_id;
        let mut tx = self.database.db().pool().begin().await?;
        let mut meta = PgProjects.load_meta(&mut tx, project).await?;
        let assignment = PersonSpec {
            login: self.actor.clone(),
            role: LocalRole::Maintainer,
        };
        if grant {
            meta.children.people.push(assignment);
        } else {
            let previous = meta.children.people.len();
            meta.children.people.retain(|person| *person != assignment);
            ensure!(
                meta.children.people.len() < previous,
                "no maintainer grant to revoke"
            );
        }
        PgProjects.replace_meta(&mut tx, project, &meta).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn seed_destination(&self, index: usize) -> Result<()> {
        let mut tx = self.database.db().pool().begin().await?;
        let package = PgPackages
            .create(
                &mut tx,
                self.targets[index].project_id,
                &self.request.source.package,
            )
            .await?;
        // Give the existing package a head without introducing another storage blob.
        let empty_tree = "d41d8cd98f00b204e9800998ecf8427e".parse()?;
        PgSources
            .put_tree(&mut tx, package.id, &empty_tree, &[])
            .await?;
        PgSources
            .insert_revision(
                &mut tx,
                package.id,
                NewRevision {
                    rev: Rev::new(1),
                    vrev: None,
                    srcmd5: &empty_tree,
                    version: None,
                    user_login: &self.actor,
                    comment: Some("destination baseline"),
                    request_id: None,
                },
                Some(Rev::new(0)),
            )
            .await?;
        tx.commit().await?;
        Ok(())
    }

    fn release(&self) -> SourceFuture<'_, ReleaseResult> {
        self.service
            .release(&self.request, &self.actor, &MaintainerAccess)
    }

    async fn event_cursor(&self) -> Result<EventConsumer> {
        let cursor = EventConsumer::register(self.database.db().pool(), CURSOR, None).await?;
        cursor.begin(EVENT_BATCH).await?.commit().await?;
        Ok(cursor)
    }

    async fn state(&self, index: usize) -> Result<LiveState> {
        let destination = &self.targets[index];
        let mut conn = self.database.db().pool().acquire().await?;
        let package = PgPackages
            .get_by_name(
                &mut conn,
                destination.project_id,
                &self.request.source.package,
            )
            .await?;
        let package_id = package.map(|package| package.id);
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

    async fn assert_committed(&mut self, index: usize, release: &ReleaseResult) -> Result<()> {
        let repository = self.targets[index].target.repository_id;
        let result = release
            .targets
            .iter()
            .find(|result| result.receipt.repository_id == repository)
            .with_context(|| format!("no committed result for repository {repository}"))?;
        let state = self.state(index).await?;
        assert_eq!(state.package_id, Some(result.package_id));
        assert_eq!(state.revisions, [result.revision_id]);
        assert_eq!(state.generation, result.generation);
        let source = self
            .storage
            .source(index)
            .await?
            .context("released source file")?;
        let rpm = self.storage.binary(index).await?.context("released RPM")?;
        let scenario = self.storage.scenario();
        let destination = &scenario.targets[index];
        assert_eq!(
            source, SPEC,
            "destination {index} served different source bytes"
        );

        let binary = state
            .binaries
            .iter()
            .find(|binary| binary.file.filename.as_str() == scenario.binary_file)
            .context("live RPM record")?;
        let committed = result
            .files
            .iter()
            .find(|file| file.binary_id == binary.id)
            .context("committed RPM record")?;
        assert_eq!(committed.filename, binary.file.filename);
        assert_eq!(committed.sha256, binary.file.sha256);
        assert_eq!(binary.file.size, rpm.len() as u64);
        assert!(
            state.full.iter().any(|entry| entry.binary.id == binary.id),
            "released RPM is missing from the live :full index"
        );

        let attestation = result
            .receipt
            .signature
            .as_ref()
            .context("signed transfer receipt")?;
        assert!(
            attestation
                .fingerprint
                .eq_ignore_ascii_case(&destination.signing_fingerprint),
            "transfer receipt does not identify the destination signer"
        );
        let mut payload = rpm.as_slice();
        let headers = RpmHeaders::read(&mut payload, rpm.len() as u64)?;
        let packet = header_signature(&headers.metadata).context("RPM header signature")?;
        verify_binary_detached(
            &mut headers.header.as_slice(),
            &packet,
            &destination.signing_public_key,
            &destination.signing_fingerprint,
        )?;
        let mut original_payload = UNSIGNED_RPM;
        let original = RpmHeaders::read(&mut original_payload, UNSIGNED_RPM.len() as u64)?;
        ensure!(
            headers.header == original.header && payload == original_payload,
            "release did not preserve the input RPM's main header and payload"
        );
        Ok(())
    }

    async fn close(self) -> Result<()> {
        self.storage.close().await?;
        self.database.close().await;
        Ok(())
    }
}

struct MaintainerAccess;

impl ServiceAccess for MaintainerAccess {
    fn check<'a>(
        &'a self,
        _project: &'a ProjectName,
        _package: Option<&'a PackageName>,
    ) -> SourceFuture<'a, ()> {
        // The seeded source and its dependencies are public.
        Box::pin(async { Ok(()) })
    }
}

impl ReleaseAccess for MaintainerAccess {
    fn check_release<'a>(
        &'a self,
        tx: &'a mut PgTransaction<'_>,
        actor: &'a Login,
        preview: &'a ReleasePreview,
    ) -> SourceFuture<'a, ()> {
        Box::pin(async move {
            for target in &preview.targets {
                if !maintains(tx, target.project_id, actor).await? {
                    return Err(SourceServiceError::new(
                        SourceErrorKind::Forbidden,
                        "release_no_permission",
                        format!("{actor} is not a maintainer of {}", target.package.project),
                    ));
                }
            }
            Ok(())
        })
    }
}

async fn maintains(
    conn: &mut sqlx::PgConnection,
    project: i64,
    actor: &Login,
) -> Result<bool, ProjectError> {
    Ok(PgProjects
        .load_meta(conn, project)
        .await?
        .children
        .people
        .iter()
        .any(|person| &person.login == actor && person.role == LocalRole::Maintainer))
}

async fn assert_unreleased(storage: &mut TestRelease, index: usize) -> Result<()> {
    ensure!(
        storage.source(index).await?.is_none(),
        "target {index} served a partial source release"
    );
    ensure!(
        storage.binary(index).await?.is_none(),
        "target {index} served a partial binary release"
    );
    Ok(())
}

async fn assert_handoffs(cursor: &EventConsumer, expected: &[RepoFinishedV2]) -> Result<()> {
    let batch = cursor.begin(EVENT_BATCH).await?;
    let actual = batch
        .events()
        .iter()
        .filter(|event| event.kind == RepoFinishedV2::TYPE)
        .map(|event| {
            ensure!(
                u16::try_from(event.version)? == RepoFinishedV2::VERSION,
                "wrong publication handoff event version: {event:?}"
            );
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
            "missing handoff {event:?}; got {actual:?}"
        );
    }
    batch.commit().await?;
    Ok(())
}

async fn assert_no_events(cursor: &EventConsumer) -> Result<()> {
    let batch = cursor.begin(EVENT_BATCH).await?;
    assert!(
        batch.events().is_empty(),
        "unexpected events: {:?}",
        batch.events()
    );
    batch.commit().await?;
    Ok(())
}
