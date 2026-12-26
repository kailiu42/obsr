use std::{
    collections::{BTreeMap, BTreeSet},
    num::NonZeroU16,
    process::Stdio,
    time::Duration,
};

use anyhow::{Context as _, Result, bail, ensure};
use obsr_db::{
    build::SchedulerEpoch,
    leader::Leadership,
    pool::Db,
    yocto::{
        planning::{self, Input, InputAction, Reconcile, Snapshot, TaskState},
        tasks::{self, Context, TaskKind},
    },
};
use obsr_model::{
    scm::CommitSha,
    types::MultibuildName,
    yocto::{
        LayerPath, PlannedDownload, YoctoDownloadRequirement, YoctoResolveOutput,
        is_scm_mirror_name,
    },
};
use obsr_storage_client::{
    ServiceToken,
    cache::{CacheKey, CacheMetadata},
    worker::PlannerCacheClient,
};
use obsr_yocto::{
    context::ContextInputs,
    plan::{TargetResolution, ValidatedPlan},
};
use serde::Deserialize;
use serde_json::Value;
use sqlx::PgPool;
use tokio::time;
use url::Url;

use super::{
    Cluster, PLAN_TIMEOUT, POLL, PlanRun, Storage, checked, exercise, install_plan, load, required,
    scheduler_epoch, unused_plan_target,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Release {
    resolve_context_id: i64,
    next_context_id: Option<i64>,
    partial_context_id: i64,
    revision: CommitSha,
    public_tarball: Artifact,
    private_git: Artifact,
    private_tarball: Artifact,
    checksum: Artifact,
    not_found: Artifact,
    partial_success: Artifact,
    private_repository: Url,
    unauthorized_repository: Url,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Artifact {
    pn: String,
    filename: LayerPath,
}

impl Artifact {
    fn requirement<'a>(&self, plan: &'a ValidatedPlan) -> Result<&'a YoctoDownloadRequirement> {
        plan.output()
            .units
            .iter()
            .filter(|unit| unit.pn == self.pn && unit.skip_reason.is_none())
            .flat_map(|unit| &unit.downloads)
            .find(|download| download.filename == self.filename)
            .with_context(|| format!("{} did not plan download {}", self.pn, self.filename))
    }

    fn archive<'a>(&self, plan: &'a ValidatedPlan) -> Result<&'a YoctoDownloadRequirement> {
        let entry = self.requirement(plan)?;
        ensure!(
            source(entry)?.scheme() == "https" && entry.sha256.is_some(),
            "expected {} to require a checksummed HTTPS archive",
            self.pn
        );
        Ok(entry)
    }
}

impl Release {
    fn validate(&self) -> Result<()> {
        let a = &self.private_repository;
        let b = &self.unauthorized_repository;
        ensure!(
            [a, b].iter().all(|url| {
                url.scheme() == "https"
                    && url
                        .host()
                        .is_some_and(|host| matches!(host, url::Host::Domain(_)))
                    && url.username().is_empty()
                    && url.password().is_none()
                    && url.query().is_none()
                    && url.fragment().is_none()
                    && url.path().ends_with(".git")
            }) && a.origin() == b.origin()
                && a.path() != b.path(),
            "probe repositories must be distinct HTTPS Git roots on one fixture origin"
        );
        ensure!(
            self.checksum.pn != self.not_found.pn
                && self.checksum.pn < self.partial_success.pn
                && self.not_found.pn < self.partial_success.pn,
            "the mixed fixture requires two distinct failures before the successful PN"
        );
        for artifacts in [
            [
                &self.public_tarball,
                &self.private_git,
                &self.private_tarball,
            ],
            [&self.checksum, &self.not_found, &self.partial_success],
        ] {
            ensure!(
                artifacts
                    .iter()
                    .map(|item| &item.filename)
                    .collect::<BTreeSet<_>>()
                    .len()
                    == artifacts.len(),
                "fixture downloads must have distinct mirror filenames"
            );
        }
        Ok(())
    }

    fn private_git<'a>(
        &self,
        plan: &'a ValidatedPlan,
        revision: &CommitSha,
    ) -> Result<&'a YoctoDownloadRequirement> {
        let item = self.private_git.requirement(plan)?;
        let repo = source(item)?;
        ensure!(
            repo.scheme() == "git"
                && repo.host_str() == self.private_repository.host_str()
                && repo.port().unwrap_or(443) == self.private_repository.port().unwrap_or(443)
                && repo.path() == self.private_repository.path(),
            "private Git mirror entry was not from the configured AUTOREV repository"
        );
        if is_scm_mirror_name(&item.filename) {
            ensure!(
                item.revisions
                    .iter()
                    .any(|item| item.revision == revision.as_str()),
                "private Git mirror entry does not require the expected revision"
            );
        } else {
            ensure!(
                self.next_context_id.is_none(),
                "revision coexistence requires a full Git mirror"
            );
        }
        Ok(item)
    }

    pub(super) async fn probe(&self, cluster: &Cluster<'_>, pod: &str) -> Result<()> {
        // Only read fixture endpoints. A receive-pack advertisement is the
        // first phase of a push and cannot change refs even if misconfigured.
        let script = r#"
import http.client
import json
import os
from pathlib import Path
import ssl
import sys
from urllib.parse import urlsplit

with open("/obsr/in/request.json", encoding="utf-8") as stream:
    request = json.load(stream)
proxy = urlsplit(request["proxy"])
assert proxy.scheme == "http" and proxy.hostname == "127.0.0.1" and proxy.port
assert proxy.username is None and proxy.password is None and not proxy.query
assert request["proxy_ca"] is True
assert not Path("/obsr/ticket").exists(), "BitBake can see a role ticket"
assert not Path("/var/run/secrets/kubernetes.io/serviceaccount/token").exists()
assert not any(name.startswith("OBSR_PLANNER_") for name in os.environ)
tls = ssl.create_default_context(cafile="/obsr/proxy/ca.pem")

def discovery(repo, service):
    target = urlsplit(repo)
    with_conn = http.client.HTTPSConnection(proxy.hostname, proxy.port, timeout=10, context=tls)
    with_conn.set_tunnel(target.hostname, target.port or 443)
    try:
        with_conn.request("GET", f"{target.path}/info/refs?service={service}",
                          headers={"Host": target.netloc})
        response = with_conn.getresponse()
        return response.status, response.headers.get_content_type()
    finally:
        with_conn.close()

allowed, denied = sys.argv[1:]
status, content = discovery(allowed, "git-upload-pack")
assert (status, content) == (200, "application/x-git-upload-pack-advertisement"), (
    f"authorized private discovery returned {status}"
)
status, _ = discovery(allowed, "git-receive-pack")
assert status == 403, f"receive-pack discovery returned {status}, expected proxy refusal"
status, _ = discovery(denied, "git-upload-pack")
assert status in (401, 403, 404), f"out-of-scope private discovery returned {status}"
"#;
        time::timeout(
            Duration::from_secs(45),
            checked(
                cluster.kubectl().stderr(Stdio::inherit()).args([
                    "--namespace",
                    &cluster.fixture.sandbox_namespace,
                    "exec",
                    pod,
                    "--container=bitbake",
                    "--",
                    "python3",
                    "-I",
                    "-c",
                    script,
                    self.private_repository.as_str(),
                    self.unauthorized_repository.as_str(),
                ]),
                "read-only Git probe in the fetch container",
            ),
        )
        .await
        .context("timed out probing the fetch container")??;
        Ok(())
    }
}

pub(super) struct Mirror {
    client: PlannerCacheClient,
    token: ServiceToken,
}

impl Mirror {
    pub(super) fn new(url: &str, ca: &[u8]) -> Result<Self> {
        Ok(Self {
            client: PlannerCacheClient::builder(url)?
                .ca_pem(ca)
                .build_planner()?,
            token: ServiceToken::new(required("CACHESTORE_PLAN_TOKEN")?),
        })
    }

    async fn head(&self, domain: i64, item: &PlannedDownload) -> Result<Option<CacheMetadata>> {
        let key = CacheKey::planned_download(domain, item)?;
        Ok(self.client.head_download(&key, &self.token).await?)
    }

    async fn absent(&self, domain: i64, item: &PlannedDownload) -> Result<()> {
        ensure!(
            self.head(domain, item).await?.is_none(),
            "{} is already present in domain {domain}'s mirror",
            item.object_path
        );
        Ok(())
    }

    async fn present(&self, domain: i64, item: &PlannedDownload) -> Result<CacheMetadata> {
        let meta = self.head(domain, item).await?.with_context(|| {
            format!(
                "{} is missing from domain {domain}'s mirror",
                item.object_path
            )
        })?;
        ensure!(
            item.sha256.as_ref().is_none_or(|sha| *sha == meta.sha256),
            "mirror digest differs from the planned checksum for {}",
            item.object_path
        );
        Ok(meta)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FetchReceipt {
    downloads: usize,
    #[serde(default)]
    failures: BTreeMap<String, String>,
}

#[derive(sqlx::FromRow)]
struct Audit {
    domain_id: i64,
    filename: String,
    sha256: String,
    size: i64,
    source_host: String,
    source_port: i32,
    private: bool,
}

fn source(item: &YoctoDownloadRequirement) -> Result<Url> {
    Url::parse(item.source_uri.split(';').next().unwrap_or_default())
        .with_context(|| format!("invalid origin for {}", item.filename))
}

type DownloadObjects = BTreeMap<LayerPath, PlannedDownload>;

fn planned_object<'a>(
    objects: &'a DownloadObjects,
    name: &LayerPath,
) -> Result<&'a PlannedDownload> {
    objects
        .get(name)
        .with_context(|| format!("no download object for {name}"))
}

fn downloads(plan: &ValidatedPlan) -> impl Iterator<Item = &YoctoDownloadRequirement> {
    plan.output()
        .units
        .iter()
        .filter(|unit| unit.skip_reason.is_none())
        .flat_map(|unit| &unit.downloads)
}

fn image(plan: &ValidatedPlan) -> Result<()> {
    ensure!(
        matches!(
            plan.targets().get("core-image-minimal"),
            Some(TargetResolution::Unit(_))
        ),
        "online fixture's plan did not resolve core-image-minimal"
    );
    Ok(())
}

pub(super) struct Acceptance<'a, 'fixture> {
    cluster: &'a Cluster<'fixture>,
    storage: &'a Storage,
    db: &'a Db,
    mirror: &'a Mirror,
}

impl<'a, 'fixture> Acceptance<'a, 'fixture> {
    pub(super) fn new(
        cluster: &'a Cluster<'fixture>,
        storage: &'a Storage,
        db: &'a Db,
        mirror: &'a Mirror,
    ) -> Self {
        Self {
            cluster,
            storage,
            db,
            mirror,
        }
    }

    pub(super) async fn release(
        &self,
        name: &str,
        fixture: &Release,
        domains: &mut BTreeSet<i64>,
        elections: &mut BTreeMap<String, Leadership>,
    ) -> Result<()> {
        fixture.validate()?;
        let pool = self.db.pool();
        let unresolved = load(pool, fixture.resolve_context_id, name).await?;
        let partial = load(pool, fixture.partial_context_id, name).await?;
        ensure!(
            unresolved.1.revisions.is_empty() && unresolved.0.target != partial.0.target,
            "expected an unresolved seed and a separate target for the mixed fetch"
        );
        let next = if let Some(id) = fixture.next_context_id {
            let next = load(pool, id, name).await?;
            let mut expected = unresolved.1.clone();
            expected.revisions.clone_from(&next.1.revisions);
            ensure!(
                next.0.target == unresolved.0.target
                    && next.1 == expected
                    && next.1.revisions.len() == 1
                    && next
                        .1
                        .revisions
                        .get(&fixture.private_git.pn)
                        .is_some_and(|revision| revision != &fixture.revision),
                "next context must differ from the resolved context only by its private Git pin"
            );
            Some(next)
        } else {
            None
        };
        for (ctx, inputs) in [&unresolved, &partial] {
            let domain = inputs.domain_id;
            ensure!(
                domains.insert(domain) && self.cluster.claim(domain).await?.is_null(),
                "online context {} requires its own unused trust domain",
                ctx.id
            );
        }
        let epoch = scheduler_epoch(self.db, elections, &unresolved.0).await?;
        let (fixed, run) = self.resolve(name, &epoch, unresolved, fixture).await?;
        let unit = fixture.private_git.pn.parse::<MultibuildName>()?;
        let (plan, _) =
            install_plan(self.cluster, self.storage, pool, &epoch, &fixed, run, &unit).await?;
        let objects = plan.output().download_objects()?;
        self.success(fixture, &fixed, &plan, &objects).await?;

        if let Some(next) = next {
            let (plan, _) = exercise(
                self.cluster,
                self.storage,
                pool,
                &epoch,
                &next,
                Some(fixed.0.id),
                &unit,
            )
            .await?;
            let previous = planned_object(&objects, &fixture.private_git.filename)?;
            self.revision_update(fixture, &next, &plan, previous)
                .await?;
        }

        let epoch = scheduler_epoch(self.db, elections, &partial.0).await?;
        unused_plan_target(pool, &partial.0).await?;
        let unit = fixture.partial_success.pn.parse::<MultibuildName>()?;
        let (plan, _) = exercise(
            self.cluster,
            self.storage,
            pool,
            &epoch,
            &partial,
            None,
            &unit,
        )
        .await?;
        self.partial(fixture, &partial, &plan).await
    }

    async fn resolve(
        &self,
        name: &str,
        epoch: &SchedulerEpoch,
        seed: (Context, ContextInputs),
        fixture: &Release,
    ) -> Result<((Context, ContextInputs), PlanRun)> {
        let (ctx, mut inputs) = seed;
        let pool = self.db.pool();
        let initial = planning::snapshot(&mut *pool.acquire().await?, &ctx.target).await?;
        ensure!(
            initial.as_ref().is_none_or(|state| {
                state.desired.is_none()
                    && state.active_resolve.is_none()
                    && state.completed_resolve.is_none()
                    && state.current_plan.is_none()
                    && state.ready_plan.is_none()
                    && !state.plan_active
            }),
            "resolve fixture target is not fresh"
        );
        let mut tx = pool.begin().await?;
        let queued = planning::reconcile(
            &mut tx,
            epoch,
            &ctx.target,
            initial.map(|state| state.version),
            InputAction::Resolve(Input {
                digest: &ctx.digest,
                inputs: &ctx.inputs,
            }),
            NonZeroU16::MIN,
        )
        .await?;
        let Reconcile::ResolveQueued(task_id) = queued else {
            bail!("fixture did not enqueue an AUTOREV resolve: {queued:?}");
        };
        tx.commit().await?;
        let (view, _) = time::timeout(PLAN_TIMEOUT, async {
            tokio::try_join!(
                wait_resolved(pool, &ctx, task_id),
                self.cluster.observe(
                    task_id,
                    inputs.domain_id,
                    &inputs.executor_image,
                    "resolve",
                    None
                )
            )
        })
        .await
        .with_context(|| format!("timed out observing resolve task {task_id}"))??;
        let resolved = view.completed_resolve.context("missing resolve receipt")?;
        let output: YoctoResolveOutput =
            serde_json::from_value(resolved.output.context("missing resolve output")?)?;
        ensure!(
            output.revisions.len() == 1
                && output.revisions.get(&fixture.private_git.pn) == Some(&fixture.revision),
            "resolve task {task_id} did not pin the demo PN to the expected revision"
        );
        inputs.revisions = output.revisions;
        let digest = inputs.digest()?;
        let value = serde_json::to_value(&inputs)?;
        let mut tx = pool.begin().await?;
        let next = planning::reconcile(
            &mut tx,
            epoch,
            &ctx.target,
            Some(view.version),
            InputAction::Resolved {
                receipt: resolved.receipt,
                input: Input {
                    digest: &digest,
                    inputs: &value,
                },
            },
            NonZeroU16::MIN,
        )
        .await?;
        let Reconcile::PlanStarted(plan_task) = next else {
            bail!("scheduler did not start a fixed plan after resolve task {task_id}: {next:?}");
        };
        tx.commit().await?;
        let view = planning::snapshot(&mut *pool.acquire().await?, &ctx.target)
            .await?
            .context("planning target disappeared after resolve")?;
        let effective = view
            .effective
            .context("no fixed plan after consuming resolve")?;
        ensure!(
            !view.resolve_consumable
                && effective.input.digest == digest
                && effective.input.id != ctx.id,
            "scheduler did not consume the resolve into a new fixed context"
        );
        let fixed = load(pool, effective.input.id, name).await?;
        ensure!(
            fixed.1 == inputs,
            "fixed plan inputs differ from the pinned inputs"
        );
        eprintln!(
            "{name} resolve={task_id} fixed_context={} plan_task={plan_task}",
            fixed.0.id
        );
        Ok((
            fixed,
            PlanRun {
                task_id: plan_task,
                generation: effective.generation,
                previous: None,
            },
        ))
    }

    async fn success(
        &self,
        fixture: &Release,
        seed: &(Context, ContextInputs),
        plan: &ValidatedPlan,
        objects: &DownloadObjects,
    ) -> Result<()> {
        image(plan)?;
        let domain = seed.1.domain_id;
        let public = fixture.public_tarball.archive(plan)?;
        let private_git = fixture.private_git(plan, &fixture.revision)?;
        let private_tarball = fixture.private_tarball.archive(plan)?;
        let uninative = downloads(plan)
            .find(|item| item.filename.as_str().starts_with("uninative/") && item.sha256.is_some())
            .context("online fixture did not plan uninative")?;
        let expected = [
            (public, false),
            (private_git, true),
            (private_tarball, true),
            (uninative, false),
        ];
        for (item, _) in expected {
            self.mirror
                .absent(domain, planned_object(objects, &item.filename)?)
                .await?;
        }
        let (task_id, receipt) = self.fetch(seed, None).await?;
        ensure!(
            receipt.failures.is_empty(),
            "fetch task {task_id} had per-recipe failures: {:?}",
            receipt.failures
        );
        let audit = read_audit(self.db.pool(), task_id, &receipt).await?;
        for (item, private) in expected {
            self.verify_audit(
                &audit,
                domain,
                item,
                planned_object(objects, &item.filename)?,
                private,
            )
            .await?;
        }

        // Check every distinct cache object through the real inherited lookup.
        for item in objects.values() {
            self.mirror.present(domain, item).await?;
        }
        eprintln!("{} fetch={task_id}", seed.1.release);
        Ok(())
    }

    async fn revision_update(
        &self,
        fixture: &Release,
        seed: &(Context, ContextInputs),
        plan: &ValidatedPlan,
        previous: &PlannedDownload,
    ) -> Result<()> {
        image(plan)?;
        let domain = seed.1.domain_id;
        let revision = seed
            .1
            .revisions
            .get(&fixture.private_git.pn)
            .context("next context has no private Git pin")?;
        let item = fixture.private_git(plan, revision)?;
        let objects = plan.output().download_objects()?;
        let current = planned_object(&objects, &item.filename)?;
        ensure!(
            previous.object_path != current.object_path,
            "changing the Git revision did not change the cache key"
        );
        let before = self.mirror.present(domain, previous).await?;
        self.mirror.absent(domain, current).await?;

        let (task_id, receipt) = self.fetch(seed, None).await?;
        ensure!(
            receipt.downloads == 1 && receipt.failures.is_empty(),
            "revision fetch {task_id} did not fetch just the new Git object: {} downloads, {:?}",
            receipt.downloads,
            receipt.failures
        );
        let audit = read_audit(self.db.pool(), task_id, &receipt).await?;
        self.verify_audit(&audit, domain, item, current, true)
            .await?;
        ensure!(
            self.mirror.present(domain, previous).await? == before,
            "fetching the new Git object changed the previous object's metadata"
        );
        eprintln!("{} revision_fetch={task_id}", seed.1.release);
        Ok(())
    }

    async fn partial(
        &self,
        fixture: &Release,
        seed: &(Context, ContextInputs),
        plan: &ValidatedPlan,
    ) -> Result<()> {
        image(plan)?;
        let domain = seed.1.domain_id;
        let checksum = fixture.checksum.archive(plan)?;
        let not_found = fixture.not_found.archive(plan)?;
        let good = fixture.partial_success.archive(plan)?;
        let objects = plan.output().download_objects()?;
        let checksum = planned_object(&objects, &checksum.filename)?;
        let not_found = planned_object(&objects, &not_found.filename)?;
        let good_object = planned_object(&objects, &good.filename)?;
        for item in [checksum, not_found, good_object] {
            self.mirror.absent(domain, item).await?;
        }
        let (task_id, receipt) = self.fetch(seed, Some(fixture)).await?;
        ensure!(
            receipt.failures.len() == 2
                && receipt
                    .failures
                    .get(&fixture.checksum.pn)
                    .is_some_and(|message| message.contains("checksum mismatch"))
                && receipt
                    .failures
                    .get(&fixture.not_found.pn)
                    .is_some_and(|message| message.contains("HTTP 404")),
            "mixed fetch {task_id} did not report the checksum and 404 failures by PN: {:?}",
            receipt.failures
        );
        let audit = read_audit(self.db.pool(), task_id, &receipt).await?;
        for item in [checksum, not_found] {
            self.mirror.absent(domain, item).await?;
            ensure!(
                !audit
                    .iter()
                    .any(|row| row.filename == item.object_path.as_str()),
                "failed file {} was audited",
                item.object_path
            );
        }
        self.verify_audit(&audit, domain, good, good_object, false)
            .await?;
        eprintln!("{} mixed_fetch={task_id}", seed.1.release);
        Ok(())
    }

    async fn fetch(
        &self,
        seed: &(Context, ContextInputs),
        probe: Option<&Release>,
    ) -> Result<(i64, FetchReceipt)> {
        let (ctx, inputs) = seed;
        let pool = self.db.pool();
        let task_id = enqueue_fetch(pool, ctx).await?;
        let (receipt, _) = time::timeout(PLAN_TIMEOUT, async {
            tokio::try_join!(
                async {
                    loop {
                        if let Some(receipt) = fetch_receipt(pool, ctx, task_id).await? {
                            return Ok(receipt);
                        }
                        time::sleep(POLL).await;
                    }
                },
                self.cluster.observe(
                    task_id,
                    inputs.domain_id,
                    &inputs.executor_image,
                    "fetch",
                    probe
                )
            )
        })
        .await
        .with_context(|| format!("timed out observing fetch task {task_id}"))??;
        Ok((task_id, receipt))
    }

    async fn verify_audit(
        &self,
        audit: &[Audit],
        domain: i64,
        item: &YoctoDownloadRequirement,
        object: &PlannedDownload,
        private: bool,
    ) -> Result<()> {
        let file = object.object_path.as_str();
        let row = audit
            .iter()
            .find(|row| row.filename == file)
            .with_context(|| format!("fetch has no audit row for {file}"))?;
        let expected = source(item)?;
        let meta = self.mirror.present(domain, object).await?;
        ensure!(
            row.domain_id == domain
                && row.private == private
                && Some(row.source_host.as_str()) == expected.host_str()
                && row.source_port == i32::from(expected.port().unwrap_or(443))
                && row.sha256 == meta.sha256.as_str()
                && u64::try_from(row.size)? == meta.size
                && meta.size > 0,
            "audit for {file} disagrees with the authorized origin, privacy or mirror metadata"
        );
        Ok(())
    }
}

async fn wait_resolved(pool: &PgPool, ctx: &Context, task_id: i64) -> Result<Snapshot> {
    loop {
        let view = planning::snapshot(&mut *pool.acquire().await?, &ctx.target)
            .await?
            .context("planning target disappeared during resolve")?;
        if let Some(task) = &view.completed_resolve
            && task.receipt.task_id == task_id
        {
            ensure!(
                task.state == TaskState::Succeeded,
                "resolve task {task_id} was not successful: {:?}",
                task.output
            );
            ensure!(
                view.resolve_consumable
                    && task.receipt.attempt == 1
                    && task.input.context_id == ctx.id
                    && task.input.digest == ctx.digest,
                "unexpected resolve receipt identity for task {task_id}"
            );
            return Ok(view);
        }
        time::sleep(POLL).await;
    }
}

async fn enqueue_fetch(pool: &PgPool, ctx: &Context) -> Result<i64> {
    let mut tx = pool.begin().await?;
    let task = tasks::enqueue(&mut tx, TaskKind::Fetch, ctx.id, NonZeroU16::MIN).await?;
    tx.commit().await?;
    Ok(task)
}

async fn fetch_receipt(pool: &PgPool, ctx: &Context, id: i64) -> Result<Option<FetchReceipt>> {
    // The public output reader does not distinguish a worker failure from a
    // successful partial fetch or a cancellation. Read the row, never the lease.
    let (state, attempt, context_id, output) = sqlx::query_as::<_, (String, i32, i64, Option<Value>)>(
        "SELECT state, attempt, context_id, output FROM yocto_tasks WHERE id = $1 AND kind = 'fetch'",
    )
    .bind(id)
    .fetch_one(pool)
    .await?;
    match state.as_str() {
        "pending" | "running" => Ok(None),
        "succeeded" => {
            ensure!(
                attempt == 1 && context_id == ctx.id,
                "unexpected fetch receipt identity"
            );
            Ok(Some(serde_json::from_value(
                output.context("missing fetch output")?,
            )?))
        }
        _ => bail!("fetch task {id} ended in {state}: {output:?}"),
    }
}

async fn read_audit(pool: &PgPool, id: i64, receipt: &FetchReceipt) -> Result<Vec<Audit>> {
    let rows = sqlx::query_as::<_, Audit>(
        "SELECT domain_id, filename, sha256, size, source_host, source_port, private
         FROM yocto_downloads WHERE task_id = $1",
    )
    .bind(id)
    .fetch_all(pool)
    .await?;
    ensure!(
        rows.len() == receipt.downloads,
        "audit did not match the number of verified downloads for task {id}"
    );
    Ok(rows)
}
