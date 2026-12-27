//! Turn a current, settled plan into one frozen keep-going build.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU16;

use anyhow::{Context as _, Result};
use futures_util::{StreamExt as _, TryStreamExt as _, stream};
use obsr_db::build::scheduling::SchedulingTarget;
use obsr_db::build::{SchedulerEpoch, Target, prpa_state::PrpaStateUpdate};
use obsr_db::yocto::{
    domains,
    planning::{self, InputAction, InstalledPlan, Reconcile, Snapshot, TaskState},
    plans, projects, rebuilds,
    results::{self, YoctoWaveJob},
    tasks::{self, TaskKind},
};
use obsr_model::types::{MultibuildName, PackageCode, RepoStateCode, Sha256};
use obsr_model::yocto::{
    LayerPath, YoctoExecution, YoctoInputKind, YoctoInputRef, YoctoJobSpec, YoctoLayerRef,
    YoctoModeReason, YoctoSnapshotRef,
};
use obsr_proto::yocto::{YoctoTaskError, grant_budget, task_budget};
use obsr_storage_client::{
    StorageClient,
    cache::{CacheClass, CacheKey},
};
use obsr_yocto::{batch, context::ContextInputs, impact, plan::ValidatedPlan, result::Activity};
use serde::Deserialize as _;
use sqlx::{PgConnection, PgPool};

use super::{
    ATTEMPTS, Check, Recheck, YoctoOptions, ingest, plan_state, publication, publish, recover,
};

pub(super) struct Dispatch<'a> {
    pub pool: &'a PgPool,
    pub options: &'a YoctoOptions,
    pub epoch: &'a SchedulerEpoch,
    pub target: &'a SchedulingTarget,
}

impl Dispatch<'_> {
    pub(super) async fn resume(
        &self,
        storage: &StorageClient,
        view: &Snapshot,
        domain: i64,
        next: Recheck,
    ) -> Result<Option<Check>> {
        let Some((installed, context_id, blob)) = current(view) else {
            return Ok(None);
        };
        let mut conn = self.pool.acquire().await?;
        if fetch_pending(latest_fetch(&mut conn, &self.target.target, installed, context_id).await?)
        {
            return Ok(Some(recover()));
        }
        let context = tasks::context(&mut conn, context_id)
            .await?
            .context("installed Yocto plan context is missing")?;
        drop(conn);
        let input = ContextInputs::deserialize(&context.inputs)
            .map_err(|_| anyhow::anyhow!("invalid immutable Yocto plan context"))?;
        if input.domain_id != domain {
            return Ok(None);
        }
        let plan = ingest::installed(
            self.options,
            storage,
            self.pool,
            installed,
            &context,
            blob,
            &input,
        )
        .await?;
        self.run(view, input, &plan, next, probe_downloads)
            .await
            .map(Some)
    }

    pub(super) async fn run(
        &self,
        view: &Snapshot,
        input: ContextInputs,
        plan: &ValidatedPlan,
        next: Recheck,
        probe: impl for<'a> AsyncFnOnce(
            &'a YoctoOptions,
            &'a [i64],
            BTreeSet<&'a LayerPath>,
        ) -> Result<Downloads>,
    ) -> Result<Check> {
        let Some((installed, context_id, _)) = current(view) else {
            return Ok(recover());
        };
        let target = &self.target.target;
        let mut conn = self.pool.acquire().await?;
        if results::unsettled_job(&mut conn, target).await? {
            return Ok(recover());
        }
        let fetch = latest_fetch(&mut conn, target, installed, context_id).await?;
        if fetch_pending(fetch) {
            return Ok(recover());
        }
        let history = super::history(results::unit_results(&mut conn, target).await?);
        // This plan covers every request in the snapshot. If another request has
        // arrived since the snapshot, the fenced reconciliation below will retry.
        let rebuilds = rebuilds::pending_rebuilds(&mut conn, target)
            .await?
            .into_iter()
            .map(|(unit, _)| unit)
            .collect();
        let impact = impact::analyze(plan, &history, &rebuilds);
        let mut batch = batch::schedule(installed.id, &impact);
        let failure = if let Some(batch) = &batch
            && batch.ignore_sstate.is_empty()
            && plans::dispatched_rounds(&mut conn, target, context_id).await?
                >= i64::from(self.options.max_batch_rounds)
        {
            Some("batch did not converge")
        } else {
            None
        };
        let execution = if batch.is_some() && failure.is_none() {
            let chain = domain_chain(&mut conn, input.domain_id).await?;
            Some(execution(input, installed.context_digest.clone(), chain))
        } else {
            None
        };
        drop(conn);
        let mut failure = failure;
        if let (Some(batch), Some(execution)) = (&mut batch, execution) {
            if grant_budget(&execution).is_err() {
                failure = Some("exceeds capability limits");
            } else {
                let downloads = probe(
                    self.options,
                    &execution.domain_chain,
                    required_downloads(plan, batch),
                )
                .await?;
                let update = if fetch.is_none() && !downloads.missing.is_empty() {
                    Some((
                        waiting_for_fetch(plan, batch, &downloads.missing),
                        Write::Fetch(execution.domain_chain),
                    ))
                } else {
                    batch.spec.mode_reason = Some(YoctoModeReason::PreciseDisabled);
                    batch.spec.execution = Some(execution);
                    batch.spec.inputs = downloads.inputs;
                    batch.spec.ignore_sstate = batch
                        .ignore_sstate
                        .iter()
                        .filter_map(|unit| plan.unit(unit))
                        .map(|unit| unit.pn.as_str())
                        .collect::<BTreeSet<_>>()
                        .into_iter()
                        .map(str::to_owned)
                        .collect();
                    batch.spec.validate()?;
                    match task_budget(&batch.spec, batch.expected.keys()) {
                        Ok(()) => Some((
                            batch
                                .expected
                                .keys()
                                .cloned()
                                .map(|unit| (unit, Activity::Queued))
                                .collect(),
                            Write::Enqueue {
                                spec: &batch.spec,
                                units: std::mem::take(&mut batch.expected).into_keys().collect(),
                            },
                        )),
                        Err(YoctoTaskError::TooLarge(_)) => {
                            failure = Some("exceeds worker message limit");
                            None
                        }
                        Err(err) => return Err(err.into()),
                    }
                };
                if let Some((activity, write)) = update {
                    let state = plan_state(plan, installed.id, &history, &activity);
                    return self
                        .apply(
                            view,
                            installed,
                            context_id,
                            DispatchWrite { state, write, next },
                        )
                        .await;
                }
            }
        }
        let mut state = plan_state(plan, installed.id, &history, &BTreeMap::new());
        if let Some(details) = failure
            && let Some(batch) = &batch
        {
            for name in batch.expected.keys() {
                if let Some(status) = state.packstatus.packages.get_mut(name) {
                    status.code = PackageCode::Failed;
                    status.details = Some(details.to_owned());
                }
            }
        }
        self.apply(
            view,
            installed,
            context_id,
            DispatchWrite {
                state,
                write: Write::Projection(plan),
                next,
            },
        )
        .await
    }

    async fn apply(
        &self,
        view: &Snapshot,
        installed: &InstalledPlan,
        context_id: i64,
        update: DispatchWrite<'_>,
    ) -> Result<Check> {
        let DispatchWrite {
            mut state,
            write,
            next,
        } = update;
        let target = &self.target.target;
        let mut tx = self.pool.begin().await?;
        // Resume is a compare-and-set on the full planning snapshot and takes
        // the target lock. A current plan has already fulfilled this request,
        // so this transition cannot start another task.
        if planning::reconcile(
            &mut tx,
            self.epoch,
            target,
            Some(view.version.clone()),
            InputAction::Resume,
            ATTEMPTS,
        )
        .await?
            != Reconcile::Unchanged
            || results::unsettled_job(&mut tx, target).await?
        {
            return Ok(recover());
        }
        let chain = match &write {
            Write::Projection(_) => None,
            Write::Fetch(chain) => Some(chain),
            Write::Enqueue { spec, .. } => spec
                .execution
                .as_ref()
                .map(|execution| &execution.domain_chain),
        };
        if let Some(chain) = chain {
            // Do not commit probes from an obsolete trust domain or lineage.
            let domain = chain[0];
            if !projects::by_project(&mut tx, self.target.project_id)
                .await?
                .is_some_and(|project| project.domain_id == Some(domain))
                || &domain_chain(&mut tx, domain).await? != chain
            {
                return Ok(recover());
            }
        }
        let next = match write {
            Write::Projection(plan) => {
                if fetch_pending(latest_fetch(&mut tx, target, installed, context_id).await?) {
                    return Ok(recover());
                }
                // There is no more executable work, even if some units remain
                // blocked by terminal failures or skipped prerequisites.
                if state.state != RepoStateCode::from("unresolvable") {
                    state.state = RepoStateCode::Finished;
                    publication::checkpoint(
                        &mut tx,
                        self.target,
                        installed,
                        context_id,
                        plan,
                        &mut state,
                    )
                    .await?;
                }
                next
            }
            Write::Fetch(_) => {
                if latest_fetch(&mut tx, target, installed, context_id)
                    .await?
                    .is_some()
                {
                    return Ok(recover());
                }
                let attempts = u16::try_from(self.options.fetch_attempts)
                    .ok()
                    .and_then(NonZeroU16::new)
                    .context("Yocto fetch attempts must fit a positive u16")?;
                tasks::enqueue(&mut tx, TaskKind::Fetch, context_id, attempts).await?;
                Recheck::Recover
            }
            Write::Enqueue { spec, units } => {
                let name = format!("_yocto_build-{}", installed.id);
                let ids = results::enqueue_wave(
                    &mut tx,
                    self.epoch,
                    target,
                    spec,
                    &[YoctoWaveJob {
                        job_name: &name,
                        units: &units,
                        dispatch_score: 0.0,
                    }],
                )
                .await?;
                state.lastcheck = Some(serde_json::json!({
                    "yocto_plan_id": installed.id,
                    "yocto_job_id": ids[0].get(),
                }));
                Recheck::Recover
            }
        };
        publish(tx, self.epoch, self.target, Some(state), next).await
    }
}

struct DispatchWrite<'a> {
    state: PrpaStateUpdate,
    write: Write<'a>,
    next: Recheck,
}

enum Write<'a> {
    Projection(&'a ValidatedPlan),
    Fetch(Vec<i64>),
    Enqueue {
        spec: &'a YoctoJobSpec,
        units: Vec<MultibuildName>,
    },
}

fn required_downloads<'a>(
    plan: &'a ValidatedPlan,
    batch: &batch::Batch<'_>,
) -> BTreeSet<&'a LayerPath> {
    plan.output()
        .units
        .iter()
        .flat_map(|unit| {
            let required =
                !unit.missing_sstate.is_empty() || batch.ignore_sstate.contains(&unit.unit);
            unit.downloads.iter().filter_map(move |download| {
                let path = &download.filename;
                (required || path.as_str().starts_with("uninative/")).then_some(path)
            })
        })
        .collect()
}

fn waiting_for_fetch(
    plan: &ValidatedPlan,
    batch: &batch::Batch<'_>,
    missing: &BTreeSet<String>,
) -> BTreeMap<MultibuildName, Activity<'static>> {
    let uninative_missing = missing.iter().any(|path| path.starts_with("uninative/"));
    plan.output()
        .units
        .iter()
        .filter(|unit| {
            (uninative_missing && batch.expected.contains_key(&unit.unit))
                || unit
                    .downloads
                    .iter()
                    .any(|download| missing.contains(download.filename.as_str()))
        })
        .map(|unit| (unit.unit.clone(), Activity::Fetching))
        .collect()
}

fn current(view: &Snapshot) -> Option<(&InstalledPlan, i64, &Sha256)> {
    let current = view.current_plan.as_ref()?;
    let effective = view.effective.as_ref()?;
    let blob = current.blob_sha256.as_ref()?;
    (current.generation == view.state.requested_generation
        && current.settled_at == view.state.settle_seq
        && current.context_digest == effective.input.digest
        && view.active_resolve.is_none()
        && !view.resolve_consumable
        && view.ready_plan.is_none()
        && !view.plan_active)
        .then_some((current, effective.input.id, blob))
}

async fn latest_fetch(
    conn: &mut PgConnection,
    target: &Target,
    plan: &InstalledPlan,
    context_id: i64,
) -> Result<Option<TaskState>> {
    Ok(tasks::latest_fetch(conn, target, context_id, plan.task_id)
        .await?
        .map(|(_, state)| state))
}

fn fetch_pending(state: Option<TaskState>) -> bool {
    matches!(state, Some(TaskState::Pending | TaskState::Running))
}

async fn domain_chain(conn: &mut PgConnection, domain: i64) -> Result<Vec<i64>> {
    Ok(std::iter::once(domain)
        .chain(
            domains::ancestors(conn, domain)
                .await?
                .into_iter()
                .map(|parent| parent.id),
        )
        .collect())
}

fn execution(
    input: ContextInputs,
    context_digest: Sha256,
    domain_chain: Vec<i64>,
) -> YoctoExecution {
    YoctoExecution {
        release: input.release,
        executor_image: input.executor_image,
        context_digest,
        bitbake: YoctoSnapshotRef {
            project: input.bitbake.project,
            snapshot_id: input.bitbake.snapshot_id,
            commit: input.bitbake.commit,
        },
        core_project: input.core_project,
        layers: input
            .layers
            .into_iter()
            .map(|layer| YoctoLayerRef {
                project: layer.project,
                snapshot_id: layer.snapshot_id,
                commit: layer.commit,
                subdir: layer.subdir,
                mount: layer.mount,
            })
            .collect(),
        machine: input.machine,
        distro: input.distro,
        local_conf: input.local_conf,
        targets: input.targets,
        revisions: input.revisions,
        domain_chain,
    }
}

#[derive(Default)]
pub(super) struct Downloads {
    pub inputs: Vec<YoctoInputRef>,
    pub missing: BTreeSet<String>,
}

pub(super) async fn probe_downloads(
    options: &YoctoOptions,
    domains: &[i64],
    paths: BTreeSet<&LayerPath>,
) -> Result<Downloads> {
    let mut found = stream::iter(paths)
        .map(|path| async move {
            for &domain in domains {
                let Ok(key) = CacheKey::new(domain, CacheClass::Download, path.as_str()) else {
                    // BitBake can name reserved mirror entries. They cannot be
                    // cached in any domain; keep the miss for native do_fetch.
                    break;
                };
                if let Some(metadata) = options
                    .cache
                    .head_internal(&key, &options.credential)
                    .await?
                {
                    return Ok((
                        path,
                        Some(YoctoInputRef {
                            domain,
                            kind: YoctoInputKind::Download,
                            path: path.to_string(),
                            sha256: metadata.sha256,
                        }),
                    ));
                }
            }
            Ok::<_, anyhow::Error>((path, None))
        })
        .buffered(options.download_probe_concurrency);
    let mut downloads = Downloads::default();
    while let Some((path, hit)) = found.try_next().await? {
        if let Some(hit) = hit {
            downloads.inputs.push(hit);
        } else {
            downloads.missing.insert(path.to_string());
        }
    }
    Ok(downloads)
}
