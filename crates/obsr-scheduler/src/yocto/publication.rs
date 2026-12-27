//! Checkpoint a settled composition for the repository publisher.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context as _, Result};
use obsr_db::{
    advisory,
    build::{
        prpa_state::{
            PackStatusSnapshot, PackageStatus, PgPrpaState, PrpaStateRepository, PrpaStateUpdate,
        },
        scheduling::SchedulingTarget,
    },
    events::{self, NewEvent},
    publish::{PgPublishedRepos, PublishedRepoRepository},
    source::projects::{PgProjects, ProjectError, ProjectRepository},
    yocto::{
        config,
        planning::InstalledPlan,
        plans, projects,
        results::{self, YoctoResultState},
        tasks,
    },
};
use obsr_model::{
    events::{EventPayload, RepoFinishedV2},
    scm::CommitSha,
    types::{
        Attempt, FlagKind, FlagState, JobId, MultibuildName, PackageCode, ProjectName, Prpa,
        RepoStateCode, Sha256,
    },
    yocto::{LayerPath, YoctoConfig, YoctoFeedFormat, YoctoRelease, YoctoRole},
};
use obsr_yocto::{
    context::{BitbakeInput, ContextInputs, LayerInput},
    plan::{TargetResolution, ValidatedPlan},
};
use serde::{Deserialize as _, Serialize};
use serde_json::{Value, json};
use sqlx::{PgConnection, PgTransaction};

use crate::{
    core::flags,
    policy::{KeyPolicy, ResolvedKey, canonical_digest},
};

#[derive(Serialize)]
struct Source {
    project: ProjectName,
    commit: CommitSha,
    subdir: Option<LayerPath>,
}

impl From<BitbakeInput> for Source {
    fn from(source: BitbakeInput) -> Self {
        Self {
            project: source.project,
            commit: source.commit,
            subdir: source.subdir,
        }
    }
}

impl From<LayerInput> for Source {
    fn from(source: LayerInput) -> Self {
        Self {
            project: source.project,
            commit: source.commit,
            subdir: source.subdir,
        }
    }
}

#[derive(Serialize)]
struct Context {
    digest: Sha256,
    release: YoctoRelease,
    machine: String,
    distro: String,
    bitbake: Source,
    layers: Vec<Source>,
}

impl Context {
    fn new(digest: Sha256, input: ContextInputs) -> Self {
        Self {
            digest,
            release: input.release,
            machine: input.machine,
            distro: input.distro,
            bitbake: input.bitbake.into(),
            layers: std::iter::once(input.core_snapshot.into())
                .chain(input.layers.into_iter().map(Source::from))
                .collect(),
        }
    }
}

#[derive(Serialize)]
struct Origin {
    plan_id: i64,
    context_digest: Sha256,
    job: JobId,
    attempt: Attempt,
    signature: Sha256,
}

#[derive(Serialize)]
struct Target<'a> {
    unit: Option<&'a MultibuildName>,
    state: PackageCode,
    details: Option<String>,
    origin: Option<Origin>,
}

impl<'a> Target<'a> {
    fn new(
        unit: Option<&'a MultibuildName>,
        mut status: PackageStatus,
        origin: Option<Origin>,
    ) -> Self {
        if status.code == PackageCode::Succeeded && origin.is_none() {
            status.code = PackageCode::Finished;
            status.details = Some("no publishable result at the current signature".to_owned());
        }
        Self {
            unit,
            state: status.code,
            details: status.details,
            origin,
        }
    }
}

#[derive(Serialize)]
struct Feed<'a> {
    format: YoctoFeedFormat,
    complete: bool,
    units: BTreeMap<&'a MultibuildName, Target<'a>>,
}

struct Capture<'a> {
    targets: BTreeMap<&'a str, Target<'a>>,
    contexts: BTreeMap<Sha256, Context>,
    feed: Option<Feed<'a>>,
}

/// The caller has fenced the planning snapshot and checked for unsettled jobs
/// under the Yocto target lock. The checkpoint and event commit with the state.
pub(super) async fn checkpoint(
    tx: &mut PgTransaction<'_>,
    target: &SchedulingTarget,
    installed: &InstalledPlan,
    context_id: i64,
    plan: &ValidatedPlan,
    state: &mut PrpaStateUpdate,
) -> Result<()> {
    let repository_id = target.target.repository_id;
    advisory::xact_lock(tx, "publish-request", &repository_id.to_string()).await?;
    let metadata = match PgProjects.load_meta(tx, target.project_id).await {
        Ok(metadata) => metadata,
        Err(ProjectError::NotFound) => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    let rules = &metadata.children.flags;
    let enabled = |kind| {
        flags::enabled(
            rules,
            kind,
            &target.repository,
            &target.target.arch,
            FlagState::Enable,
        )
    };
    if rules
        .iter()
        .any(|rule| rule.kind == FlagKind::Access && rule.state == FlagState::Disable)
        || !enabled(FlagKind::Publish)
        || !enabled(FlagKind::BinaryDownload)
    {
        return Ok(());
    }
    let resolved_key = ResolvedKey::read(tx, &target.project).await?;
    let Some(key) = resolved_key.as_ref().and_then(ResolvedKey::usable_policy) else {
        return Ok(());
    };
    let current = context(tx, context_id).await?;
    let (_, input) = &current;
    let domain = input.domain_id;
    if !projects::by_project(tx, target.project_id)
        .await?
        .is_some_and(|project| {
            project.role == YoctoRole::Composition && project.domain_id == Some(domain)
        })
    {
        return Ok(());
    }
    let revision = config::get(tx, target.project_id, Some(input.config_rev))
        .await?
        .context("missing frozen Yocto configuration revision")?;
    let feed_format = YoctoConfig::parse(&revision.content)?
        .feed
        .filter(|feed| feed.enabled)
        .map(|feed| feed.format);
    if feed_format.is_none() && state.state == RepoStateCode::from("unresolvable") {
        return Ok(());
    }
    let generation = installed.generation;
    let policy_digest = policy_digest(plan, input.release, key, feed_format)?;
    let previous = PgPrpaState
        .load(tx, &target.target)
        .await?
        .and_then(|row| row.content.lastcheck)
        .and_then(|mut lastcheck| lastcheck.as_object_mut()?.remove("publication"));
    let lastcheck = state
        .lastcheck
        .as_mut()
        .context("missing Yocto plan checkpoint")?;
    if let Some(previous) = previous
        && previous["input_generation"].as_i64() == Some(generation)
        && previous["policy_digest"].as_str() == Some(policy_digest.as_str())
        && matching_feed(&previous, feed_format)
    {
        lastcheck["publication"] = previous;
        return Ok(());
    }

    let Capture {
        targets,
        contexts,
        feed,
    } = capture(
        tx,
        target,
        plan,
        &state.packstatus,
        current,
        context_id,
        feed_format,
    )
    .await?;
    let mut publication = json!({
        "format": "yocto",
        "input_generation": generation,
        "policy_digest": policy_digest,
        "key": key,
        "context": contexts.get(&installed.context_digest).context("missing current Yocto context")?,
        "contexts": contexts,
        "targets": targets,
    });
    if let Some(feed) = feed {
        publication["feed"] = serde_json::to_value(feed)?;
    }
    lastcheck["publication"] = publication;
    let publication_generation = PgPublishedRepos
        .get(tx, repository_id)
        .await?
        .map(|row| row.generation.try_into())
        .transpose()?;
    let payload = serde_json::to_value(RepoFinishedV2::new(
        Prpa::new(
            target.project.clone(),
            target.repository.clone(),
            target.target.arch.clone(),
        ),
        repository_id.try_into()?,
        publication_generation,
    ))?;
    events::append(
        tx,
        &NewEvent {
            kind: RepoFinishedV2::TYPE,
            version: RepoFinishedV2::VERSION.try_into()?,
            payload: &payload,
        },
    )
    .await?;
    Ok(())
}

fn unit(resolution: &TargetResolution) -> Option<&MultibuildName> {
    match resolution {
        TargetResolution::Unit(unit) => Some(unit),
        TargetResolution::Skipped(_) => None,
    }
}

fn matching_feed(previous: &Value, format: Option<YoctoFeedFormat>) -> bool {
    match format {
        None => previous.get("feed").is_none(),
        Some(format) => {
            let feed = &previous["feed"];
            feed["format"].as_str() == Some(format.as_str())
                && feed["complete"].is_boolean()
                && feed["units"].is_object()
        }
    }
}

fn policy_digest(
    plan: &ValidatedPlan,
    release: YoctoRelease,
    key: &KeyPolicy,
    feed: Option<YoctoFeedFormat>,
) -> Result<Sha256> {
    let mapping = plan
        .targets()
        .iter()
        .map(|(target, resolution)| (target, unit(resolution)))
        .collect::<BTreeMap<_, _>>();
    let mut policy = json!({"key": key, "release": release, "targets": mapping});
    if let Some(format) = feed {
        policy["feed"] = json!(format);
    }
    Ok(canonical_digest(&mut policy)?.parse()?)
}

async fn context(conn: &mut PgConnection, id: i64) -> Result<(Sha256, ContextInputs)> {
    let context = tasks::context(conn, id)
        .await?
        .context("missing immutable Yocto context")?;
    let input = ContextInputs::deserialize(&context.inputs)
        .map_err(|_| anyhow::anyhow!("invalid immutable Yocto context"))?;
    Ok((context.digest, input))
}

async fn capture<'a>(
    tx: &mut PgTransaction<'_>,
    target: &SchedulingTarget,
    plan: &'a ValidatedPlan,
    statuses: &PackStatusSnapshot,
    current: (Sha256, ContextInputs),
    context_id: i64,
    feed_format: Option<YoctoFeedFormat>,
) -> Result<Capture<'a>> {
    let (digest, input) = current;
    let domain = input.domain_id;
    let current = Context::new(digest, input);
    let mut units = plan
        .targets()
        .values()
        .filter_map(unit)
        .collect::<BTreeSet<_>>();
    if feed_format.is_some() {
        let mut pending: Vec<_> = units.iter().copied().collect();
        while let Some(name) = pending.pop() {
            let unit = plan.unit(name).context("missing validated Yocto unit")?;
            for dependency in &unit.dependencies {
                if units.insert(dependency) {
                    pending.push(dependency);
                }
            }
        }
    }
    let matching: BTreeMap<_, _> = results::unit_results(tx, &target.target)
        .await?
        .into_iter()
        .filter_map(|row| {
            let name = units.get(&row.result.unit)?;
            let signature = &plan.unit(name)?.signature;
            (statuses.packages.get(*name)?.code == PackageCode::Succeeded
                && row.result.state == YoctoResultState::Succeeded
                && row.result.actual_signature.as_ref() == Some(signature))
            .then_some((*name, (row.plan_id, row.job, signature)))
        })
        .collect();
    let plan_ids = matching
        .values()
        .map(|&(plan_id, _, _)| plan_id)
        .collect::<BTreeSet<_>>();
    let plan_ids: Vec<_> = plan_ids.into_iter().collect();
    let origin_ids = plans::context_ids(tx, &target.target, &plan_ids).await?;
    let mut digests = BTreeMap::from([(context_id, Some(current.digest.clone()))]);
    let mut contexts = BTreeMap::from([(current.digest.clone(), current)]);
    for id in origin_ids.values().copied().collect::<BTreeSet<_>>() {
        if let std::collections::btree_map::Entry::Vacant(entry) = digests.entry(id) {
            let (digest, input) = context(tx, id).await?;
            if input.domain_id == domain {
                entry.insert(Some(digest.clone()));
                contexts.insert(digest.clone(), Context::new(digest, input));
            } else {
                entry.insert(None);
            }
        }
    }
    let origin = |name: &MultibuildName| {
        let &(plan_id, job, signature) = matching.get(name)?;
        let context_digest = digests.get(origin_ids.get(&plan_id)?)?.as_ref()?;
        Some(Origin {
            plan_id,
            context_digest: context_digest.clone(),
            job: job.id,
            attempt: job.attempt,
            signature: signature.clone(),
        })
    };
    let mut targets = BTreeMap::new();
    for (configured, resolution) in plan.targets() {
        let status = match resolution {
            TargetResolution::Unit(name) => statuses
                .packages
                .get(name)
                .context("resolved Yocto target has no package status")?
                .clone(),
            TargetResolution::Skipped(reason) => super::package_status(Some(reason)),
        };
        let unit = unit(resolution);
        targets.insert(
            configured.as_str(),
            Target::new(unit, status, unit.and_then(origin)),
        );
    }
    let feed = feed_format.map(|format| {
        let mut complete = plan
            .targets()
            .values()
            .all(|resolution| unit(resolution).is_some());
        let units = units
            .into_iter()
            .map(|name| {
                let status = statuses
                    .packages
                    .get(name)
                    .cloned()
                    .unwrap_or_else(|| super::package_status(None));
                let origin = origin(name);
                complete &= origin.is_some();
                (name, Target::new(Some(name), status, origin))
            })
            .collect();
        Feed {
            format,
            complete,
            units,
        }
    });
    Ok(Capture {
        targets,
        contexts,
        feed,
    })
}
