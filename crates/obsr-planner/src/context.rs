use std::{collections::BTreeMap, io::Read as _};

use anyhow::{Context as _, Result, ensure};
use bytes::Bytes;
use obsr_db::{
    build,
    source::projects::{PgProjects, ProjectRepository},
    yocto::{
        planning, projects,
        tasks::{self, LeasedTask, TaskKind},
    },
};
use obsr_model::{
    types::{ProjectName, Sha256},
    yocto::YoctoRole,
};
use obsr_storage_client::{
    StorageClient,
    cache::{AttributionKind, CacheClass, CacheKey},
    v1::layers::LayerManifest,
    worker::{CacheError, DataPlaneError},
};
use obsr_yocto::{
    context::{ContextInputs, LayerInput, layer_mount},
    plan::{PlanLimits, parse_installed_graph},
};
use ruzstd::decoding::StreamingDecoder;
use serde::Deserialize as _;
use serde_json::{Value, json};
use sqlx::{PgConnection, PgPool};

use crate::{
    config::Settings,
    controller::Services,
    job::{LayerMount, MountPlan},
    output,
    sandbox::PrepareSpec,
};

const MAX_CHANGE_PATHS: usize = 2048;
const MAX_PREPARE_BYTES: usize = 900 * 1024;
pub(crate) const MAX_RUNNER_REQUEST: usize = 8 * 1024 * 1024;

pub(crate) async fn load(
    pool: &PgPool,
    claim: &LeasedTask,
    settings: &Settings,
) -> Result<Result<ContextInputs, &'static str>> {
    let mut conn = pool.acquire().await?;
    let context = tasks::context(&mut conn, claim.context_id)
        .await?
        .context("plan task context disappeared")?;
    let inputs =
        ContextInputs::deserialize(&context.inputs).context("invalid fixed planning context")?;
    ensure!(
        inputs.digest()? == context.digest && context.target == claim.target,
        "fixed planning context integrity mismatch"
    );
    if let Some(code) = authorization_failure(&mut conn, claim, &inputs).await? {
        return Ok(Err(code));
    }
    if !settings.executors.contains_key(&inputs.executor_image) {
        return Ok(Err("unsupported_executor"));
    }
    ensure!(
        inputs
            .layers
            .iter()
            .all(|l| l.mount == layer_mount(&l.project)),
        "invalid layer mount in fixed context"
    );
    Ok(Ok(inputs))
}

pub(crate) async fn authorization_failure(
    conn: &mut PgConnection,
    claim: &LeasedTask,
    input: &ContextInputs,
) -> Result<Option<&'static str>> {
    let Some(target) = build::describe_target(conn, &claim.target).await? else {
        return Ok(Some("no_domain"));
    };
    let Some(project) = projects::by_project(conn, target.project_id).await? else {
        return Ok(Some("no_domain"));
    };
    let Some(domain) = project
        .domain_id
        .filter(|_| project.role == YoctoRole::Composition)
    else {
        return Ok(Some("no_domain"));
    };
    if domain != input.domain_id {
        return Ok(Some("domain_mismatch"));
    }
    for source in std::iter::once(&input.bitbake.project)
        .chain(input.layers.iter().map(|layer| &layer.project))
    {
        if !visible(conn, target.project_id, source).await? {
            return Ok(Some("source_not_authorized"));
        }
    }
    Ok(None)
}

async fn visible(conn: &mut PgConnection, composition: i64, name: &ProjectName) -> Result<bool> {
    let Some(project) = PgProjects.get_by_name(conn, name).await? else {
        return Ok(false);
    };
    Ok(projects::can_consume(conn, composition, project.id).await?)
}

pub(crate) struct Prepared {
    pub mounts: MountPlan,
    pub config_map: Value,
    pub previous: Option<Prior>,
}

pub(crate) struct Prior {
    pub context_id: i64,
    pub sigdata: Bytes,
    pub request: Bytes,
}

struct PriorInput {
    context_id: i64,
    sigdata: Bytes,
    request: Value,
    layers: Vec<LayerInput>,
}

pub(crate) async fn prepare(
    s: &Services,
    claim: &LeasedTask,
    inputs: &ContextInputs,
) -> Result<Prepared> {
    let executor_image = s
        .settings
        .executors
        .get(&inputs.executor_image)
        .context("unsupported executor")?
        .clone();
    let bitbake_tree = manifest(
        &s.source,
        &inputs.bitbake.project,
        inputs.bitbake.snapshot_id,
    )
    .await?
    .tree_key()?
    .to_string();
    let offline = claim.kind == TaskKind::Plan;
    let prior_input = if offline {
        previous(s, claim, inputs).await?
    } else {
        None
    };
    let mut layers = Vec::with_capacity(inputs.layers.len());
    let mut layer_paths = BTreeMap::new();
    for layer in &inputs.layers {
        let current = manifest(&s.source, &layer.project, layer.snapshot_id).await?;
        layers.push(LayerMount {
            mount: layer.mount.clone(),
            tree: current.tree_key()?.to_string(),
        });
        if let Some(old) = prior_input.as_ref().and_then(|prior| {
            prior
                .layers
                .iter()
                .find(|old| old.project == layer.project && old.snapshot_id != layer.snapshot_id)
        }) {
            let old = manifest(&s.source, &old.project, old.snapshot_id).await?;
            if let Some(paths) = changed_paths(&old, &current) {
                layer_paths.insert(&layer.project, paths);
            }
        }
    }
    let mounts = MountPlan {
        kind: claim.kind,
        layers,
        bitbake_tree,
        bitbake_subdir: inputs
            .bitbake
            .subdir
            .as_ref()
            .map_or("", |path| path.as_str())
            .to_owned(),
        executor_image,
        parse_cache: offline,
    };
    let mut request = json!({
        "schema_version": 1, "machine": inputs.machine, "distro": inputs.distro,
        "targets": inputs.targets, "local_conf": inputs.local_conf,
        "layers": inputs.layers.iter().map(|layer| json!({
            "project": layer.project, "mount": layer.mount, "commit": layer.commit,
            "subdir": layer.subdir.as_ref().map_or(".", |path| path.as_str()),
        })).collect::<Vec<_>>(),
        "bitbake_commit": inputs.bitbake.commit,
        "jobs": s.settings.jobs,
        "cache": {
            "parse": offline,
            "sstate": {"unix": "sstate.sock"},
            "hashserv": {"unix": "hashserv.sock"},
            "prserv": {"unix": "prserv.sock"},
        },
    });
    if let Some(core) = &inputs.core_project {
        request["core_project"] = json!(core);
    }
    if claim.kind != TaskKind::Resolve {
        request["revisions"] = json!(inputs.revisions);
    }
    if !offline {
        request["proxy"] = json!("http://127.0.0.1:3128");
    }
    let request_bytes = serde_json::to_vec(&request)?.len();
    let previous = if let Some(mut prior) = prior_input {
        prior.request["layer_paths"] = serde_json::to_value(layer_paths)?;
        let previous_request = serde_json::to_vec(&prior.request)?;
        (previous_request.len() + request_bytes + 16 <= MAX_RUNNER_REQUEST).then(|| Prior {
            context_id: prior.context_id,
            sigdata: prior.sigdata,
            request: previous_request.into(),
        })
    } else {
        None
    };
    let config_map = serde_json::to_value(PrepareSpec {
        inputs: inputs.clone(),
        request,
        parse_cache_max_bytes: s.settings.parse_cache_bytes,
        previous_context_id: previous.as_ref().map(|prior| prior.context_id),
        fetch_manifest: claim.kind == TaskKind::Fetch,
    })?;
    ensure!(
        serde_json::to_vec(&config_map)?.len() <= MAX_PREPARE_BYTES,
        "plan request exceeds the Kubernetes size limit"
    );
    Ok(Prepared {
        mounts,
        config_map,
        previous,
    })
}

async fn manifest(
    source: &StorageClient,
    project: &ProjectName,
    snapshot: i64,
) -> Result<LayerManifest> {
    let manifest = source
        .get_layer_manifest(project, snapshot)
        .await
        .map_err(|_| anyhow::anyhow!("read source manifest for snapshot {snapshot}"))?;
    manifest.validate()?;
    Ok(manifest)
}

async fn previous(
    s: &Services,
    claim: &LeasedTask,
    inputs: &ContextInputs,
) -> Result<Option<PriorInput>> {
    let mut conn = s.pool.acquire().await?;
    let Some(installed) = planning::snapshot(&mut conn, &claim.target)
        .await?
        .and_then(|snapshot| snapshot.current_plan)
    else {
        return Ok(None);
    };
    let Some(digest) = installed.blob_sha256 else {
        return Ok(None);
    };
    let Some(receipt) = tasks::output(&mut conn, installed.task_id).await? else {
        return Ok(None);
    };
    // The installed pointer selects the one eligible receipt. The completion
    // records its own context ID so this read does not depend on the desired
    // scheduler context, which has already advanced to the new input.
    let Some(context_id) = receipt["stats"]["context_id"].as_i64() else {
        return Ok(None);
    };
    let Some(sigdata_digest) = receipt["stats"]["attribution"]["sigdata_sha256"].as_str() else {
        return Ok(None);
    };
    let sigdata_digest = sigdata_digest.parse::<Sha256>()?;
    let Some(old) = tasks::context(&mut conn, context_id).await? else {
        return Ok(None);
    };
    if old.digest != installed.context_digest || old.target != claim.target {
        return Ok(None);
    }
    let old =
        ContextInputs::deserialize(&old.inputs).context("invalid installed planning context")?;
    if old.domain_id != inputs.domain_id {
        return Ok(None);
    }
    let Some(target) = build::describe_target(&mut conn, &claim.target).await? else {
        return Ok(None);
    };
    // Old manifests can mention sources no longer authorized after a domain
    // reassignment. In that case do not load the old artifact at all.
    for layer in &old.layers {
        if !visible(&mut conn, target.project_id, &layer.project).await? {
            return Ok(None);
        }
    }
    drop(conn);
    // Older receipts may refer to evidence published under a legacy key.
    // A miss disables attribution for this run; never trust unverified bytes.
    let key = CacheKey::attribution(
        inputs.domain_id,
        &digest,
        AttributionKind::Sigdata,
        &sigdata_digest,
    )?;
    let mut archive = Vec::new();
    match s
        .cache
        .read_internal(
            &key,
            Some(&sigdata_digest),
            &s.internal_credential,
            output::PREVIOUS_COMPRESSED_LIMIT as u64,
            &mut archive,
        )
        .await
    {
        Ok(_) => {}
        Err(CacheError::Transfer(DataPlaneError::NotFound)) => return Ok(None),
        Err(error) => return Err(error.into()),
    }
    let key = CacheKey::new(
        inputs.domain_id,
        CacheClass::Plan,
        &format!("{digest}.json.zst"),
    )?;
    let mut compressed = Vec::new();
    let limit = PlanLimits::default().max_bytes;
    s.cache
        .read_internal(
            &key,
            Some(&digest),
            &s.internal_credential,
            limit as u64 + (1 << 20),
            &mut compressed,
        )
        .await?;
    let (archive, units, sigdata) = tokio::task::spawn_blocking(move || -> Result<_> {
        let mut json = Vec::new();
        StreamingDecoder::new_with_max_window_size(compressed.as_slice(), limit as u64)?
            .take(limit as u64 + 1)
            .read_to_end(&mut json)?;
        let plan = parse_installed_graph(&json, &PlanLimits::default())?;
        let units: Vec<_> = plan
            .output()
            .units
            .iter()
            .map(|unit| {
                json!({
                    "unit": unit.unit, "signature": unit.signature, "appends": unit.appends,
                    "dependencies": unit.dependencies,
                })
            })
            .collect();
        let mut sigdata = BTreeMap::<String, BTreeMap<String, String>>::new();
        for path in output::previous_index(&archive)? {
            let (unit, task) = path.split_once('/').context("invalid sigdata index path")?;
            let task = task
                .strip_suffix(".sigdata")
                .context("invalid sigdata index suffix")?;
            sigdata
                .entry(unit.to_owned())
                .or_default()
                .insert(task.to_owned(), path);
        }
        Ok((archive, units, sigdata))
    })
    .await??;
    let request = json!({
        "units": units, "sigdata": sigdata, "revisions": old.revisions,
        "layers": old.layers.iter().map(|layer| json!({"project": layer.project, "commit": layer.commit})).collect::<Vec<_>>(),
    });
    Ok(Some(PriorInput {
        context_id,
        sigdata: Bytes::from(archive),
        request,
        layers: old.layers,
    }))
}

fn changed_paths(old: &LayerManifest, new: &LayerManifest) -> Option<Vec<String>> {
    let mut changes = Vec::new();
    for entry in &old.entries {
        if entry.kind.blob().is_some()
            && new
                .entries
                .binary_search_by(|e| e.path.cmp(&entry.path))
                .ok()
                .is_none_or(|index| new.entries[index] != *entry)
        {
            if changes.len() == MAX_CHANGE_PATHS {
                return None;
            }
            changes.push(entry.path.to_string());
        }
    }
    for entry in &new.entries {
        if entry.kind.blob().is_some()
            && old
                .entries
                .binary_search_by(|e| e.path.cmp(&entry.path))
                .is_err()
        {
            if changes.len() == MAX_CHANGE_PATHS {
                return None;
            }
            changes.push(entry.path.to_string());
        }
    }
    Some(changes)
}
