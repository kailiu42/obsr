use obsr_db::build::{BuildError, jobs::YoctoAssignmentView};
use obsr_model::yocto::{YoctoInputKind, YoctoJobMode, YoctoRelease};
use obsr_proto::{worker::v1 as wire, yocto::validate_task};

pub(crate) fn assemble(mut view: YoctoAssignmentView) -> Result<wire::YoctoTask, BuildError> {
    let spec = view.task_spec;
    let execution = spec.execution.ok_or(BuildError::InvalidInput)?;
    let bitbake = execution.bitbake;
    // A snapshot URL belongs to its source project, not the composition's
    // repository. BitBake and layers can route to different shards.
    let storage_url = view
        .storage_urls
        .remove(&bitbake.project)
        .ok_or(BuildError::InvalidInput)?;
    let bitbake = wire::YoctoBitbakeSnapshot {
        project: bitbake.project.into(),
        commit: bitbake.commit.as_str().to_owned(),
        snapshot_id: bitbake.snapshot_id,
        storage_url,
    };
    let layers = execution
        .layers
        .into_iter()
        .map(|layer| {
            let storage_url = view
                .storage_urls
                .remove(&layer.project)
                .ok_or(BuildError::InvalidInput)?;
            Ok(wire::YoctoLayerSnapshot {
                project: layer.project.into(),
                commit: layer.commit.as_str().to_owned(),
                snapshot_id: layer.snapshot_id,
                mount: layer.mount,
                subdir: layer
                    .subdir
                    .as_ref()
                    .map_or_else(String::new, |path| path.as_str().to_owned()),
                storage_url,
            })
        })
        .collect::<Result<_, BuildError>>()?;
    let task = wire::YoctoTask {
        schema_version: spec.version.into(),
        plan_id: spec.plan_id,
        mode: match spec.mode {
            YoctoJobMode::Batch => wire::YoctoMode::Batch,
            YoctoJobMode::Precise => wire::YoctoMode::Precise,
        }
        .into(),
        units: view
            .units
            .into_iter()
            .map(|(unit, _)| unit.into())
            .collect(),
        layers,
        inputs: spec
            .inputs
            .into_iter()
            .map(|input| wire::YoctoInputRef {
                domain: input.domain,
                kind: match input.kind {
                    YoctoInputKind::Sstate => wire::YoctoInputKind::Sstate,
                    YoctoInputKind::Download => wire::YoctoInputKind::Download,
                    YoctoInputKind::Plan => wire::YoctoInputKind::Plan,
                    YoctoInputKind::Attribution => wire::YoctoInputKind::Attribution,
                }
                .into(),
                path: input.path,
                sha256: input.sha256.as_str().to_owned(),
            })
            .collect(),
        execution: Some(wire::YoctoExecution {
            release: match execution.release {
                YoctoRelease::Kirkstone => wire::YoctoRelease::Kirkstone,
                YoctoRelease::Scarthgap => wire::YoctoRelease::Scarthgap,
            }
            .into(),
            executor_image: execution.executor_image,
            context_digest: execution.context_digest.as_str().to_owned(),
            bitbake: Some(bitbake),
            machine: execution.machine,
            distro: execution.distro,
            local_conf: execution.local_conf,
            targets: execution.targets,
            revisions: execution
                .revisions
                .into_iter()
                .map(|(pn, commit)| (pn, commit.as_str().to_owned()))
                .collect(),
            core_project: execution.core_project.map(Into::into),
            domain_chain: execution.domain_chain,
        }),
        ignore_sstate: spec.ignore_sstate,
    };
    validate_task(&task).map_err(|_| BuildError::InvalidInput)?;
    Ok(task)
}
