use obsr_db::build::{BuildError, jobs::YoctoAssignmentView, workers::WorkerHello};
use obsr_proto::{
    worker::v1 as wire,
    yocto::{task, validate_task_for_session},
};

pub(crate) fn assemble(
    mut view: YoctoAssignmentView,
    worker: &WorkerHello,
) -> Result<wire::YoctoTask, BuildError> {
    let task = task(
        view.task_spec,
        view.units.into_iter().map(|(unit, _)| unit.into()),
        |project| view.storage_urls.remove(project),
    )
    .map_err(|_| BuildError::InvalidInput)?;
    validate_task_for_session(&task, worker.protocol_revision, |cap| {
        worker.capabilities.contains(cap)
    })
    .map_err(|_| BuildError::InvalidInput)?;
    Ok(task)
}
