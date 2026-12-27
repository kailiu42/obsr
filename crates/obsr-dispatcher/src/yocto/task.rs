use obsr_db::build::{BuildError, jobs::YoctoAssignmentView};
use obsr_proto::{
    worker::v1 as wire,
    yocto::{task, validate_task},
};

pub(crate) fn assemble(mut view: YoctoAssignmentView) -> Result<wire::YoctoTask, BuildError> {
    let task = task(
        view.task_spec,
        view.units.into_iter().map(|(unit, _)| unit.into()),
        |project| view.storage_urls.remove(project),
    )
    .map_err(|_| BuildError::InvalidInput)?;
    validate_task(&task).map_err(|_| BuildError::InvalidInput)?;
    Ok(task)
}
