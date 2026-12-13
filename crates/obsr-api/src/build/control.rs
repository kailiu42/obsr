use futures_util::future::BoxFuture;
use obsr_backend::{BackendError, BuildControl, BuildControlQuery, PublishedRepos};
use obsr_model::types::{Arch, MultibuildName, Prp, SysrqKey};

/// Object-safe subset of the backend for authorized build and publication commands.
pub trait BuildCommands: Send + Sync {
    /// Clears build metadata and queues a scheduler recheck for the selection.
    fn rebuild<'a>(
        &'a self,
        query: &'a BuildControlQuery,
    ) -> BoxFuture<'a, Result<(), BackendError>>;

    /// Queues scheduler-owned cancellation for the selection.
    fn abort<'a>(&'a self, query: &'a BuildControlQuery)
    -> BoxFuture<'a, Result<(), BackendError>>;

    /// Removes the selected results without cancelling ongoing jobs.
    fn wipe<'a>(&'a self, query: &'a BuildControlQuery) -> BoxFuture<'a, Result<(), BackendError>>;

    /// Discards running builds so the scheduler can dispatch replacements.
    fn restart<'a>(
        &'a self,
        query: &'a BuildControlQuery,
    ) -> BoxFuture<'a, Result<(), BackendError>>;

    /// Sends a best-effort key to selected running builds.
    fn sysrq<'a>(
        &'a self,
        query: &'a BuildControlQuery,
        key: SysrqKey,
    ) -> BoxFuture<'a, Result<(), BackendError>>;

    /// Withdraws publication for the selected architectures and packages.
    fn unpublish<'a>(
        &'a self,
        prp: &'a Prp,
        arch: Option<&'a Arch>,
        packages: &'a [MultibuildName],
    ) -> BoxFuture<'a, Result<(), BackendError>>;
}

impl<T: BuildControl + PublishedRepos> BuildCommands for T {
    fn rebuild<'a>(
        &'a self,
        query: &'a BuildControlQuery,
    ) -> BoxFuture<'a, Result<(), BackendError>> {
        Box::pin(BuildControl::rebuild(self, query))
    }

    fn abort<'a>(
        &'a self,
        query: &'a BuildControlQuery,
    ) -> BoxFuture<'a, Result<(), BackendError>> {
        Box::pin(BuildControl::abort(self, query))
    }

    fn wipe<'a>(&'a self, query: &'a BuildControlQuery) -> BoxFuture<'a, Result<(), BackendError>> {
        Box::pin(BuildControl::wipe(self, query))
    }

    fn restart<'a>(
        &'a self,
        query: &'a BuildControlQuery,
    ) -> BoxFuture<'a, Result<(), BackendError>> {
        Box::pin(BuildControl::restart(self, query))
    }

    fn sysrq<'a>(
        &'a self,
        query: &'a BuildControlQuery,
        key: SysrqKey,
    ) -> BoxFuture<'a, Result<(), BackendError>> {
        Box::pin(BuildControl::sysrq(self, query, key))
    }

    fn unpublish<'a>(
        &'a self,
        prp: &'a Prp,
        arch: Option<&'a Arch>,
        packages: &'a [MultibuildName],
    ) -> BoxFuture<'a, Result<(), BackendError>> {
        Box::pin(PublishedRepos::unpublish_selected(
            self, prp, arch, packages,
        ))
    }
}
