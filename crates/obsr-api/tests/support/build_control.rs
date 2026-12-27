use std::sync::Mutex;

use futures_util::future::BoxFuture;
use obsr_api::BuildCommands;
use obsr_backend::{
    BackendError, BuildControlAction, BuildControlPlan, BuildControlQuery, ControlExecution,
};
use obsr_model::types::{Arch, MultibuildName, Prp, SysrqKey};

#[derive(Debug, PartialEq, Eq)]
pub enum Call {
    Rebuild(BuildControlQuery),
    Abort(BuildControlQuery),
    AbortRunning(BuildControlQuery),
    Restart(BuildControlQuery),
    Wipe(BuildControlQuery),
    Sysrq(BuildControlQuery, SysrqKey),
    Unpublish {
        prp: Prp,
        arch: Option<Arch>,
        packages: Vec<MultibuildName>,
    },
}

#[derive(Debug, Default)]
pub struct FakeBuildControl {
    calls: Mutex<Vec<Call>>,
}

impl FakeBuildControl {
    pub fn take_calls(&self) -> Vec<Call> {
        std::mem::take(&mut *self.calls.lock().expect("recorded build commands"))
    }

    fn record(&self, call: Call) {
        self.calls
            .lock()
            .expect("recorded build commands")
            .push(call);
    }
}

impl BuildCommands for FakeBuildControl {
    fn preview<'a>(
        &'a self,
        _: BuildControlAction,
        _: &'a BuildControlQuery,
    ) -> BoxFuture<'a, Result<BuildControlPlan, BackendError>> {
        panic!("fake build control does not support preview");
    }

    fn execute<'a>(
        &'a self,
        _: &'a BuildControlPlan,
    ) -> BoxFuture<'a, Result<ControlExecution, BackendError>> {
        panic!("fake build control does not support conditional execution");
    }

    fn rebuild<'a>(
        &'a self,
        query: &'a BuildControlQuery,
    ) -> BoxFuture<'a, Result<(), BackendError>> {
        Box::pin(async move {
            self.record(Call::Rebuild(query.clone()));
            Ok(())
        })
    }

    fn abort<'a>(
        &'a self,
        query: &'a BuildControlQuery,
    ) -> BoxFuture<'a, Result<(), BackendError>> {
        Box::pin(async move {
            self.record(Call::Abort(query.clone()));
            Ok(())
        })
    }

    fn abort_running<'a>(
        &'a self,
        query: &'a BuildControlQuery,
    ) -> BoxFuture<'a, Result<(), BackendError>> {
        Box::pin(async move {
            self.record(Call::AbortRunning(query.clone()));
            Ok(())
        })
    }

    fn restart<'a>(
        &'a self,
        query: &'a BuildControlQuery,
    ) -> BoxFuture<'a, Result<(), BackendError>> {
        Box::pin(async move {
            self.record(Call::Restart(query.clone()));
            Ok(())
        })
    }

    fn wipe<'a>(&'a self, query: &'a BuildControlQuery) -> BoxFuture<'a, Result<(), BackendError>> {
        Box::pin(async move {
            self.record(Call::Wipe(query.clone()));
            Ok(())
        })
    }

    fn sysrq<'a>(
        &'a self,
        query: &'a BuildControlQuery,
        key: SysrqKey,
    ) -> BoxFuture<'a, Result<(), BackendError>> {
        Box::pin(async move {
            self.record(Call::Sysrq(query.clone(), key));
            Ok(())
        })
    }

    fn unpublish<'a>(
        &'a self,
        prp: &'a Prp,
        arch: Option<&'a Arch>,
        packages: &'a [MultibuildName],
    ) -> BoxFuture<'a, Result<(), BackendError>> {
        Box::pin(async move {
            self.record(Call::Unpublish {
                prp: prp.clone(),
                arch: arch.cloned(),
                packages: packages.to_vec(),
            });
            Ok(())
        })
    }
}
