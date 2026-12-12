use std::sync::Mutex;

use futures_util::future::BoxFuture;
use obsr_api::BuildCommands;
use obsr_backend::{BackendError, BuildControlQuery};
use obsr_model::types::Prp;

#[derive(Debug, PartialEq, Eq)]
pub enum Call {
    Rebuild(BuildControlQuery),
    Abort(BuildControlQuery),
    Wipe(BuildControlQuery),
    Unpublish(Prp),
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

    fn wipe<'a>(&'a self, query: &'a BuildControlQuery) -> BoxFuture<'a, Result<(), BackendError>> {
        Box::pin(async move {
            self.record(Call::Wipe(query.clone()));
            Ok(())
        })
    }

    fn unpublish<'a>(&'a self, prp: &'a Prp) -> BoxFuture<'a, Result<(), BackendError>> {
        Box::pin(async move {
            self.record(Call::Unpublish(prp.clone()));
            Ok(())
        })
    }
}
