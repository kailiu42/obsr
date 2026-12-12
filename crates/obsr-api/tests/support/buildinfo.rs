use std::{collections::BTreeMap, sync::Arc};

use futures_util::future::BoxFuture;
use obsr_api::{BuildInfoError, BuildInfoReads};
use obsr_backend::{
    BuildInfoRequest, BuildInfoService, BuildInfoSubject,
    testing::{BuildInfoCall, TestBuildInfoServer},
};
use obsr_model::{types::Prpa, xml::BuildInfo};
use tokio::sync::{
    Semaphore,
    mpsc::{self, UnboundedReceiver, error::TryRecvError},
};
use tokio_util::sync::CancellationToken;
use tonic::Status;

pub(super) struct Scheduler {
    server: TestBuildInfoServer,
    calls: UnboundedReceiver<BuildInfoCall>,
}

impl Scheduler {
    pub(super) async fn start(
        respond: impl Fn(&BuildInfoCall) -> Result<BuildInfo, Status> + Send + Sync + 'static,
    ) -> Self {
        let (send, calls) = mpsc::unbounded_channel();
        let server = TestBuildInfoServer::start(move |call| {
            let response = respond(&call);
            send.send(call).expect("record scheduler RPC");
            response
        })
        .await
        .expect("start loopback buildinfo scheduler");
        Self { server, calls }
    }

    pub(super) fn reads(&self) -> Arc<BuildInfoService> {
        Arc::new(
            BuildInfoService::new(
                BTreeMap::from([("x86_64".into(), self.server.endpoint().clone())]),
                self.server.token_path(),
            )
            .expect("configure loopback buildinfo scheduler for x86_64"),
        )
    }

    pub(super) fn next_call(&mut self) -> BuildInfoCall {
        self.calls.try_recv().expect("scheduler received an RPC")
    }

    pub(super) fn assert_no_call(&mut self) {
        let result = self.calls.try_recv();
        assert!(
            matches!(result, Err(TryRecvError::Empty)),
            "expected no more scheduler RPCs, got {result:?}"
        );
    }
}

pub(super) struct HangingBuildInfo {
    entered: Semaphore,
    released: CancellationToken,
}

impl HangingBuildInfo {
    pub(super) fn new() -> Self {
        Self {
            entered: Semaphore::new(0),
            released: CancellationToken::new(),
        }
    }

    pub(super) async fn wait_for_calls(&self, count: u32) {
        self.entered
            .acquire_many(count)
            .await
            .expect("calls are counted until the test ends")
            .forget();
    }

    pub(super) fn release(&self) {
        self.released.cancel();
    }
}

impl BuildInfoReads for HangingBuildInfo {
    fn buildinfo<'a>(
        &'a self,
        _prpa: &'a Prpa,
        _subject: BuildInfoSubject,
        _request: BuildInfoRequest,
    ) -> BoxFuture<'a, Result<BuildInfo, BuildInfoError>> {
        Box::pin(async move {
            self.entered.add_permits(1);
            self.released.cancelled().await;
            Ok(BuildInfo::default())
        })
    }
}
