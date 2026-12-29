use obsr_model::{scc::ViewRevision, types::Prpa};
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};

use super::{MAX_SCC_SCHEDULER_REQUEST_BYTES, RunVersion, SchedulerEpoch};
use crate::client::{ClientError, StorageClient, decode_json, expect_status};

/// One successor component in a topology-only SCC transition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Component {
    /// Scheduler's component identity.
    pub key: String,
    /// Fingerprint of the concrete graph.
    pub graph_hash: String,
    /// Exact concrete member names, including multibuild flavors.
    pub members: Vec<String>,
}

/// Fenced topology update; the shard constructs the private overlays.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReconcileRequest<P = Prpa, E = SchedulerEpoch, R = Vec<RunVersion>, C = Vec<Component>> {
    /// Repository target on the owning shard.
    pub prpa: P,
    /// Current scheduler leadership.
    pub epoch: E,
    /// Expected stable view, if one has been published.
    pub stable: Option<ViewRevision>,
    /// Exact versions of the runs being replaced.
    pub predecessors: R,
    /// Successors in the order their versions should be returned.
    pub successors: C,
}

impl StorageClient {
    /// Splits or merges runs without changing the stable view or allocating a new generation.
    ///
    /// The shard retains each member's results in its successor's private overlay.
    ///
    /// # Errors
    ///
    /// Returns an error for stale leadership, run versions or stable view, invalid
    /// topology, or an unavailable repository shard.
    pub async fn reconcile_scc(
        &self,
        prpa: &Prpa,
        epoch: &SchedulerEpoch,
        stable: Option<ViewRevision>,
        predecessors: &[RunVersion],
        successors: &[Component],
    ) -> Result<Vec<RunVersion>, ClientError> {
        let request = ReconcileRequest {
            prpa,
            epoch,
            stable,
            predecessors,
            successors,
        };
        let (_, response) = self
            .scc_project_operation(prpa, "reconcile", &request, MAX_SCC_SCHEDULER_REQUEST_BYTES)
            .await?;
        decode_json(
            expect_status(response, &[StatusCode::OK]).await?,
            MAX_SCC_SCHEDULER_REQUEST_BYTES,
        )
        .await
    }
}
