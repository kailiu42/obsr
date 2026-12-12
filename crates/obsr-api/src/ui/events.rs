use crate::app::AppState;

/// Notify local subscribers and other replicas only after a successful commit.
pub(crate) async fn results_changed(state: &AppState, project: &str) {
    state.hub.results_changed(state, project).await;
}
