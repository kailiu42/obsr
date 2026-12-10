use std::{sync::mpsc, thread, time::Duration};

use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusHandle};

use crate::TelemetryError;

const UPKEEP_INTERVAL: Duration = Duration::from_secs(5);

/// Gives the admin endpoint access to the process's Prometheus metrics.
#[derive(Clone)]
pub struct MetricsHandle(pub(crate) PrometheusHandle);

/// Installs the process-wide metrics recorder and starts periodic upkeep.
///
/// The recorder cannot be uninstalled, so upkeep continues for the life of the
/// process even if the admin router is dropped. No listener or push client is
/// started here.
pub fn install_metrics() -> Result<MetricsHandle, TelemetryError> {
    let recorder = PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    let (installed, start) = mpsc::channel::<PrometheusHandle>();
    let _upkeep_thread = thread::Builder::new()
        .name("obsr-metrics-upkeep".into())
        .spawn(move || {
            let Ok(upkeep) = start.recv() else {
                return;
            };
            loop {
                thread::sleep(UPKEEP_INTERVAL);
                upkeep.run_upkeep();
            }
        })
        .map_err(TelemetryError::MetricsUpkeep)?;
    ::metrics::set_global_recorder(recorder).map_err(|_| TelemetryError::MetricsInstall)?;
    // The receiver waits until registration succeeds or the sender is dropped.
    let _ = installed.send(handle.clone());
    Ok(MetricsHandle(handle))
}
