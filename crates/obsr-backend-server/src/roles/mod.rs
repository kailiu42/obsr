pub mod dispatcher;
mod heartbeat;
pub mod publisher;
mod repostore;
pub mod scheduler;
mod search;
pub mod signer;
pub mod storage;
mod storage_metrics;
mod transfer;

async fn instance_name() -> std::io::Result<String> {
    if let Ok(hostname) = std::env::var("HOSTNAME")
        && !hostname.trim().is_empty()
    {
        return Ok(hostname);
    }
    let mut hostname = tokio::fs::read_to_string("/proc/sys/kernel/hostname").await?;
    hostname.truncate(hostname.trim_end().len());
    if hostname.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "system hostname is empty",
        ));
    }
    Ok(hostname)
}

fn started_at() -> u64 {
    std::time::SystemTime::UNIX_EPOCH
        .elapsed()
        .unwrap_or_default()
        .as_secs()
}

/// Register termination handlers before starting either listener.
fn shutdown_signal() -> std::io::Result<impl Future<Output = std::io::Result<()>>> {
    #[cfg(unix)]
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    Ok(async move {
        #[cfg(unix)]
        tokio::select! {
            result = tokio::signal::ctrl_c() => result,
            _ = terminate.recv() => Ok(()),
        }
        #[cfg(not(unix))]
        tokio::signal::ctrl_c().await
    })
}
