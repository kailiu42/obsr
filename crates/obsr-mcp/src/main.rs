use anyhow::Result;
use clap::Parser as _;
use obsr_mcp::{Config, router};
use std::net::SocketAddr;

#[tokio::main]
async fn main() -> Result<()> {
    let config = Config::parse();
    // Only this crate's reviewed audit fields may reach the process log.
    tracing_subscriber::fmt()
        .with_env_filter("off,obsr_mcp=info")
        .json()
        .init();
    let listen = config.listen;
    let app = router(config)?;
    let listener = tokio::net::TcpListener::bind(listen).await?;
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;
    Ok(())
}
