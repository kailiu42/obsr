use std::time::Duration;

use anyhow::{Context as _, Result, ensure};
use rmcp::{
    ClientHandler, RoleClient,
    model::{
        CallToolRequest, CallToolRequestParams, ClientCapabilities, ClientConfig, ClientRequest,
        Implementation, PaginatedRequestParams, ProgressNotificationParam, ProtocolVersion,
        ServerResult,
    },
    service::{ClientLifecycleMode, ClientServiceExt, NotificationContext, PeerRequestOptions},
    transport::streamable_http_client::{
        StreamableHttpClientTransport, StreamableHttpClientTransportConfig,
    },
};
use serde_json::Value;
use tokio::{sync::mpsc, time::timeout};

use super::{
    client::Client,
    protocol::{INSTANCE, PAGE_SIZE, check_about},
};

const WAIT: Duration = Duration::from_secs(30);

struct Handler(mpsc::Sender<ProgressNotificationParam>);

impl ClientHandler for Handler {
    fn get_info(&self) -> ClientConfig {
        ClientConfig::new(
            ClientCapabilities::default(),
            Implementation::new("obsr-compat-qa-sdk", env!("CARGO_PKG_VERSION")),
        )
    }

    async fn on_progress(
        &self,
        params: ProgressNotificationParam,
        _: NotificationContext<RoleClient>,
    ) {
        let _ = self.0.try_send(params);
    }
}

pub(super) async fn run(client: &Client, write_token: &str, read_token: &str) -> Result<()> {
    for (path, token) in [("/", write_token), ("/readonly", read_token)] {
        timeout(WAIT, endpoint(client, path, token))
            .await
            .with_context(|| format!("rmcp {path}: interoperability check timed out"))?
            .with_context(|| format!("rmcp {path}: interoperability check failed"))?;
    }
    Ok(())
}

async fn endpoint(client: &Client, path: &str, token: &str) -> Result<()> {
    let config = StreamableHttpClientTransportConfig::with_uri(client.url(path)?.to_string())
        .auth_header(token)
        .reinit_on_expired_session(false)
        .max_error_response_size(0);
    let transport = StreamableHttpClientTransport::with_client(client.http().clone(), config);
    let (sender, mut progress) = mpsc::channel(8);
    let version = ProtocolVersion::V_2026_07_28;
    // Discover mode never falls back to initialize.
    let peer = Handler(sender)
        .serve_with_lifecycle(
            transport,
            ClientLifecycleMode::Discover {
                preferred_versions: vec![version.clone()],
            },
        )
        .await
        .context("server/discover failed")?;
    let info = peer.peer_info().context("missing discovered server info")?;
    ensure!(
        info.protocol_version == version
            && serde_json::to_value(&info.capabilities)? == serde_json::json!({"tools": {}}),
        "unexpected negotiated version or server capabilities"
    );

    let page = peer
        .list_tools(None)
        .await
        .context("tools/list first page")?;
    ensure!(
        page.tools.len() == PAGE_SIZE,
        "incorrect SDK tool page size"
    );
    let mut found = page.tools.iter().any(|tool| tool.name == INSTANCE);
    let cursor = page.next_cursor.context("missing SDK tool cursor")?;
    let next = peer
        .list_tools(Some(
            PaginatedRequestParams::default().with_cursor(Some(cursor)),
        ))
        .await
        .context("tools/list second page")?;
    ensure!(
        page.tools
            .last()
            .zip(next.tools.first())
            .is_some_and(|(last, first)| last.name < first.name),
        "SDK tool pages did not advance"
    );
    found |= next.tools.iter().any(|tool| tool.name == INSTANCE);
    ensure!(
        found,
        "SDK listing omitted {INSTANCE} from the first two pages"
    );

    let arguments = [("action".to_owned(), Value::from("about"))]
        .into_iter()
        .collect();
    let params = CallToolRequestParams::new(INSTANCE).with_arguments(arguments);
    // rmcp installs its own progress token for every request. Compare against
    // the token it actually sent, not a value in the caller's pre-send params.
    let request = peer
        .send_cancellable_request(
            ClientRequest::CallToolRequest(CallToolRequest::new(params)),
            PeerRequestOptions::no_options(),
        )
        .await
        .context("send SDK tools/call")?;
    let progress_token = request.progress_token.clone();
    let ServerResult::CallToolResult(reply) = request
        .await_response()
        .await
        .context("SDK tools/call result")?
    else {
        anyhow::bail!("SDK tools/call did not return a completed result")
    };
    check_about(
        reply.is_error,
        reply
            .structured_content
            .as_ref()
            .context("missing SDK structured content")?,
    )?;
    let notification = progress
        .recv()
        .await
        .context("missing SDK progress notification")?;
    ensure!(
        notification.progress_token == progress_token && notification.progress >= 0.0,
        "SDK progress did not match the call"
    );
    peer.cancel().await.context("close SDK transport")?;
    Ok(())
}
