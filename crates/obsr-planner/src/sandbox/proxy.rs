//! Expose the read-only cache relays, and CONNECT for online planner tasks.

use std::{
    convert::Infallible, fs, io, os::unix::fs::PermissionsExt as _, sync::Arc, time::Duration,
};

use anyhow::{Context as _, Result, ensure};
use bytes::Bytes;
use futures_util::TryStreamExt as _;
use http_body_util::{BodyExt as _, Empty, StreamBody, combinators::UnsyncBoxBody};
use hyper::{
    Method, Request, Response, StatusCode, Uri, Version,
    body::{Frame, Incoming},
    header,
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use obsr_model::yocto::LayerPath;
use obsr_storage_client::routes::BBSERV_UPGRADE;
use percent_encoding::percent_decode_str;
use tokio::{
    io::copy_bidirectional,
    net::{UnixListener, UnixStream},
    sync::Semaphore,
    task::JoinSet,
};

use super::{TransferClient, stream_error};

mod egress;

const SSTATE_CONNECTIONS: usize = 32;
const BBSERV_CONNECTIONS: usize = 8;
type LocalBody = UnsyncBoxBody<Bytes, io::Error>;

pub(crate) async fn run() -> Result<()> {
    let online = match std::env::var("OBSR_PLANNER_TASK_KIND").as_deref() {
        Ok("plan") | Err(std::env::VarError::NotPresent) => false,
        Ok("resolve" | "fetch") => true,
        _ => anyhow::bail!("invalid planner proxy task kind"),
    };
    if online {
        egress::remove_readiness()?;
    }
    let client = Arc::new(TransferClient::load().await?);
    let sstate = socket("/obsr/sockets/sstate.sock")?;
    let hashserv = socket("/obsr/sockets/hashserv.sock")?;
    let prserv = socket("/obsr/sockets/prserv.sock")?;
    let egress = if online {
        Some(egress::Relay::bind(&client).await?)
    } else {
        None
    };
    tokio::try_join!(
        serve(
            sstate,
            client.clone(),
            Arc::new(Semaphore::new(SSTATE_CONNECTIONS)),
            serve_sstate,
        ),
        serve_bbservices(hashserv, prserv, client),
        async move {
            match egress {
                Some(egress) => egress.run().await,
                None => Ok(()),
            }
        },
    )?;
    Ok(())
}

fn socket(path: &str) -> Result<UnixListener> {
    // Only trusted containers can change names in this mount. Remove sockets
    // left behind by a killed sidecar before publishing its replacement.
    match fs::remove_file(path) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("remove stale planner Unix socket"),
    }
    let listener = UnixListener::bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o660))?;
    Ok(listener)
}

async fn serve_bbservices(
    hashserv: UnixListener,
    prserv: UnixListener,
    client: Arc<TransferClient>,
) -> Result<()> {
    let permits = Arc::new(Semaphore::new(BBSERV_CONNECTIONS));
    tokio::try_join!(
        serve(
            hashserv,
            client.clone(),
            permits.clone(),
            |stream, client| { serve_bbserv(stream, client, "hashserv") }
        ),
        serve(prserv, client, permits, |stream, client| {
            serve_bbserv(stream, client, "prserv")
        }),
    )?;
    Ok(())
}

async fn serve<F, Fut>(
    listener: UnixListener,
    client: Arc<TransferClient>,
    permits: Arc<Semaphore>,
    relay: F,
) -> Result<()>
where
    F: Fn(UnixStream, Arc<TransferClient>) -> Fut,
    Fut: Future<Output = Result<()>> + Send + 'static,
{
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            done = tasks.join_next(), if !tasks.is_empty() => {
                if let Some(Err(error)) = done {
                    return Err(error).context("planner relay task failed");
                }
            }
            incoming = listener.accept() => {
                let (stream, _) = incoming?;
                if let Ok(permit) = permits.clone().try_acquire_owned() {
                    let future = relay(stream, client.clone());
                    tasks.spawn(async move {
                        let _permit = permit;
                        if let Err(error) = future.await {
                            tracing::debug!(%error, "planner relay connection closed");
                        }
                    });
                }
            }
        }
    }
}

async fn serve_sstate(stream: UnixStream, client: Arc<TransferClient>) -> Result<()> {
    http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(5))
        .max_buf_size(8192)
        .serve_connection(
            TokioIo::new(stream),
            service_fn(move |request| relay_sstate(request, client.clone())),
        )
        .await?;
    Ok(())
}

async fn relay_sstate(
    request: Request<Incoming>,
    client: Arc<TransferClient>,
) -> Result<Response<LocalBody>, Infallible> {
    let method = request.method();
    if method != Method::GET && method != Method::HEAD {
        let mut response = empty(StatusCode::METHOD_NOT_ALLOWED);
        response
            .headers_mut()
            .insert(header::ALLOW, header::HeaderValue::from_static("GET, HEAD"));
        return Ok(response);
    }
    if request.headers().contains_key(header::TRANSFER_ENCODING)
        || request
            .headers()
            .get(header::CONTENT_LENGTH)
            .is_some_and(|value| value != "0")
    {
        return Ok(empty(StatusCode::BAD_REQUEST));
    }
    let Some(path) = sstate_name(request.uri()) else {
        return Ok(empty(StatusCode::BAD_REQUEST));
    };
    match fetch_sstate(&client, method, &path).await {
        Ok(response) => Ok(response),
        Err(error) => {
            tracing::debug!(%error, "planner sstate transfer failed");
            Ok(empty(StatusCode::BAD_GATEWAY))
        }
    }
}

fn sstate_name(uri: &Uri) -> Option<LayerPath> {
    let raw = uri.path().strip_prefix('/')?;
    if uri.scheme().is_some() || uri.authority().is_some() || uri.query().is_some() {
        return None;
    }
    // Decode once, then re-encode each validated path component when building
    // the upstream URL. An encoded slash is not a canonical separator.
    if raw
        .as_bytes()
        .windows(3)
        .any(|part| part.eq_ignore_ascii_case(b"%2f"))
    {
        return None;
    }
    let path = percent_decode_str(raw).decode_utf8().ok()?;
    path.parse().ok()
}

async fn fetch_sstate(
    client: &TransferClient,
    method: &Method,
    path: &LayerPath,
) -> Result<Response<LocalBody>> {
    let mut url = client.url(&["v1", "sstate"])?;
    url.path_segments_mut()
        .map_err(|()| anyhow::anyhow!("invalid planner transfer origin"))?
        .extend(path.as_str().split('/'));
    let request = client.client.request(method.clone(), url);
    let response = client.request(request).await?;
    if response.status() != StatusCode::OK {
        // Never pass through redirects, hop-by-hop headers, or upstream errors' bodies.
        let status = match response.status() {
            StatusCode::NOT_FOUND => StatusCode::NOT_FOUND,
            StatusCode::TOO_MANY_REQUESTS => StatusCode::SERVICE_UNAVAILABLE,
            _ => StatusCode::BAD_GATEWAY,
        };
        return Ok(empty(status));
    }
    let mut result = Response::builder();
    for name in [
        header::CONTENT_LENGTH,
        header::CONTENT_TYPE,
        header::LAST_MODIFIED,
        header::ETAG,
    ] {
        if let Some(value) = response.headers().get(&name) {
            result = result.header(name, value);
        }
    }
    let body = if method == Method::HEAD {
        empty_body()
    } else {
        StreamBody::new(
            response
                .bytes_stream()
                .map_ok(Frame::data)
                .map_err(stream_error),
        )
        .boxed_unsync()
    };
    Ok(result.body(body)?)
}

fn empty_body() -> LocalBody {
    Empty::new().map_err(|never| match never {}).boxed_unsync()
}

fn empty(status: StatusCode) -> Response<LocalBody> {
    let mut response = Response::new(empty_body());
    *response.status_mut() = status;
    response
}

async fn serve_bbserv(
    mut stream: UnixStream,
    client: Arc<TransferClient>,
    service: &str,
) -> Result<()> {
    let request = client
        .client
        .get(client.url(&["v1", service])?)
        .version(Version::HTTP_11)
        .header(header::CONNECTION, "upgrade")
        .header(header::UPGRADE, BBSERV_UPGRADE);
    let response = client.request(request).await?;
    let status = response.status();
    ensure!(
        status == StatusCode::SWITCHING_PROTOCOLS,
        "{service} upgrade returned {status}"
    );
    let headers = response.headers();
    let mut upgrades = headers.get_all(header::UPGRADE).iter();
    ensure!(
        response.version() == Version::HTTP_11
            && headers
                .get_all(header::CONNECTION)
                .iter()
                .filter_map(|value| value.to_str().ok())
                .flat_map(|value| value.split(','))
                .any(|token| token.trim().eq_ignore_ascii_case("upgrade"))
            && upgrades.next().is_some_and(|value| value == BBSERV_UPGRADE)
            && upgrades.next().is_none(),
        "invalid {service} upgrade response"
    );
    let mut upstream = response.upgrade().await?;
    copy_bidirectional(&mut stream, &mut upstream).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn bbservices_forward_to_fixed_routes_with_a_shared_limit() -> Result<()> {
        use axum::{Router, routing::get};
        use tokio::{
            io::{AsyncReadExt as _, AsyncWriteExt as _},
            net::TcpListener,
            time::timeout,
        };

        // Respond after the upgrade with a route-specific byte and echo a
        // client byte, keeping the session open to occupy a relay slot.
        async fn echo(mut request: axum::extract::Request, marker: u8) -> Response<LocalBody> {
            let upgrade = hyper::upgrade::on(&mut request);
            tokio::spawn(async move {
                let mut stream = TokioIo::new(upgrade.await?);
                stream.write_u8(marker).await?;
                let value = stream.read_u8().await?;
                stream.write_u8(value).await?;
                stream.read_u8().await?;
                Ok::<_, anyhow::Error>(())
            });
            let mut response = empty(StatusCode::SWITCHING_PROTOCOLS);
            response.headers_mut().insert(
                header::CONNECTION,
                header::HeaderValue::from_static("upgrade"),
            );
            response.headers_mut().insert(
                header::UPGRADE,
                header::HeaderValue::from_static(BBSERV_UPGRADE),
            );
            response
        }

        let temp = tempfile::tempdir()?;
        let hash_path = temp.path().join("hashserv.sock");
        let pr_path = temp.path().join("prserv.sock");
        let hashserv = UnixListener::bind(&hash_path)?;
        let prserv = UnixListener::bind(&pr_path)?;
        let upstream = TcpListener::bind("127.0.0.1:0").await?;
        let client = Arc::new(TransferClient {
            client: reqwest::Client::builder().http1_only().no_proxy().build()?,
            origin: format!("http://{}/", upstream.local_addr()?).parse()?,
            authorization: "Bearer test".parse()?,
            retry: Duration::from_secs(1),
        });
        let app = Router::new()
            .route("/v1/hashserv", get(|request| echo(request, b'H')))
            .route("/v1/prserv", get(|request| echo(request, b'P')));

        tokio::select! {
            result = axum::serve(upstream, app) => {
                result?;
                anyhow::bail!("test origin exited");
            }
            result = serve_bbservices(hashserv, prserv, client) => {
                result?;
                anyhow::bail!("test relay exited");
            }
            result = timeout(Duration::from_secs(3), async {
                let mut open = Vec::new();
                for (path, marker) in [(&hash_path, b'H'), (&pr_path, b'P')]
                    .into_iter()
                    .cycle()
                    .take(8)
                {
                    let mut stream = UnixStream::connect(path).await?;
                    stream.write_u8(b'?').await?;
                    let mut reply = [0; 2];
                    stream.read_exact(&mut reply).await?;
                    assert_eq!(reply, [marker, b'?']);
                    open.push(stream);
                }
                for path in [&hash_path, &pr_path] {
                    let mut stream = UnixStream::connect(path).await?;
                    assert_eq!(stream.read(&mut [0; 1]).await?, 0);
                }
                Ok(())
            }) => result?,
        }
    }

    #[test]
    fn sstate_requests_are_relative_cache_names() {
        let accepted = sstate_name(&"/ab/cross%3Asstate%2Bname.tar.zst".parse().unwrap()).unwrap();
        assert_eq!(accepted.as_str(), "ab/cross:sstate+name.tar.zst");

        for bad in [
            "/ab/%2e%2e/elsewhere",
            "/ab%2felsewhere",
            "/ab/%5Celsewhere",
            "/ab/%00elsewhere",
            "//ab/elsewhere",
            "/ab/elsewhere?query",
            "http://upstream/ab/elsewhere",
        ] {
            assert!(sstate_name(&bad.parse().unwrap()).is_none(), "{bad}");
        }
    }
}
