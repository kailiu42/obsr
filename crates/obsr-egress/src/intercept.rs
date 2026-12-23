use std::{
    borrow::Cow,
    convert::Infallible,
    io,
    sync::{Arc, Mutex},
};

use http_body_util::{BodyExt, Collected, Full, Limited, combinators::UnsyncBoxBody};
use hyper::{
    HeaderMap, Method, Request, Response, StatusCode, Version,
    body::{Body, Bytes, Frame, Incoming},
    client::conn::http1,
    header::{self, HeaderName, HeaderValue},
    server::conn::http1 as server,
    service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use rustls::{pki_types::ServerName, server::Acceptor};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::Semaphore,
    task::JoinSet,
    time::timeout,
};
use tokio_rustls::{TlsConnector, server::LazyConfigAcceptor};

use crate::{
    Authority, CONNECT_TIMEOUT, Error, MAX_HEADER_BYTES, MAX_TUNNEL_BYTES_PER_DIRECTION,
    PHASE_TIMEOUT,
    address::{AddressPolicy, Resolver},
    session::Interception,
};

const REQUEST_BYTES: usize = 16 << 20;
const RESPONSE_BYTES: usize = MAX_TUNNEL_BYTES_PER_DIRECTION as usize;

type ResponseBody = UnsyncBoxBody<Bytes, Box<dyn std::error::Error + Send + Sync>>;

pub(crate) struct Scope {
    pub(crate) prefix: String,
    authorization: HeaderValue,
}

impl Scope {
    pub(crate) fn new(prefix: &str, authorization: HeaderValue) -> Result<Self, Error> {
        let prefix = canonical_path(prefix)
            .ok_or(Error::InvalidSession)?
            .into_owned();
        if authorization.is_empty() {
            return Err(Error::InvalidSession);
        }
        Ok(Self {
            prefix,
            authorization,
        })
    }
}

pub(crate) async fn serve(
    client: impl AsyncRead + AsyncWrite + Unpin,
    authority: Authority<'_>,
    intercept: &Interception,
    policy: AddressPolicy<'_>,
    resolver: &Resolver,
    dns: &Arc<Semaphore>,
) -> io::Result<()> {
    let tls = timeout(PHASE_TIMEOUT, async {
        let start = LazyConfigAcceptor::new(Acceptor::default(), client).await?;
        if !start
            .client_hello()
            .server_name()
            .is_some_and(|name| name.eq_ignore_ascii_case(authority.host))
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        start.into_stream(Arc::clone(&intercept.server)).await
    })
    .await??;
    let upstream = Upstream {
        authority,
        policy,
        resolver,
        dns,
        drivers: Mutex::new(JoinSet::new()),
    };
    // One checked request per inner connection. Each redirect makes a new
    // request through the same policy; neither side gets an upgraded stream.
    server::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(PHASE_TIMEOUT)
        .max_header_size(MAX_HEADER_BYTES)
        .keep_alive(false)
        .serve_connection(
            TokioIo::new(tls),
            service_fn(|request| async {
                let response = match upstream.forward(request, intercept).await {
                    Ok(response) => response,
                    Err(status) => Response::builder()
                        .status(status)
                        .body(
                            Full::default()
                                .map_err(|never: Infallible| match never {})
                                .boxed_unsync(),
                        )
                        .expect("empty HTTP error response"),
                };
                Ok::<_, Infallible>(response)
            }),
        )
        .await
        .map_err(io::Error::other)
}

struct Upstream<'a> {
    authority: Authority<'a>,
    policy: AddressPolicy<'a>,
    resolver: &'a Resolver,
    dns: &'a Arc<Semaphore>,
    // Dropping the downstream connection on revocation also aborts the driver,
    // including when it is streaming a response.
    drivers: Mutex<JoinSet<()>>,
}

impl Upstream<'_> {
    async fn forward(
        &self,
        request: Request<Incoming>,
        intercept: &Interception,
    ) -> Result<Response<ResponseBody>, StatusCode> {
        let scope = authorize(&request, self.authority, &intercept.scopes)?;
        let (mut parts, body) = request.into_parts();
        if strip_connection_headers(&mut parts.headers) != Some(false) {
            return Err(StatusCode::BAD_REQUEST);
        }
        parts.headers.retain(|name, _| forward_request_header(name));
        let body = if parts.method == Method::POST {
            if body.size_hint().lower() > REQUEST_BYTES as u64 {
                return Err(StatusCode::PAYLOAD_TOO_LARGE);
            }
            // Validate the whole body before sending headers or credentials upstream.
            Limited::new(body, REQUEST_BYTES)
                .collect()
                .await
                .map_err(|err| {
                    if err.is::<http_body_util::LengthLimitError>() {
                        StatusCode::PAYLOAD_TOO_LARGE
                    } else {
                        StatusCode::BAD_REQUEST
                    }
                })?
        } else {
            if !body.is_end_stream() {
                return Err(StatusCode::BAD_REQUEST);
            }
            Collected::default()
        };
        parts.headers.insert(header::HOST, self.authority.header());
        parts
            .headers
            .insert(header::AUTHORIZATION, scope.authorization.clone());
        parts
            .headers
            .insert(header::CONNECTION, HeaderValue::from_static("close"));
        // Aggregate without copying the data buffers or exposing client trailers.
        let request = Request::from_parts(parts, Full::new(body.aggregate()));

        let tls = timeout(CONNECT_TIMEOUT, async {
            let socket = self
                .resolver
                .connect(self.authority, self.policy, self.dns)
                .await?;
            let name = ServerName::try_from(self.authority.host.to_ascii_lowercase()).ok()?;
            TlsConnector::from(Arc::clone(&intercept.upstream))
                .connect(name, socket)
                .await
                .ok()
        })
        .await
        .ok()
        .flatten()
        .ok_or(StatusCode::BAD_GATEWAY)?;
        let (mut sender, connection) = http1::Builder::new()
            .max_headers(64)
            .max_header_size(MAX_HEADER_BYTES)
            .handshake(TokioIo::new(tls))
            .await
            .map_err(|_| StatusCode::BAD_GATEWAY)?;
        self.drivers
            .lock()
            .expect("upstream drivers lock poisoned")
            .spawn(async move {
                let _ = connection.await;
            });
        let response = sender
            .send_request(request)
            .await
            .map_err(|_| StatusCode::BAD_GATEWAY)?;
        sanitize_response(response)
    }
}

fn authorize<'a>(
    request: &Request<Incoming>,
    authority: Authority<'_>,
    scopes: &'a [Scope],
) -> Result<&'a Scope, StatusCode> {
    let method = request.method();
    if !matches!(*method, Method::GET | Method::HEAD | Method::POST) {
        return Err(StatusCode::METHOD_NOT_ALLOWED);
    }
    let uri = request.uri();
    if request.version() != Version::HTTP_11
        || uri.scheme().is_some()
        || uri.authority().is_some()
        || request.headers().contains_key(header::UPGRADE)
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let mut host = request.headers().get_all(header::HOST).iter();
    let authority_matches = host
        .next()
        .and_then(|value| value.to_str().ok())
        .and_then(Authority::parse_host)
        .is_some_and(|host| authority.matches(host.host, host.port));
    if !authority_matches || host.next().is_some() {
        return Err(StatusCode::FORBIDDEN);
    }
    let path = canonical_path(uri.path()).ok_or(StatusCode::FORBIDDEN)?;
    let scope = scopes
        .iter()
        .find(|scope| within(&scope.prefix, &path))
        .ok_or(StatusCode::FORBIDDEN)?;
    if path
        .split('/')
        .any(|part| part.eq_ignore_ascii_case("git-receive-pack"))
        || path.ends_with("/objects/batch")
        || uri.query().is_some_and(is_receive_pack)
    {
        return Err(StatusCode::FORBIDDEN);
    }
    if method == Method::POST {
        let upload = path
            .strip_suffix("/git-upload-pack")
            .is_some_and(|repo| repo == scope.prefix.trim_end_matches('/'));
        if !upload || uri.path().ends_with('/') || uri.query().is_some() {
            return Err(StatusCode::FORBIDDEN);
        }
    }
    Ok(scope)
}

fn is_receive_pack(query: &str) -> bool {
    query.split(';').any(|query| {
        url::form_urlencoded::parse(query.as_bytes()).any(|(key, value)| {
            key.eq_ignore_ascii_case("service") && value.eq_ignore_ascii_case("git-receive-pack")
        })
    })
}

fn within(prefix: &str, path: &str) -> bool {
    prefix == "/"
        || path == prefix
        || path
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn canonical_path(path: &str) -> Option<Cow<'_, str>> {
    if path == "/" {
        return Some(Cow::Borrowed(path));
    }
    let path = path.strip_suffix('/').unwrap_or(path);
    let unreserved =
        |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~');
    let decoded = if path.contains('%') {
        let mut input = path.as_bytes();
        let mut decoded = Vec::with_capacity(input.len());
        while let Some((&byte, rest)) = input.split_first() {
            input = rest;
            if byte == b'%' {
                let mut escaped = [0];
                hex::decode_to_slice(input.get(..2)?, &mut escaped).ok()?;
                if !unreserved(escaped[0]) || escaped[0] == b'.' {
                    return None;
                }
                decoded.push(escaped[0]);
                input = &input[2..];
            } else {
                decoded.push(byte);
            }
        }
        Cow::Owned(String::from_utf8(decoded).ok()?)
    } else {
        Cow::Borrowed(path)
    };
    decoded
        .strip_prefix('/')?
        .split('/')
        .all(|part| !part.is_empty() && !matches!(part, "." | "..") && part.bytes().all(unreserved))
        .then_some(decoded)
}

#[cfg(any(test, feature = "testing"))]
pub(crate) fn allows_path(prefix: &str, path: &str) -> bool {
    canonical_path(prefix)
        .zip(canonical_path(path))
        .is_some_and(|(prefix, path)| within(&prefix, &path))
}

// Report a nomination of Upgrade separately: requests must not negotiate an
// upgrade, but an ordinary upstream response may advertise one.
fn strip_connection_headers(headers: &mut HeaderMap) -> Option<bool> {
    let mut nominated = Vec::new();
    let mut upgrade = false;
    for value in headers.get_all(header::CONNECTION) {
        for name in value.to_str().ok()?.split(',') {
            let name = HeaderName::from_bytes(name.trim().as_bytes()).ok()?;
            upgrade |= name == header::UPGRADE;
            nominated.push(name);
        }
    }
    for name in nominated {
        headers.remove(name);
    }
    for name in [
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ] {
        headers.remove(name);
    }
    Some(upgrade)
}

fn forward_request_header(name: &HeaderName) -> bool {
    // Rebuild Host, authorization, connection and framing from trusted input.
    // Do not relay caller-controlled routing, identity, or method overrides.
    matches!(
        name.as_str(),
        "accept"
            | "accept-encoding"
            | "cache-control"
            | "content-encoding"
            | "content-type"
            | "git-protocol"
            | "if-modified-since"
            | "if-none-match"
            | "pragma"
            | "range"
            | "user-agent"
    )
}

fn sanitize_response(response: Response<Incoming>) -> Result<Response<ResponseBody>, StatusCode> {
    let (mut parts, body) = response.into_parts();
    if parts.status.is_informational() {
        return Err(StatusCode::BAD_GATEWAY);
    }
    strip_connection_headers(&mut parts.headers).ok_or(StatusCode::BAD_GATEWAY)?;
    for name in [
        "authentication-info",
        "authorization",
        "proxy-authentication-info",
        "set-cookie",
        "set-cookie2",
        "www-authenticate",
    ] {
        parts.headers.remove(name);
    }
    if body.size_hint().lower() > RESPONSE_BYTES as u64 {
        return Err(StatusCode::BAD_GATEWAY);
    }
    let body = Limited::new(body, RESPONSE_BYTES)
        .map_frame(|frame| match frame.into_data() {
            Ok(data) => Frame::data(data),
            Err(_) => Frame::trailers(HeaderMap::new()),
        })
        .boxed_unsync();
    Ok(Response::from_parts(parts, body))
}
