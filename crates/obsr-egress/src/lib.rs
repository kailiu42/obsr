//! HTTPS CONNECT proxy for allowlisted downloads and authenticated egress sessions.

mod address;
mod bridge;
mod intercept;
mod session;
#[cfg(test)]
mod session_tests;

use std::{fmt, io, net::SocketAddr, str, sync::Arc, time::Duration};

use address::{AddressPolicy, Resolver};
use hyper::header::HeaderValue;
use rustls::server::Acceptor;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::Semaphore,
    time::timeout,
};
use tokio_rustls::TlsAcceptor;
use url::Url;

pub use session::{
    BridgeSessionSpec, InterceptRule, ObservedOrigin, PrivateOrigin, SessionGrant, SessionSpec,
    Sessions,
};

const MAX_CONNECTIONS: usize = 32;
const MAX_DNS_LOOKUPS: usize = 8;
const MAX_DNS_ANSWERS: usize = 32;
const MAX_HEADER_BYTES: usize = 8 << 10;
const MAX_CLIENT_HELLO_BYTES: usize = 64 << 10;
const MAX_TUNNEL_BYTES_PER_DIRECTION: u64 = 2 << 30;
const PHASE_TIMEOUT: Duration = Duration::from_secs(5);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const ADDRESS_TIMEOUT: Duration = Duration::from_secs(2);
const CONNECTION_LIFETIME: Duration = Duration::from_secs(300);
const SESSION_REAP_INTERVAL: Duration = Duration::from_secs(1);

/// Failure to configure, bind, or serve the HTTPS egress proxy.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// An allowlisted origin has no exact DNS hostname.
    #[error("egress allowlist requires an exact DNS hostname")]
    InvalidHostname,
    /// An allowlisted origin has no valid explicit or default port.
    #[error("egress allowlist requires a valid port")]
    InvalidPort,
    /// No origins were allowlisted.
    #[error("egress allowlist cannot be empty")]
    EmptyAllowlist,
    /// A session policy is invalid, expired, or has no registry capacity.
    #[error("invalid egress session or registry at capacity")]
    InvalidSession,
    /// A token or ephemeral TLS configuration could not be generated.
    #[error("could not initialize egress session security")]
    SessionTls,
    /// The proxy listener could not bind.
    #[error("binding HTTPS egress proxy")]
    Bind(#[source] io::Error),
    /// The proxy listener could not accept a connection.
    #[error("accepting HTTPS egress proxy connection")]
    Accept(#[source] io::Error),
}

/// A bound HTTPS CONNECT proxy that permits tunnels only to approved origins.
pub struct Proxy {
    listener: TcpListener,
    tls: TlsAcceptor,
    origins: Arc<[(String, u16)]>,
    sessions: Option<Sessions>,
    resolver: Resolver,
}

impl fmt::Debug for Proxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Proxy")
            .field("listener", &self.listener)
            .finish_non_exhaustive()
    }
}

impl Proxy {
    /// Validate the allowed origin authorities and bind the TLS traffic listener.
    ///
    /// # Errors
    ///
    /// Returns an error if the allowlist is empty, an authority is invalid, or binding fails.
    pub async fn bind<'a>(
        bind: SocketAddr,
        tls: TlsAcceptor,
        allowed_origins: impl IntoIterator<Item = &'a Url>,
    ) -> Result<Self, Error> {
        let origins = allowed_authorities(allowed_origins)?;
        if origins.is_empty() {
            return Err(Error::EmptyAllowlist);
        }
        Self::bind_listener(bind, tls, origins, None).await
    }

    /// Bind a proxy that additionally accepts authenticated session CONNECT requests.
    ///
    /// Anonymous CONNECT is disabled when the legacy allowlist is empty.
    ///
    /// # Errors
    ///
    /// Returns an error if an allowlisted authority is invalid or binding fails.
    pub async fn bind_with_sessions<'a>(
        bind: SocketAddr,
        tls: TlsAcceptor,
        allowed_origins: impl IntoIterator<Item = &'a Url>,
        sessions: Sessions,
    ) -> Result<Self, Error> {
        let origins = allowed_authorities(allowed_origins)?;
        Self::bind_listener(bind, tls, origins, Some(sessions)).await
    }

    async fn bind_listener(
        bind: SocketAddr,
        tls: TlsAcceptor,
        origins: Arc<[(String, u16)]>,
        sessions: Option<Sessions>,
    ) -> Result<Self, Error> {
        let listener = TcpListener::bind(bind).await.map_err(Error::Bind)?;
        Ok(Self {
            listener,
            tls,
            origins,
            sessions,
            resolver: Resolver::default(),
        })
    }

    /// Resolve fixture names and redirect checked logical addresses to local test listeners.
    #[cfg(any(test, feature = "testing"))]
    #[must_use]
    pub fn with_test_resolver(
        mut self,
        resolve: impl Fn(&str, u16) -> io::Result<Vec<SocketAddr>> + Send + Sync + 'static,
        connect_overrides: Vec<(SocketAddr, SocketAddr)>,
    ) -> Self {
        self.resolver = Resolver::fixture(resolve, connect_overrides);
        self
    }

    /// Return the bound address of the TLS traffic listener.
    ///
    /// # Errors
    ///
    /// Returns the underlying I/O error if the listener address cannot be read.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// Accept and handle proxy traffic until a fatal listener error or cancellation.
    ///
    /// # Errors
    ///
    /// Returns an error if the listener fails to accept a connection for a reason
    /// other than a reset or aborted connection.
    pub async fn serve(self) -> Result<(), Error> {
        let connections = Arc::new(Semaphore::new(MAX_CONNECTIONS));
        let dns = Arc::new(Semaphore::new(MAX_DNS_LOOKUPS));
        let mut reap = tokio::time::interval(SESSION_REAP_INTERVAL);

        loop {
            let accepted = tokio::select! {
                _ = reap.tick(), if self.sessions.is_some() => {
                    if let Some(sessions) = &self.sessions {
                        sessions.reap();
                    }
                    continue;
                }
                result = self.listener.accept() => result,
            };
            let client = match accepted {
                Ok((client, _)) => client,
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::ConnectionAborted | io::ErrorKind::ConnectionReset
                    ) =>
                {
                    continue;
                }
                Err(err) => return Err(Error::Accept(err)),
            };
            let Ok(permit) = Arc::clone(&connections).try_acquire_owned() else {
                continue;
            };
            let tls = self.tls.clone();
            let origins = Arc::clone(&self.origins);
            let sessions = self.sessions.clone();
            let resolver = self.resolver.clone();
            let dns = Arc::clone(&dns);
            tokio::spawn(async move {
                let _permit = permit;
                // Do not log client input, destinations, or per-connection errors.
                let _ = timeout(
                    CONNECTION_LIFETIME,
                    handle_connection(client, tls, &origins, sessions.as_ref(), &resolver, &dns),
                )
                .await;
            });
        }
    }
}

fn allowed_authorities<'a>(
    allowed_origins: impl IntoIterator<Item = &'a Url>,
) -> Result<Arc<[(String, u16)]>, Error> {
    let origins = allowed_origins
        .into_iter()
        .map(|url| {
            let authority = Authority::from_url(url)?;
            Ok((authority.host.to_owned(), authority.port))
        })
        .collect::<Result<Vec<_>, Error>>()?;
    Ok(origins.into())
}

async fn handle_connection(
    socket: TcpStream,
    tls: TlsAcceptor,
    origins: &[(String, u16)],
    sessions: Option<&Sessions>,
    resolver: &Resolver,
    dns: &Arc<Semaphore>,
) -> io::Result<()> {
    let mut client = timeout(PHASE_TIMEOUT, tls.accept(socket)).await??;
    let mut header = [0; MAX_HEADER_BYTES];
    let request = match timeout(PHASE_TIMEOUT, read_header(&mut client, &mut header)).await {
        Ok(Ok(bytes)) => parse_connect(bytes),
        _ => Err(Rejection::BadRequest),
    };
    let Connect {
        authority,
        authorization,
    } = match request {
        Ok(connect) => connect,
        Err(rejection) => return reject(&mut client, rejection).await,
    };
    let Some(auth) = authorization else {
        if let Err(rejection) = authorize_legacy(authority, origins) {
            return reject(&mut client, rejection).await;
        }
        return tunnel(client, authority, AddressPolicy::Legacy, resolver, dns).await;
    };
    let Some(sessions) = sessions else {
        return reject(&mut client, Rejection::BadRequest).await;
    };
    let Some(session) = sessions.lookup(auth) else {
        return reject(&mut client, Rejection::Forbidden).await;
    };
    let Some((index, route)) = session.route(authority) else {
        return reject(&mut client, Rejection::Forbidden).await;
    };
    let policy = route
        .cidrs
        .as_deref()
        .map_or(AddressPolicy::Public, AddressPolicy::Private);
    tokio::select! {
        biased;
        () = session.ended() => Ok(()),
        result = async {
            if !session.observe(index, false) {
                return Ok(());
            }
            if let Some(intercept) = &route.intercept {
                timeout(PHASE_TIMEOUT, established(&mut client)).await??;
                intercept::serve(client, authority, intercept, policy, resolver, dns, || {
                    session.observe(index, true)
                }).await
            } else {
                tunnel(client, authority, policy, resolver, dns).await
            }
        } => result,
    }
}

async fn tunnel(
    mut client: impl AsyncRead + AsyncWrite + Unpin,
    authority: Authority<'_>,
    policy: AddressPolicy<'_>,
    resolver: &Resolver,
    dns: &Arc<Semaphore>,
) -> io::Result<()> {
    let Some(mut target) = timeout(CONNECT_TIMEOUT, resolver.connect(authority, policy, dns))
        .await
        .ok()
        .flatten()
    else {
        return reject(&mut client, Rejection::BadGateway).await;
    };

    timeout(PHASE_TIMEOUT, async {
        established(&mut client).await?;
        let hello = read_matching_client_hello(&mut client, authority.host).await?;
        target.write_all(&hello).await
    })
    .await??;

    let (client_reader, client_writer) = tokio::io::split(client);
    let (target_reader, target_writer) = target.split();
    tokio::try_join!(
        copy_capped(client_reader, target_writer),
        copy_capped(target_reader, client_writer),
    )?;
    Ok(())
}

async fn established(client: &mut (impl AsyncWrite + Unpin)) -> io::Result<()> {
    client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await?;
    client.flush().await
}

async fn read_header<'a>(
    stream: &mut (impl AsyncRead + Unpin),
    header: &'a mut [u8],
) -> io::Result<&'a [u8]> {
    let mut filled = 0usize;
    while filled < header.len() {
        let previous = filled;
        let n = stream.read(&mut header[filled..]).await?;
        if n == 0 {
            break;
        }
        filled += n;
        if let Some(end) = header[previous.saturating_sub(3)..filled]
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .map(|offset| previous.saturating_sub(3) + offset + 4)
        {
            // A CONNECT request has no body. The client must await the 2xx before TLS.
            if end == filled {
                return Ok(&header[..filled]);
            }
            break;
        }
    }
    Err(io::ErrorKind::InvalidData.into())
}

#[derive(Clone, Copy, Debug)]
struct Authority<'a> {
    host: &'a str,
    port: u16,
}

impl<'a> Authority<'a> {
    fn from_url(url: &'a Url) -> Result<Self, Error> {
        let host = url
            .host_str()
            .filter(|host| valid_hostname(host))
            .ok_or(Error::InvalidHostname)?;
        let port = url
            .port_or_known_default()
            .filter(|&port| port != 0)
            .ok_or(Error::InvalidPort)?;
        Ok(Self { host, port })
    }

    fn parse(input: &'a str) -> Option<Self> {
        let (host, port) = input.split_once(':')?;
        if !valid_hostname(host)
            || port.is_empty()
            || port.len() > 5
            || !port.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        let port = port.parse().ok()?;
        (port != 0).then_some(Self { host, port })
    }

    fn matches(self, host: &str, port: u16) -> bool {
        self.port == port && self.host.eq_ignore_ascii_case(host)
    }

    fn parse_host(input: &'a str) -> Option<Self> {
        if input.contains(':') {
            Self::parse(input)
        } else {
            valid_hostname(input).then_some(Self {
                host: input,
                port: 443,
            })
        }
    }

    fn header(self) -> HeaderValue {
        let value = if self.port == 443 {
            HeaderValue::from_str(self.host)
        } else {
            HeaderValue::try_from(format!("{}:{}", self.host, self.port))
        };
        value.expect("validated DNS authority is a valid header value")
    }
}

fn valid_hostname(host: &str) -> bool {
    let Some((_, suffix)) = host.rsplit_once('.') else {
        return false;
    };
    // DNS hostnames only, never legacy decimal, octal, or hex IPv4 notation.
    if suffix.bytes().all(|b| b.is_ascii_digit())
        || suffix
            .strip_prefix("0x")
            .or_else(|| suffix.strip_prefix("0X"))
            .is_some_and(|hex| hex.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return false;
    }
    host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

#[derive(Debug, Eq, PartialEq)]
enum Rejection {
    BadRequest,
    Forbidden,
    MethodNotAllowed,
    BadGateway,
}

struct Connect<'a> {
    authority: Authority<'a>,
    authorization: Option<&'a str>,
}

fn parse_connect(header: &[u8]) -> Result<Connect<'_>, Rejection> {
    let text = str::from_utf8(header).map_err(|_| Rejection::BadRequest)?;
    let text = text.strip_suffix("\r\n\r\n").ok_or(Rejection::BadRequest)?;
    let mut lines = text.split("\r\n");
    let mut parts = lines.next().ok_or(Rejection::BadRequest)?.split(' ');
    if parts.next() != Some("CONNECT") {
        return Err(Rejection::MethodNotAllowed);
    }
    let authority = parts
        .next()
        .and_then(Authority::parse)
        .ok_or(Rejection::BadRequest)?;
    let version = parts.next().ok_or(Rejection::BadRequest)?;
    if !matches!(version, "HTTP/1.0" | "HTTP/1.1") || parts.next().is_some() {
        return Err(Rejection::BadRequest);
    }

    let mut host_seen = false;
    let mut authorization = None;
    for line in lines {
        let (name, value) = line.split_once(':').ok_or(Rejection::BadRequest)?;
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
            || !value.bytes().all(|b| matches!(b, b'\t' | b' '..=b'~'))
            || ["content-length", "transfer-encoding", "upgrade"]
                .iter()
                .any(|&blocked| name.eq_ignore_ascii_case(blocked))
        {
            return Err(Rejection::BadRequest);
        }
        if name.eq_ignore_ascii_case("host") {
            let host =
                Authority::parse(value.trim_matches([' ', '\t'])).ok_or(Rejection::BadRequest)?;
            if host_seen || !authority.matches(host.host, host.port) {
                return Err(Rejection::BadRequest);
            }
            host_seen = true;
        }
        if name.eq_ignore_ascii_case("proxy-authorization")
            && authorization
                .replace(value.trim_matches([' ', '\t']))
                .is_some()
        {
            return Err(Rejection::BadRequest);
        }
    }
    if version == "HTTP/1.1" && !host_seen {
        return Err(Rejection::BadRequest);
    }
    Ok(Connect {
        authority,
        authorization,
    })
}

fn authorize_legacy(authority: Authority<'_>, origins: &[(String, u16)]) -> Result<(), Rejection> {
    if !origins
        .iter()
        .any(|(host, port)| authority.matches(host, *port))
    {
        return Err(Rejection::Forbidden);
    }
    Ok(())
}

async fn reject(stream: &mut (impl AsyncWrite + Unpin), rejection: Rejection) -> io::Result<()> {
    let status: &[u8] = match rejection {
        Rejection::BadRequest => b"HTTP/1.1 400 Bad Request\r\n",
        Rejection::Forbidden => b"HTTP/1.1 403 Forbidden\r\n",
        Rejection::MethodNotAllowed => b"HTTP/1.1 405 Method Not Allowed\r\nAllow: CONNECT\r\n",
        Rejection::BadGateway => b"HTTP/1.1 502 Bad Gateway\r\n",
    };
    timeout(PHASE_TIMEOUT, async {
        stream.write_all(status).await?;
        stream
            .write_all(b"Connection: close\r\nContent-Length: 0\r\n\r\n")
            .await?;
        stream.shutdown().await
    })
    .await?
}

async fn read_matching_client_hello(
    client: &mut (impl AsyncRead + Unpin),
    hostname: &str,
) -> io::Result<Vec<u8>> {
    let mut parser = Acceptor::default();
    let mut captured = Vec::new();
    let mut buf = [0; 4096];
    while captured.len() < MAX_CLIENT_HELLO_BYTES {
        let limit = buf.len().min(MAX_CLIENT_HELLO_BYTES - captured.len());
        let read = client.read(&mut buf[..limit]).await?;
        if read == 0 {
            break;
        }
        let mut input = &buf[..read];
        captured.extend_from_slice(input);
        while !input.is_empty() {
            if parser.read_tls(&mut input)? == 0 {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let accepted = parser
                .accept()
                .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
            if let Some(accepted) = accepted {
                if accepted
                    .client_hello()
                    .server_name()
                    .is_some_and(|name| name.eq_ignore_ascii_case(hostname))
                {
                    // Forward the original bytes; rustls only inspected the visible SNI.
                    return Ok(captured);
                }
                return Err(io::ErrorKind::PermissionDenied.into());
            }
        }
    }
    Err(io::ErrorKind::InvalidData.into())
}

async fn copy_capped(
    reader: impl AsyncRead + Unpin,
    mut writer: impl AsyncWrite + Unpin,
) -> io::Result<()> {
    let mut reader = reader.take(MAX_TUNNEL_BYTES_PER_DIRECTION);
    if tokio::io::copy(&mut reader, &mut writer).await? == MAX_TUNNEL_BYTES_PER_DIRECTION {
        return Err(io::Error::other("proxy tunnel byte limit reached"));
    }
    writer.shutdown().await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::address::destinations;

    fn authorize(header: &[u8], origins: &[(String, u16)]) -> Result<(), Rejection> {
        let request = parse_connect(header)?;
        if request.authorization.is_some() {
            return Err(Rejection::BadRequest);
        }
        authorize_legacy(request.authority, origins)
    }

    fn ipv4_destinations(
        addresses: impl IntoIterator<Item = SocketAddr>,
    ) -> Option<Vec<SocketAddr>> {
        destinations(addresses, AddressPolicy::Legacy)
    }

    #[test]
    fn accepts_only_a_dns_authority_with_an_explicit_port() {
        for input in [
            "allowed.example",
            "allowed.example:0",
            "allowed.example:+443",
            "allowed.example:65536",
            "allowed.example.:443",
            "allowed.example:443/path",
            "allowed.example:443?query",
            "https://allowed.example:443",
            "user@allowed.example:443",
            "a%2eexample:443",
            "allowed..example:443",
            "-allowed.example:443",
            "127.0.0.1:443",
            "127.1:443",
            "0x7f.0x1:443",
            "2130706433:443",
            "[2001:4860::1]:443",
        ] {
            assert!(Authority::parse(input).is_none(), "{input}");
        }
        assert!(
            Authority::parse("ALLOWED.example:8443")
                .expect("valid authority")
                .matches("allowed.example", 8443)
        );
    }

    #[test]
    fn rechecks_the_host_and_port_of_every_tunnel_including_redirects() {
        let allowed = [("allowed.example".into(), 443)];
        for (destination, expected) in [
            ("ALLOWED.example:443", Ok(())),
            ("allowed.example:8443", Err(Rejection::Forbidden)),
            ("other.example:443", Err(Rejection::Forbidden)),
            (
                "allowed.example.other.example:443",
                Err(Rejection::Forbidden),
            ),
        ] {
            let request = format!(
                "CONNECT {destination} HTTP/1.1\r\nHost: {destination}\r\nProxy-Connection: Keep-Alive\r\n\r\n"
            );
            assert_eq!(authorize(request.as_bytes(), &allowed), expected);
        }
    }

    #[test]
    fn rejects_http_forwarding_and_ambiguous_connect_requests() {
        let allowed = [("allowed.example".into(), 443)];
        for request in [
            b"GET https://allowed.example/ HTTP/1.1\r\n\r\n".as_slice(),
            b"GET /internal/status HTTP/1.1\r\n\r\n",
            b"POST https://allowed.example/ HTTP/1.1\r\n\r\n",
            b"CONNECT-UDP allowed.example:443 HTTP/1.1\r\n\r\n",
        ] {
            assert_eq!(
                authorize(request, &allowed).expect_err("only CONNECT is authorized"),
                Rejection::MethodNotAllowed
            );
        }
        for headers in [
            "Host: other.example:443\r\n",
            "Host: allowed.example:443\r\nHost: allowed.example:443\r\n",
            "Host: allowed.example:443\r\n Transfer-Encoding: chunked\r\n",
            "Host: allowed.example:443\r\nTransfer-Encoding: chunked\r\n",
            "Host: allowed.example:443\r\nContent-Length: 1\r\n",
            "Host: allowed.example:443\r\nProxy-Authorization: Basic unused\r\n",
        ] {
            let request = format!("CONNECT allowed.example:443 HTTP/1.1\r\n{headers}\r\n");
            assert_eq!(
                authorize(request.as_bytes(), &allowed).expect_err("ambiguous CONNECT policy"),
                Rejection::BadRequest
            );
        }
    }

    #[test]
    fn any_non_public_answer_blocks_the_entire_dns_result() {
        fn address(input: &str) -> SocketAddr {
            input.parse().expect("valid socket address")
        }
        let ipv4 = address("8.8.8.8:443");
        let ipv6 = address("[2606:4700::1111]:443");
        assert_eq!(ipv4_destinations([ipv6, ipv4]), Some(vec![ipv4]));
        assert!(ipv4_destinations([ipv6]).is_none());
        assert!(ipv4_destinations([]).is_none());
        for input in [
            "0.0.0.0:443",
            "10.0.0.1:443",
            "100.100.100.200:443",
            "127.0.0.1:443",
            "169.254.169.254:443",
            "172.16.0.1:443",
            "192.0.2.2:443",
            "192.168.0.1:443",
            "198.18.0.1:443",
            "224.1.1.1:443",
            "240.0.0.1:443",
            "255.255.255.255:443",
            "[::1]:443",
            "[::ffff:127.0.0.1]:443",
            "[64:ff9b::7f00:1]:443",
            "[2001:db8::1]:443",
            "[2002:7f00:1::1]:443",
            "[3fff::1]:443",
            "[fd00::1]:443",
            "[fe80::1]:443",
            "[ff02::1]:443",
        ] {
            assert!(
                ipv4_destinations([ipv4, address(input)]).is_none(),
                "mixed DNS answer included {input}"
            );
        }
    }

    #[tokio::test]
    async fn forwards_client_hello_only_for_matching_sni() {
        #[expect(deprecated, reason = "Explicitly select the workspace's ring provider")]
        let provider = rustls::crypto::ring::default_provider();
        let config = rustls::ClientConfig::builder_with_provider(provider.into())
            .with_safe_default_protocol_versions()
            .expect("TLS versions")
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
        let mut tls = rustls::ClientConnection::new(
            Arc::new(config),
            "allowed.example".try_into().expect("valid server name"),
        )
        .expect("TLS client");
        let mut hello = Vec::new();
        tls.write_tls(&mut hello).expect("generate ClientHello");
        assert_eq!(
            read_matching_client_hello(&mut hello.as_slice(), "ALLOWED.example")
                .await
                .expect("matching ClientHello"),
            hello
        );
        assert_eq!(
            read_matching_client_hello(&mut hello.as_slice(), "other.example")
                .await
                .expect_err("mismatched SNI")
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        assert!(
            read_matching_client_hello(
                &mut b"GET / HTTP/1.1\r\n\r\n".as_slice(),
                "allowed.example"
            )
            .await
            .is_err()
        );
    }
}

/// Policy probes for fixture and property tests; not available in production.
#[cfg(feature = "testing")]
pub mod testing {
    /// Check a path against the same segment-boundary policy used by interception.
    #[must_use]
    pub fn allows_path(prefix: &str, path: &str) -> bool {
        super::intercept::allows_path(prefix, path)
    }
}
