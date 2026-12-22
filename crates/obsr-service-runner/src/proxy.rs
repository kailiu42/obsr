use std::{
    io,
    net::{IpAddr, SocketAddr, ToSocketAddrs},
    str,
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use obsr_config::sections::SourceServiceEgress;
use rustls::server::Acceptor;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::Semaphore,
    time::timeout,
};
use tokio_rustls::TlsAcceptor;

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

pub(crate) struct Proxy {
    listener: TcpListener,
    tls: TlsAcceptor,
    origins: Arc<[(String, u16)]>,
}

impl Proxy {
    pub(crate) async fn bind(
        bind: SocketAddr,
        tls: TlsAcceptor,
        egress: &SourceServiceEgress,
    ) -> Result<Self> {
        let origins = allowed_authorities(egress)?;
        let listener = TcpListener::bind(bind)
            .await
            .context("binding HTTPS egress proxy")?;
        Ok(Self {
            listener,
            tls,
            origins,
        })
    }

    pub(crate) async fn serve(self) -> Result<()> {
        let connections = Arc::new(Semaphore::new(MAX_CONNECTIONS));
        let dns = Arc::new(Semaphore::new(MAX_DNS_LOOKUPS));

        loop {
            let client = match self.listener.accept().await {
                Ok((client, _)) => client,
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::ConnectionAborted | io::ErrorKind::ConnectionReset
                    ) =>
                {
                    continue;
                }
                Err(err) => return Err(err).context("accepting HTTPS egress proxy connection"),
            };
            let Ok(permit) = Arc::clone(&connections).try_acquire_owned() else {
                continue;
            };
            let tls = self.tls.clone();
            let origins = Arc::clone(&self.origins);
            let dns = Arc::clone(&dns);
            tokio::spawn(async move {
                let _permit = permit;
                // Do not log client input, destinations, or per-connection errors.
                let _ = timeout(CONNECTION_LIFETIME, session(client, tls, &origins, &dns)).await;
            });
        }
    }
}

fn allowed_authorities(egress: &SourceServiceEgress) -> Result<Arc<[(String, u16)]>> {
    let origins = egress
        .allowed_origins()
        .map(|url| {
            let host = url
                .host_str()
                .filter(|host| valid_hostname(host))
                .context("egress allowlist requires an exact DNS hostname")?;
            let port = url
                .port_or_known_default()
                .filter(|&port| port != 0)
                .context("egress allowlist requires a valid port")?;
            Ok((host.to_owned(), port))
        })
        .collect::<Result<Vec<_>>>()?;
    ensure!(!origins.is_empty(), "egress allowlist cannot be empty");
    Ok(origins.into())
}

async fn session(
    socket: TcpStream,
    tls: TlsAcceptor,
    origins: &[(String, u16)],
    dns: &Arc<Semaphore>,
) -> io::Result<()> {
    let mut client = timeout(PHASE_TIMEOUT, tls.accept(socket)).await??;
    let mut header = [0; MAX_HEADER_BYTES];
    let request = match timeout(PHASE_TIMEOUT, read_header(&mut client, &mut header)).await {
        Ok(Ok(bytes)) => authorize(bytes, origins),
        _ => Err(Rejection::BadRequest),
    };
    let authority = match request {
        Ok(authority) => authority,
        Err(rejection) => return reject(&mut client, rejection).await,
    };
    let Some(mut target) = timeout(CONNECT_TIMEOUT, connect(authority, dns))
        .await
        .ok()
        .flatten()
    else {
        return reject(&mut client, Rejection::BadGateway).await;
    };

    timeout(PHASE_TIMEOUT, async {
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        client.flush().await?;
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

fn authorize<'a>(header: &'a [u8], origins: &[(String, u16)]) -> Result<Authority<'a>, Rejection> {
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
    for line in lines {
        let (name, value) = line.split_once(':').ok_or(Rejection::BadRequest)?;
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
            || !value.bytes().all(|b| matches!(b, b'\t' | b' '..=b'~'))
            || [
                "content-length",
                "transfer-encoding",
                "upgrade",
                "proxy-authorization",
            ]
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
    }
    if version == "HTTP/1.1" && !host_seen {
        return Err(Rejection::BadRequest);
    }
    if !origins
        .iter()
        .any(|(host, port)| authority.matches(host, *port))
    {
        return Err(Rejection::Forbidden);
    }
    Ok(authority)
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

async fn connect(authority: Authority<'_>, dns: &Arc<Semaphore>) -> Option<TcpStream> {
    let permit = Arc::clone(dns).try_acquire_owned().ok()?;
    // No DNS search suffixes. The semaphore permit stays with the blocking resolver even
    // if the client disconnects or the async deadline expires before it returns.
    let host = format!("{}.", authority.host);
    let port = authority.port;
    let addresses = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        ipv4_destinations((host.as_str(), port).to_socket_addrs().ok()?)
    })
    .await
    .ok()??;
    for address in addresses {
        // Do not resolve again: the connect target is an exact checked socket address.
        if let Ok(Ok(stream)) = timeout(ADDRESS_TIMEOUT, TcpStream::connect(address)).await {
            return Some(stream);
        }
    }
    None
}

fn ipv4_destinations(addresses: impl IntoIterator<Item = SocketAddr>) -> Option<Vec<SocketAddr>> {
    let mut candidates = Vec::new();
    for (index, address) in addresses.into_iter().enumerate() {
        if index == MAX_DNS_ANSWERS || !public_ip(address.ip()) {
            return None;
        }
        // curl's -4 cannot direct the DNS lookup inside an HTTPS proxy. Use IPv4
        // upstream for all Jobs to honor it; nevertheless check the entire DNS answer set.
        if address.is_ipv4() && !candidates.contains(&address) {
            candidates.push(address);
        }
    }
    (!candidates.is_empty()).then_some(candidates)
}

fn public_ip(ip: IpAddr) -> bool {
    // IANA special-purpose registries; also exclude multicast/reserved space and
    // translation/transition prefixes rather than treating them as public unicast.
    match ip {
        IpAddr::V4(ip) => !matches!(
            ip.octets(),
            [0 | 10 | 127 | 224..=255, ..]
                | [100, 64..=127, ..]
                | [169, 254, ..]
                | [172, 16..=31, ..]
                | [192, 0, 0 | 2, _]
                | [192, 88, 99, _]
                | [192, 168, ..]
                | [198, 18 | 19, ..]
                | [198, 51, 100, _]
                | [203, 0, 113, _]
        ),
        IpAddr::V6(ip) => {
            let segments = ip.segments();
            matches!(segments[0], 0x2000..=0x3fff)
                && !matches!(
                    segments,
                    [0x2001, 0x0000..=0x01ff | 0x0db8, ..]
                        | [0x2002, ..]
                        | [0x3fff, 0x0000..=0x0fff, ..]
                )
        }
    }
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
            assert_eq!(
                authorize(request.as_bytes(), &allowed).map(|_| ()),
                expected
            );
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

    #[tokio::test]
    async fn status_is_exposed_only_on_the_proxy_management_listener() -> Result<()> {
        #[expect(deprecated, reason = "Explicitly select the workspace's ring provider")]
        let provider = rustls::crypto::ring::default_provider();
        // The traffic assertion sends plain HTTP, so a certificate is never selected.
        let tls = rustls::ServerConfig::builder_with_provider(provider.into())
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(rustls::server::ResolvesServerCertUsingSni::new()));
        let policy = serde_json::from_str(
            r#"{"proxy_url":"https://proxy.example:8444","allowed_origins":["https://allowed.example"]}"#,
        )?;
        let proxy = Proxy::bind("127.0.0.1:0".parse()?, Arc::new(tls).into(), &policy).await?;
        let traffic = proxy.listener.local_addr()?;
        let status_listener = TcpListener::bind("127.0.0.1:0").await?;
        let admin = status_listener.local_addr()?;
        let mut servers = tokio::task::JoinSet::new();
        servers.spawn(crate::serve_proxy_with_status(proxy, status_listener));
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(2))
            .build()?;
        let status = client
            .get(format!("http://{admin}/internal/status"))
            .send()
            .await?;
        assert_eq!(status.status(), reqwest::StatusCode::OK);
        let report: serde_json::Value = serde_json::from_slice(&status.bytes().await?)?;
        assert_eq!(report["name"], "service-runner-proxy");
        assert_eq!(report["status"], "healthy");
        for path in ["/livez", "/readyz", "/metrics"] {
            let response = client.get(format!("http://{admin}{path}")).send().await?;
            assert_eq!(response.status(), reqwest::StatusCode::NOT_FOUND, "{path}");
        }
        let error = client
            .get(format!("http://{traffic}/internal/status"))
            .send()
            .await
            .expect_err("plain HTTP must not be served on the TLS proxy port");
        assert!(!error.is_timeout(), "proxy must promptly reject plain HTTP");
        Ok(())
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
