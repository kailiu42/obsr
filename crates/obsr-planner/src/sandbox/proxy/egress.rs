//! Bridge BitBake's HTTP CONNECT to the authenticated TLS session proxy.

use std::{
    fs, io,
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context as _, Result, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use rustls::{
    ClientConfig, RootCertStore,
    pki_types::{CertificateDer, ServerName, pem::PemObject},
};
use tokio::{
    io::{AsyncBufRead, AsyncBufReadExt as _, AsyncWriteExt as _, BufReader, copy_bidirectional},
    net::{TcpListener, TcpStream},
    task::JoinSet,
    time::timeout,
};
use tokio_rustls::{TlsConnector, client::TlsStream};

use super::super::{TransferClient, bounded_body};
use crate::transfer::{EGRESS_BOOTSTRAP_LIMIT, EgressBootstrap};

const READY: &str = "/obsr/sockets/egress-ready";
const PORT: u16 = 3128;
const CAPACITY: usize = 32;
const HEAD_LIMIT: usize = 8192;
const CLIENT_TIMEOUT: Duration = Duration::from_secs(5);
const PROXY_TIMEOUT: Duration = Duration::from_secs(20);

const BAD_REQUEST: &[u8] =
    b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
const FORBIDDEN: &[u8] =
    b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
const BAD_GATEWAY: &[u8] =
    b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
const ESTABLISHED: &[u8] = b"HTTP/1.1 200 Connection Established\r\n\r\n";

pub(super) struct Relay {
    listener: TcpListener,
    upstream: Arc<Upstream>,
}

struct Upstream {
    endpoint: SocketAddr,
    server_name: ServerName<'static>,
    tls: TlsConnector,
    authorization: String,
}

pub(super) fn remove_readiness() -> Result<()> {
    match fs::remove_file(READY) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).context("remove stale planner egress readiness marker"),
    }
}

impl Relay {
    pub(super) async fn bind(client: &TransferClient) -> Result<Self> {
        let response = client.get(&["v1", "egress"]).await?;
        ensure!(
            response.status() == reqwest::StatusCode::OK,
            "planner egress bootstrap rejected ({})",
            response.status()
        );
        let bootstrap: EgressBootstrap =
            serde_json::from_slice(&bounded_body(response, EGRESS_BOOTSTRAP_LIMIT).await?)
                .map_err(|_| anyhow::anyhow!("invalid planner egress bootstrap"))?;
        let upstream = Arc::new(Upstream::new(bootstrap)?);
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, PORT))
            .await
            .context("bind planner CONNECT relay")?;
        fs::File::create(READY).context("publish planner egress readiness marker")?;
        Ok(Self { listener, upstream })
    }

    pub(super) async fn run(self) -> Result<()> {
        let mut connections = JoinSet::new();
        loop {
            tokio::select! {
                biased;
                Some(done) = connections.join_next(), if !connections.is_empty() => {
                    done.context("join planner CONNECT relay")?;
                }
                accepted = self.listener.accept(), if connections.len() < CAPACITY => {
                    let (client, _) = accepted.context("accept planner CONNECT relay")?;
                    let upstream = self.upstream.clone();
                    connections.spawn(async move { let _ = tunnel(client, &upstream).await; });
                }
            }
        }
    }
}

impl Upstream {
    fn new(bootstrap: EgressBootstrap) -> Result<Self> {
        ensure!(
            bootstrap.endpoint.port() != 0 && !bootstrap.endpoint.ip().is_unspecified(),
            "invalid planner egress endpoint"
        );
        ensure!(
            bootstrap.token.len() == 64
                && bootstrap
                    .token
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "invalid planner egress session token"
        );
        let server_name = ServerName::try_from(bootstrap.server_name)
            .context("invalid planner egress certificate name")?;
        ensure!(
            matches!(server_name, ServerName::DnsName(_)),
            "planner egress certificate name must be a hostname"
        );
        let mut roots = RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(bootstrap.ca_pem.as_bytes()) {
            roots.add(cert.context("read planner egress proxy CA")?)?;
        }
        ensure!(!roots.is_empty(), "missing planner egress proxy CA");
        #[expect(deprecated, reason = "Explicitly select the workspace's ring provider")]
        let provider = rustls::crypto::ring::default_provider();
        let mut tls = ClientConfig::builder_with_provider(provider.into())
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls.alpn_protocols.push(b"http/1.1".to_vec());
        Ok(Self {
            endpoint: bootstrap.endpoint,
            server_name,
            tls: Arc::new(tls).into(),
            authorization: STANDARD.encode(format!("obsr:{}", bootstrap.token)),
        })
    }

    async fn connect(&self, authority: &str) -> io::Result<BufReader<TlsStream<TcpStream>>> {
        let tcp = TcpStream::connect(self.endpoint).await?;
        let tls = self.tls.connect(self.server_name.clone(), tcp).await?;
        let mut remote = BufReader::new(tls);
        // Forward only the parsed authority. BitBake's headers never cross the
        // proxy hop; the upstream verifies the exact origin and permitted port.
        let connect = format!(
            "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Authorization: Basic {}\r\n\r\n",
            self.authorization,
        );
        remote.write_all(connect.as_bytes()).await?;
        remote.flush().await?;
        let mut head = [0; HEAD_LIMIT];
        let response = read_head(&mut remote, &mut head).await?;
        let status = response
            .split("\r\n")
            .next()
            .and_then(|line| line.strip_prefix("HTTP/1.1 "))
            .and_then(|line| line.split_once(' '))
            .map(|(status, _)| status);
        match status {
            Some("200") => Ok(remote),
            Some("403") => Err(io::ErrorKind::PermissionDenied.into()),
            _ => Err(io::ErrorKind::ConnectionRefused.into()),
        }
    }
}

async fn tunnel(client: TcpStream, upstream: &Upstream) -> io::Result<()> {
    let mut client = BufReader::new(client);
    let mut head = [0; HEAD_LIMIT];
    let Ok(Ok(request)) = timeout(CLIENT_TIMEOUT, read_head(&mut client, &mut head)).await else {
        return client.write_all(BAD_REQUEST).await;
    };
    let Some(authority) = connect_target(request) else {
        return client.write_all(BAD_REQUEST).await;
    };
    let mut remote = match timeout(PROXY_TIMEOUT, upstream.connect(authority)).await {
        Ok(Ok(remote)) => remote,
        Ok(Err(error)) if error.kind() == io::ErrorKind::PermissionDenied => {
            return client.write_all(FORBIDDEN).await;
        }
        _ => return client.write_all(BAD_GATEWAY).await,
    };
    client.write_all(ESTABLISHED).await?;
    copy_bidirectional(&mut client, &mut remote).await?;
    Ok(())
}

async fn read_head<'a>(
    stream: &mut (impl AsyncBufRead + Unpin),
    head: &'a mut [u8; HEAD_LIMIT],
) -> io::Result<&'a str> {
    let mut size = 0;
    loop {
        let available = stream.fill_buf().await?;
        if available.is_empty() {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        for (offset, &byte) in available.iter().enumerate() {
            let slot = head.get_mut(size).ok_or(io::ErrorKind::InvalidData)?;
            *slot = byte;
            size += 1;
            if head[..size].ends_with(b"\r\n\r\n") {
                stream.consume(offset + 1);
                return std::str::from_utf8(&head[..size]).map_err(io::Error::other);
            }
        }
        let consumed = available.len();
        stream.consume(consumed);
    }
}

fn connect_target(request: &str) -> Option<&str> {
    let mut lines = request.strip_suffix("\r\n\r\n")?.split("\r\n");
    let mut parts = lines.next()?.split(' ');
    if parts.next()? != "CONNECT" {
        return None;
    }
    let authority = parts.next()?;
    let (host, port) = authority.split_once(':')?;
    if !valid_dns_name(host)
        || port.len() > 5
        || !port.bytes().all(|b| b.is_ascii_digit())
        || port.parse::<u16>().ok()? == 0
    {
        return None;
    }
    let version = parts.next()?;
    if !matches!(version, "HTTP/1.0" | "HTTP/1.1") || parts.next().is_some() {
        return None;
    }
    let mut host_seen = false;
    for line in lines {
        let (name, value) = line.split_once(':')?;
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
            || !value.bytes().all(|b| matches!(b, b'\t' | b' '..=b'~'))
            || ["content-length", "transfer-encoding", "upgrade"]
                .iter()
                .any(|blocked| name.eq_ignore_ascii_case(blocked))
        {
            return None;
        }
        if name.eq_ignore_ascii_case("host") {
            if host_seen
                || !value
                    .trim_matches([' ', '\t'])
                    .eq_ignore_ascii_case(authority)
            {
                return None;
            }
            host_seen = true;
        }
    }
    (version == "HTTP/1.0" || host_seen).then_some(authority)
}

fn valid_dns_name(host: &str) -> bool {
    let Some((_, suffix)) = host.rsplit_once('.') else {
        return false;
    };
    host.len() <= 253
        && !suffix.bytes().all(|b| b.is_ascii_digit())
        && !suffix
            .get(..2)
            .filter(|prefix| prefix.eq_ignore_ascii_case("0x"))
            .is_some_and(|_| suffix[2..].bytes().all(|b| b.is_ascii_hexdigit()))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_connect_authority_but_rejects_non_connect_or_ambiguous_targets() {
        for request in [
            "GET http://example.test/ HTTP/1.1\r\nHost: example.test\r\n\r\n",
            "CONNECT https://example.test:443 HTTP/1.0\r\n\r\n",
            "CONNECT 127.0.0.1:443 HTTP/1.0\r\n\r\n",
            "CONNECT [::1]:443 HTTP/1.0\r\n\r\n",
            "CONNECT example.test HTTP/1.0\r\n\r\n",
            "CONNECT example.test:0 HTTP/1.0\r\n\r\n",
            "CONNECT example.test:443 HTTP/1.1\r\n\r\n",
            "CONNECT example.test:443 HTTP/1.1\r\nHost: other.test:443\r\n\r\n",
            "CONNECT example.test:443 HTTP/1.0\r\nContent-Length: 0\r\n\r\n",
            "CONNECT example.test:443 HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n",
        ] {
            assert_eq!(connect_target(request), None, "{request:?}");
        }
        assert_eq!(
            connect_target("CONNECT example.test:443 HTTP/1.1\r\nHost: Example.Test:443\r\n\r\n"),
            Some("example.test:443")
        );
        assert_eq!(
            connect_target("CONNECT mirror.example:8443 HTTP/1.0\r\n\r\n"),
            Some("mirror.example:8443")
        );
    }

    #[tokio::test]
    async fn relay_header_reader_leaves_coalesced_tunnel_bytes_untouched() -> Result<()> {
        let raw = b"HTTP/1.1 200 Connection Established\r\n\r\n\x16\x03\x01";
        let mut stream = BufReader::with_capacity(7, raw.as_slice());
        let mut head = [0; HEAD_LIMIT];
        assert_eq!(
            read_head(&mut stream, &mut head).await?,
            "HTTP/1.1 200 Connection Established\r\n\r\n"
        );
        let mut rest = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut stream, &mut rest).await?;
        assert_eq!(rest, b"\x16\x03\x01");
        Ok(())
    }
}
