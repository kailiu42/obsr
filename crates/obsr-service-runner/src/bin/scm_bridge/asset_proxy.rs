use std::io;
use std::net::{Ipv4Addr, SocketAddr, TcpListener as StdListener};
use std::sync::Arc;
use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader, copy_bidirectional};
use tokio::net::{TcpListener, TcpStream};
use tokio::runtime::Runtime;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use url::{Host, Url};

const MAX_HEAD: usize = 8192;
const MAX_CONNECTIONS: usize = 32;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const NO_TUNNEL: &[u8] = b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n";
const TUNNEL: &[u8] = b"HTTP/1.1 200 Connection Established\r\n\r\n";

/// Leap's Perl LWP can CONNECT through HTTP but not HTTPS proxies. The adapter
/// wraps only the CONNECT hop in TLS; the session proxy remains the sole network
/// policy and authentication point, and LWP verifies the intercepted origin.
pub(super) struct Proxy {
    addr: SocketAddr,
    task: JoinHandle<()>,
    _runtime: Runtime,
}

impl Proxy {
    pub(super) fn new(endpoint: &str, ca: &str, token: &str) -> io::Result<Self> {
        let proxy = Url::parse(endpoint).map_err(io::Error::other)?;
        let host = match proxy.host().ok_or(io::ErrorKind::InvalidInput)? {
            Host::Domain(host) => host.to_owned(),
            Host::Ipv4(host) => host.to_string(),
            Host::Ipv6(host) => host.to_string(),
        };
        let port = proxy
            .port_or_known_default()
            .ok_or(io::ErrorKind::InvalidInput)?;
        let server_name = ServerName::try_from(host.clone()).map_err(io::Error::other)?;
        let mut roots = RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(ca.as_bytes()) {
            roots
                .add(cert.map_err(io::Error::other)?)
                .map_err(io::Error::other)?;
        }
        if roots.is_empty() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        #[expect(deprecated, reason = "Explicitly select the workspace ring provider")]
        let provider = rustls::crypto::ring::default_provider();
        let mut tls = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .map_err(io::Error::other)?
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls.alpn_protocols.push(b"http/1.1".to_vec());
        let upstream = Arc::new(Upstream {
            host,
            port,
            server_name,
            tls: TlsConnector::from(Arc::new(tls)),
            authorization: STANDARD.encode(format!("obsr:{token}")),
        });
        let listener = StdListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        listener.set_nonblocking(true)?;
        let addr = listener.local_addr()?;
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()?;
        let listener = {
            let _entered = runtime.enter();
            TcpListener::from_std(listener)?
        };
        let task = runtime.spawn(serve(listener, upstream));
        Ok(Self {
            addr,
            task,
            _runtime: runtime,
        })
    }

    pub(super) fn url(&self) -> String {
        format!("http://{}", self.addr)
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct Upstream {
    host: String,
    port: u16,
    server_name: ServerName<'static>,
    tls: TlsConnector,
    authorization: String,
}

async fn serve(listener: TcpListener, upstream: Arc<Upstream>) {
    let mut connections = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            _ = connections.join_next(), if !connections.is_empty() => {}
            accepted = listener.accept(), if connections.len() < MAX_CONNECTIONS => {
                let Ok((client, _)) = accepted else { break };
                let upstream = Arc::clone(&upstream);
                connections.spawn(async move { tunnel(client, &upstream).await });
            }
        }
    }
}

async fn tunnel(client: TcpStream, upstream: &Upstream) -> io::Result<()> {
    let mut client = BufReader::new(client);
    let mut remote = match timeout(HANDSHAKE_TIMEOUT, handshake(&mut client, upstream)).await {
        Ok(Ok(remote)) => remote,
        _ => {
            client.write_all(NO_TUNNEL).await?;
            return Ok(());
        }
    };
    client.write_all(TUNNEL).await?;
    copy_bidirectional(&mut client, &mut remote).await?;
    Ok(())
}

async fn handshake(
    client: &mut BufReader<TcpStream>,
    upstream: &Upstream,
) -> io::Result<BufReader<tokio_rustls::client::TlsStream<TcpStream>>> {
    let authority = connect_target(&read_head(client).await?)?.to_owned();
    let tcp = TcpStream::connect((upstream.host.as_str(), upstream.port)).await?;
    let mut remote = BufReader::new(
        upstream
            .tls
            .connect(upstream.server_name.clone(), tcp)
            .await?,
    );
    let connect = format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Authorization: Basic {}\r\n\r\n",
        upstream.authorization,
    );
    remote.write_all(connect.as_bytes()).await?;
    let head = read_head(&mut remote).await?;
    if !matches!(head.split_ascii_whitespace().nth(1), Some("200")) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(remote)
}

async fn read_head(reader: &mut (impl AsyncBufRead + Unpin)) -> io::Result<String> {
    let mut head = Vec::with_capacity(512);
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        let mut consumed = 0;
        for &byte in available {
            if head.len() == MAX_HEAD {
                return Err(io::ErrorKind::InvalidData.into());
            }
            head.push(byte);
            consumed += 1;
            if head.ends_with(b"\r\n\r\n") {
                reader.consume(consumed);
                return String::from_utf8(head).map_err(io::Error::other);
            }
        }
        reader.consume(consumed);
    }
}

pub(super) fn connect_target(head: &str) -> io::Result<&str> {
    let line = head
        .split("\r\n")
        .next()
        .ok_or(io::ErrorKind::InvalidData)?;
    let mut fields = line.split(' ');
    if fields.next() != Some("CONNECT") {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let authority = fields.next().ok_or(io::ErrorKind::InvalidData)?;
    if !matches!(fields.next(), Some("HTTP/1.0" | "HTTP/1.1")) || fields.next().is_some() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let (host, port) = authority
        .rsplit_once(':')
        .ok_or(io::ErrorKind::InvalidData)?;
    if host.is_empty()
        || !host
            .bytes()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, b'.' | b'-' | b'[' | b']' | b':'))
        || !port.bytes().all(|ch| ch.is_ascii_digit())
        || port.parse::<u16>().ok().is_none_or(|port| port == 0)
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(authority)
}
