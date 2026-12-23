//! One-shot, direction-scoped archive exchange with the trusted job containers.

use std::{
    collections::HashMap,
    future::Future,
    io,
    net::SocketAddr,
    path::{Path, PathBuf},
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, ready},
    time::Duration,
};

use anyhow::{Context as _, Result, anyhow, ensure};
use axum::{
    Router,
    body::Body,
    extract::State,
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{MethodFilter, on, put},
};
use futures_util::{StreamExt, TryStreamExt};
use obsr_storage_client::v1::services::ServiceFailure;
use reqwest::redirect::Policy;
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpListener, TcpStream},
    sync::{OwnedSemaphorePermit, Semaphore},
    task::{JoinHandle, JoinSet},
    time::{self, Sleep},
};
use tokio_rustls::{TlsAcceptor, server::TlsStream};
use tokio_util::{
    io::{ReaderStream, StreamReader, SyncIoBridge},
    sync::CancellationToken,
};
use uuid::Uuid;

use crate::archive::{self, ArchiveError, ArchiveLimits};

const IO_BUFFER: usize = 64 * 1024;
const CONNECTION_LIMIT: usize = 24;
const MAX_CONNECTION_TIME: Duration = Duration::from_secs(305);
const INPUT: &str = "/v1/input";
const OUTPUT: &str = "/v1/output";

#[derive(Clone, Default)]
pub(crate) struct Transfers(Arc<Mutex<HashMap<[u8; 32], Ticket>>>);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Direction {
    Input,
    Output,
}

struct Ticket {
    direction: Direction,
    exchange: Arc<Exchange>,
}

pub(crate) struct StepTransfer {
    transfers: Transfers,
    exchange: Arc<Exchange>,
    input: String,
    output: String,
}

struct Exchange {
    _workspace: Arc<TempDir>,
    input_path: PathBuf,
    output_path: PathBuf,
    input_limits: ArchiveLimits,
    output_limits: ArchiveLimits,
    done: AtomicBool,
    failure: Mutex<Option<ServiceFailure>>,
    cancel: CancellationToken,
}

impl Transfers {
    pub(crate) fn step(
        &self,
        workspace: Arc<TempDir>,
        input_limits: ArchiveLimits,
        output_limits: ArchiveLimits,
        attempt: &CancellationToken,
    ) -> Result<StepTransfer> {
        let input = Uuid::new_v4().simple().to_string();
        let output = Uuid::new_v4().simple().to_string();
        let output_path = workspace.path().join("output");
        std::fs::create_dir(&output_path)?;
        let exchange = Arc::new(Exchange {
            input_path: workspace.path().join("tree"),
            output_path,
            _workspace: workspace,
            input_limits,
            output_limits,
            done: AtomicBool::new(false),
            failure: Mutex::new(None),
            cancel: attempt.child_token(),
        });
        let input_key = key(&input);
        let output_key = key(&output);
        let mut active = self.0.lock().expect("transfer registry lock poisoned");
        ensure!(
            input_key != output_key
                && !active.contains_key(&input_key)
                && !active.contains_key(&output_key),
            "transfer credential collision"
        );
        for (key, direction) in [
            (input_key, Direction::Input),
            (output_key, Direction::Output),
        ] {
            active.insert(
                key,
                Ticket {
                    direction,
                    exchange: exchange.clone(),
                },
            );
        }
        Ok(StepTransfer {
            transfers: self.clone(),
            exchange,
            input,
            output,
        })
    }

    pub(crate) async fn serve(
        self,
        tcp: TcpListener,
        acceptor: TlsAcceptor,
        stop: CancellationToken,
    ) -> Result<()> {
        axum::serve(
            Https::new(tcp, acceptor),
            Router::new()
                .route(INPUT, on(MethodFilter::GET, get_input))
                .route(OUTPUT, put(put_output))
                .with_state(self),
        )
        .with_graceful_shutdown(stop.cancelled_owned())
        .await?;
        Ok(())
    }
}

impl StepTransfer {
    pub(crate) fn input_ticket(&self) -> &str {
        &self.input
    }

    pub(crate) fn output_ticket(&self) -> &str {
        &self.output
    }

    pub(crate) fn revoke(&self) {
        self.exchange.cancel.cancel();
        let mut active = self
            .transfers
            .0
            .lock()
            .expect("transfer registry lock poisoned");
        for secret in [&self.input, &self.output] {
            let key = key(secret);
            // A consumed key is absent; don't affect a different exchange even if
            // it generated the same credential after the first was consumed.
            if active
                .get(&key)
                .is_some_and(|ticket| Arc::ptr_eq(&ticket.exchange, &self.exchange))
            {
                active.remove(&key);
            }
        }
    }

    pub(crate) fn output_path(&self) -> &Path {
        &self.exchange.output_path
    }

    pub(crate) fn failure(&self) -> Option<ServiceFailure> {
        *self
            .exchange
            .failure
            .lock()
            .expect("transfer failure lock poisoned")
    }

    pub(crate) fn complete(&self) -> bool {
        self.exchange.done.load(Ordering::Acquire)
    }
}

impl Drop for StepTransfer {
    fn drop(&mut self) {
        self.revoke();
    }
}

fn key(ticket: &str) -> [u8; 32] {
    Sha256::digest(ticket).into()
}

fn authorize(
    transfers: &Transfers,
    headers: &HeaderMap,
    direction: Direction,
) -> Option<Arc<Exchange>> {
    let ticket = headers
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")?;
    if ticket.len() != 32 {
        return None;
    }
    let key = key(ticket);
    let mut active = transfers.0.lock().expect("transfer registry lock poisoned");
    let reserved = active.get(&key)?;
    if reserved.direction != direction || reserved.exchange.cancel.is_cancelled() {
        return None;
    }
    active.remove(&key).map(|ticket| ticket.exchange)
}

async fn get_input(State(transfers): State<Transfers>, headers: HeaderMap) -> Response {
    let Some(exchange) = authorize(&transfers, &headers, Direction::Input) else {
        return StatusCode::FORBIDDEN.into_response();
    };
    let (reader, pack) = packing(exchange.input_path.clone(), exchange.input_limits);
    let body = futures_util::stream::try_unfold(
        (ReaderStream::new(reader), pack, exchange),
        |(mut reader, pack, exchange)| async move {
            let bytes = tokio::select! {
                biased;
                () = exchange.cancel.cancelled() => return Err(io::Error::other("input transfer interrupted")),
                bytes = reader.next() => bytes,
            };
            if let Some(bytes) = bytes {
                return bytes.map(|bytes| Some((bytes, (reader, pack, exchange))));
            }
            match pack.await {
                Ok(Ok(())) => Ok(None),
                result => {
                    if let Ok(Err(error)) = result {
                        exchange.fail(archive_failure(&error));
                    }
                    Err(io::Error::other("input transfer interrupted"))
                }
            }
        },
    );
    (
        [(header::CONTENT_TYPE, "application/octet-stream")],
        Body::from_stream(body),
    )
        .into_response()
}

async fn put_output(
    State(transfers): State<Transfers>,
    headers: HeaderMap,
    body: Body,
) -> StatusCode {
    let Some(exchange) = authorize(&transfers, &headers, Direction::Output) else {
        return StatusCode::FORBIDDEN;
    };
    let result = unpacking(
        body.into_data_stream()
            .map_err(io::Error::other)
            .take_until(exchange.cancel.clone().cancelled_owned()),
        exchange.output_path.clone(),
        exchange.output_limits,
        None,
    )
    .await;
    if exchange.cancel.is_cancelled() {
        return StatusCode::FORBIDDEN;
    }
    match result {
        Ok(Ok(())) => {
            exchange.done.store(true, Ordering::Release);
            StatusCode::NO_CONTENT
        }
        Ok(Err(error)) => {
            let failure = archive_failure(&error);
            exchange.fail(failure);
            match failure {
                ServiceFailure::Limit => StatusCode::PAYLOAD_TOO_LARGE,
                ServiceFailure::Infrastructure => StatusCode::SERVICE_UNAVAILABLE,
                _ => StatusCode::UNPROCESSABLE_ENTITY,
            }
        }
        Err(_) => {
            exchange.fail(ServiceFailure::Infrastructure);
            StatusCode::SERVICE_UNAVAILABLE
        }
    }
}

impl Exchange {
    fn fail(&self, failure: ServiceFailure) {
        self.failure
            .lock()
            .expect("transfer failure lock poisoned")
            .replace(failure);
    }
}

pub(crate) fn archive_failure(error: &ArchiveError) -> ServiceFailure {
    match error {
        ArchiveError::Limit(_) => ServiceFailure::Limit,
        ArchiveError::Invalid(_) => ServiceFailure::Verification,
        ArchiveError::Io(error) if error.kind() == io::ErrorKind::StorageFull => {
            ServiceFailure::Limit
        }
        ArchiveError::Io(_) => ServiceFailure::Infrastructure,
    }
}

fn packing(
    from: PathBuf,
    limits: ArchiveLimits,
) -> (
    tokio::io::DuplexStream,
    JoinHandle<Result<(), ArchiveError>>,
) {
    let (receive, send) = tokio::io::duplex(IO_BUFFER);
    let writer = SyncIoBridge::new(send);
    let task = tokio::task::spawn_blocking(move || archive::pack(&from, writer, limits));
    (receive, task)
}

pub(crate) async fn unpacking(
    stream: impl futures_util::Stream<Item = io::Result<bytes::Bytes>> + Send + 'static,
    into: PathBuf,
    limits: ArchiveLimits,
    work: Option<PathBuf>,
) -> Result<Result<(), ArchiveError>, tokio::task::JoinError> {
    let reader = SyncIoBridge::new(StreamReader::new(Box::pin(stream)));
    tokio::task::spawn_blocking(move || {
        archive::extract(reader, &into, limits)?;
        if let Some(work) = work {
            for entry in std::fs::read_dir(&into).map_err(ArchiveError::Io)? {
                let entry = entry.map_err(ArchiveError::Io)?;
                if entry.file_name() == ".old" {
                    continue;
                }
                let mut source = archive::regular_file(&entry.path())?;
                let mut dest = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(work.join(entry.file_name()))
                    .map_err(ArchiveError::Io)?;
                io::copy(&mut source, &mut dest).map_err(ArchiveError::Io)?;
                let modified = source
                    .metadata()
                    .and_then(|metadata| metadata.modified())
                    .map_err(ArchiveError::Io)?;
                dest.set_times(std::fs::FileTimes::new().set_modified(modified))
                    .map_err(ArchiveError::Io)?;
            }
        }
        Ok(())
    })
    .await
}

pub(crate) async fn receive() -> Result<()> {
    let config = ContainerTransfer::load()?;
    let response = config
        .client
        .get(config.url.join(INPUT)?)
        .bearer_auth(&config.ticket)
        .send()
        .await
        .map_err(|_| anyhow!("request input archive"))?;
    ensure!(
        response.status() == StatusCode::OK,
        "input transfer rejected"
    );
    let path = PathBuf::from("/input");
    let work = std::env::var_os("OBSR_WORK_COPY").map(PathBuf::from);
    ensure!(
        work.as_deref()
            .is_none_or(|path| path == Path::new("/work")),
        "invalid work directory"
    );
    unpacking(
        response.bytes_stream().map_err(io::Error::other),
        path.clone(),
        config.limits(true),
        work,
    )
    .await??;
    let old = path.join(".old");
    if !old.is_dir() {
        tokio::fs::create_dir(old).await?;
    }
    Ok(())
}

pub(crate) async fn send() -> Result<()> {
    let config = ContainerTransfer::load()?;
    let (reader, pack) = packing("/output".into(), config.limits(false));
    let request = config
        .client
        .put(config.url.join(OUTPUT)?)
        .bearer_auth(&config.ticket)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .body(reqwest::Body::wrap_stream(ReaderStream::new(reader)))
        .send();
    let (result, response) = tokio::join!(pack, request);
    result??;
    let response = response.map_err(|_| anyhow!("send output archive"))?;
    ensure!(
        response.status() == StatusCode::NO_CONTENT,
        "output transfer rejected"
    );
    Ok(())
}

struct ContainerTransfer {
    url: url::Url,
    ticket: String,
    bytes: u64,
    files: usize,
    client: reqwest::Client,
}

impl ContainerTransfer {
    fn load() -> Result<Self> {
        let url = url::Url::parse(&std::env::var("OBSR_TRANSFER_URL")?)?;
        ensure!(
            url.scheme() == "https"
                && url.host().is_some()
                && url.username().is_empty()
                && url.password().is_none()
                && url.query().is_none()
                && url.fragment().is_none()
                && url.path() == "/",
            "invalid transfer origin"
        );
        let ticket = std::fs::read_to_string(std::env::var("OBSR_TRANSFER_TICKET")?)
            .context("read transfer credential")?;
        ensure!(
            ticket.len() == 32 && ticket.bytes().all(|b| b.is_ascii_hexdigit()),
            "invalid transfer credential"
        );
        let roots = reqwest::Certificate::from_pem_bundle(&std::fs::read(std::env::var(
            "OBSR_TRANSFER_CA",
        )?)?)?;
        ensure!(!roots.is_empty(), "missing transfer CA");
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(Policy::none())
            .tls_certs_only(roots)
            .connect_timeout(Duration::from_secs(5))
            .timeout(MAX_CONNECTION_TIME)
            .build()?;
        Ok(Self {
            url,
            ticket,
            client,
            bytes: std::env::var("OBSR_FILE_BYTES")?.parse()?,
            files: std::env::var("OBSR_FILE_COUNT")?.parse()?,
        })
    }

    fn limits(&self, allow_old: bool) -> ArchiveLimits {
        ArchiveLimits {
            bytes: self.bytes,
            files: self.files,
            allow_old,
        }
    }
}

/// Accept TLS with bounded concurrent connections, handshakes and connection lifetimes.
pub(crate) struct Https {
    tcp: TcpListener,
    acceptor: TlsAcceptor,
    pending: JoinSet<Option<(BoundedTls, SocketAddr)>>,
    capacity: Arc<Semaphore>,
}

impl Https {
    pub(crate) fn new(tcp: TcpListener, acceptor: TlsAcceptor) -> Self {
        Self {
            tcp,
            acceptor,
            pending: JoinSet::new(),
            capacity: Arc::new(Semaphore::new(CONNECTION_LIMIT)),
        }
    }
}

impl axum::serve::Listener for Https {
    type Io = BoundedTls;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            tokio::select! {
                completed = self.pending.join_next(), if !self.pending.is_empty() => {
                    if let Some(Ok(Some(connection))) = completed {
                        return connection;
                    }
                }
                connection = self.tcp.accept() => match connection {
                    Ok((socket, address)) => {
                        if let Ok(permit) = self.capacity.clone().try_acquire_owned() {
                            let acceptor = self.acceptor.clone();
                            self.pending.spawn(async move {
                                let stream = time::timeout(Duration::from_secs(3), acceptor.accept(socket)).await.ok()?.ok()?;
                                Some((BoundedTls { stream, deadline: Box::pin(time::sleep(MAX_CONNECTION_TIME)), _permit: permit }, address))
                            });
                        }
                    }
                    Err(_) => time::sleep(Duration::from_millis(100)).await,
                }
            }
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.tcp.local_addr()
    }
}

pub(crate) struct BoundedTls {
    stream: TlsStream<TcpStream>,
    deadline: Pin<Box<Sleep>>,
    _permit: OwnedSemaphorePermit,
}

impl BoundedTls {
    fn check(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        if self.deadline.as_mut().poll(cx).is_ready() {
            return Err(io::Error::from(io::ErrorKind::TimedOut));
        }
        Ok(())
    }
}

impl AsyncRead for BoundedTls {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.check(cx)?;
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for BoundedTls {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.check(cx)?;
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.check(cx)?;
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.check(cx).is_ok() {
            ready!(Pin::new(&mut self.stream).poll_shutdown(cx))?;
        }
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn wrong_direction_replay_and_next_step_cannot_access_bytes() -> Result<()> {
        let temp = Arc::new(tempfile::tempdir()?);
        let limits = ArchiveLimits {
            bytes: 512,
            files: 2,
            allow_old: false,
        };
        let transfers = Transfers::default();
        let mut headers = HeaderMap::new();
        let attempt = CancellationToken::new();
        let first = transfers.step(temp.clone(), limits, limits, &attempt)?;
        headers.insert(
            header::AUTHORIZATION,
            format!("Bearer {}", first.output_ticket()).parse()?,
        );
        assert!(authorize(&transfers, &headers, Direction::Input).is_none());
        assert!(authorize(&transfers, &headers, Direction::Output).is_some());
        assert!(authorize(&transfers, &headers, Direction::Output).is_none());
        headers.insert(
            header::AUTHORIZATION,
            format!("Bearer {}", first.input_ticket()).parse()?,
        );
        first.revoke();
        assert!(authorize(&transfers, &headers, Direction::Input).is_none());
        drop(first);
        std::fs::remove_dir(temp.path().join("output"))?;
        let _second = transfers.step(temp, limits, limits, &attempt)?;
        assert!(authorize(&transfers, &headers, Direction::Input).is_none());
        Ok(())
    }

    #[tokio::test]
    async fn simultaneous_exchanges_deliver_only_their_own_output() -> Result<()> {
        let transfers = Transfers::default();
        let attempt = CancellationToken::new();
        let limits = ArchiveLimits {
            bytes: 32,
            files: 1,
            allow_old: false,
        };
        let first = transfers.step(Arc::new(tempfile::tempdir()?), limits, limits, &attempt)?;
        let second = transfers.step(Arc::new(tempfile::tempdir()?), limits, limits, &attempt)?;
        let first_output = first.output_path().to_owned();
        first.revoke();
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            format!("Bearer {}", first.output_ticket()).parse()?,
        );
        assert_eq!(
            put_output(State(transfers.clone()), headers, Body::empty()).await,
            StatusCode::FORBIDDEN
        );
        let source = tempfile::tempdir()?;
        std::fs::write(source.path().join("result.json"), b"second")?;
        let mut body = Vec::new();
        archive::pack(source.path(), &mut body, limits)?;
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            format!("Bearer {}", second.output_ticket()).parse()?,
        );
        assert_eq!(
            put_output(State(transfers), headers, Body::from(body)).await,
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            std::fs::read(second.output_path().join("result.json"))?,
            b"second"
        );
        assert!(!first_output.join("result.json").exists());
        Ok(())
    }

    #[tokio::test]
    async fn zero_byte_and_file_budgets_are_enforced_independently() -> Result<()> {
        for (bytes, files, payload, status) in [
            (0, 0, None, StatusCode::NO_CONTENT),
            // Even an empty file counts as a member.
            (8, 0, Some(""), StatusCode::PAYLOAD_TOO_LARGE),
            (0, 1, Some("x"), StatusCode::PAYLOAD_TOO_LARGE),
            (0, 1, Some(""), StatusCode::NO_CONTENT),
        ] {
            let temp = Arc::new(tempfile::tempdir()?);
            let source = tempfile::tempdir()?;
            if let Some(payload) = payload {
                std::fs::write(source.path().join("result.txt"), payload)?;
            }
            let input = ArchiveLimits {
                bytes: 8,
                files: 1,
                allow_old: false,
            };
            let output = ArchiveLimits {
                bytes,
                files,
                allow_old: false,
            };
            let mut body = Vec::new();
            archive::pack(source.path(), &mut body, input)?;
            let transfers = Transfers::default();
            let step = transfers.step(temp, input, output, &CancellationToken::new())?;
            let mut headers = HeaderMap::new();
            headers.insert(
                header::AUTHORIZATION,
                format!("Bearer {}", step.output_ticket()).parse()?,
            );
            assert_eq!(
                put_output(State(transfers), headers, Body::from(body)).await,
                status
            );
            assert_eq!(step.complete(), status == StatusCode::NO_CONTENT);
            if status == StatusCode::PAYLOAD_TOO_LARGE {
                assert_eq!(step.failure(), Some(ServiceFailure::Limit));
                assert!(!step.output_path().join("result.txt").exists());
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn interrupted_archive_never_marks_the_step_complete() -> Result<()> {
        let temp = Arc::new(tempfile::tempdir()?);
        let source = tempfile::tempdir()?;
        std::fs::write(source.path().join("result.txt"), b"complete payload")?;
        let limits = ArchiveLimits {
            bytes: 512,
            files: 2,
            allow_old: false,
        };
        let mut bytes = Vec::new();
        archive::pack(source.path(), &mut bytes, limits)?;
        bytes.truncate(bytes.len() - 32);
        let transfers = Transfers::default();
        let attempt = CancellationToken::new();
        let step = transfers.step(temp, limits, limits, &attempt)?;
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            format!("Bearer {}", step.output_ticket()).parse()?,
        );
        let status = put_output(State(transfers.clone()), headers.clone(), Body::from(bytes)).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert!(!step.complete());
        assert_eq!(step.failure(), Some(ServiceFailure::Verification));
        assert_eq!(
            put_output(State(transfers), headers, Body::empty()).await,
            StatusCode::FORBIDDEN
        );
        Ok(())
    }
}
