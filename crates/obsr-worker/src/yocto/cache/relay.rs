use std::{
    collections::{HashMap, HashSet},
    fs, io,
    os::unix::fs::PermissionsExt as _,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context as _, Result, ensure};
use http_body_util::{BodyExt as _, Empty, StreamBody, combinators::UnsyncBoxBody};
use hyper::{
    Method, Request, Response, StatusCode, Uri,
    body::{Bytes, Frame, Incoming},
    header::{self, HeaderValue},
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use obsr_model::types::Sha256;
use obsr_proto::{
    capability::CapabilityToken,
    worker::v1::{YoctoInputKind, YoctoTask},
};
use obsr_storage_client::{
    cache::{CacheClass, CacheKey, CacheMetadata},
    worker::{BbservService, CacheClient, CacheError, DataPlaneError},
};
use percent_encoding::percent_decode_str;
use tempfile::{NamedTempFile, TempPath};
use tokio::{
    fs::File,
    io::{AsyncSeekExt as _, copy_bidirectional},
    net::{UnixListener, UnixStream},
    sync::watch,
    task::JoinSet,
    time::timeout,
};
use tokio_stream::StreamExt as _;
use tokio_util::io::ReaderStream;

use super::{CHUNK_BYTES, LimitedFile, bind, domains, private_dir};

const SSTATE_CONNECTIONS: usize = 32;
const BBSERV_CONNECTIONS: usize = 8;
const HEADER_TIMEOUT: Duration = Duration::from_secs(5);
const SSTATE_TIMEOUT: Duration = Duration::from_secs(600);
const BBSERV_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

type Body = UnsyncBoxBody<Bytes, io::Error>;

/// Owns these listeners and their active connections. Dropping the listeners'
/// tasks also drops each connection's JoinSet, cancelling it and its spools.
pub(in crate::yocto) struct Relays {
    tasks: JoinSet<()>,
    sockets: Vec<PathBuf>,
}

impl Drop for Relays {
    fn drop(&mut self) {
        self.tasks.abort_all();
        for path in &self.sockets {
            if let Err(error) = fs::remove_file(path)
                && error.kind() != io::ErrorKind::NotFound
            {
                tracing::warn!(%error, "failed to remove Yocto relay socket");
            }
        }
    }
}

struct State {
    client: CacheClient,
    cap: watch::Receiver<CapabilityToken>,
    domains: Vec<i64>,
    pins: Pins,
    ignored: HashSet<String>,
    spool: PathBuf,
    max_bytes: u64,
}

pub(in crate::yocto) fn relays(
    client: CacheClient,
    cap: watch::Receiver<CapabilityToken>,
    task: &YoctoTask,
    dir: &Path,
    spool: &Path,
    max_bytes: u64,
) -> Result<Relays> {
    let domains = domains(task)?;
    let state = Arc::new(State {
        client,
        cap,
        domains: domains.to_vec(),
        pins: Pins::from_task(task, domains)?,
        ignored: task.ignore_sstate.iter().cloned().collect(),
        spool: spool.to_owned(),
        max_bytes,
    });
    private_dir(dir)?;
    private_dir(spool)?;
    let mut relays = Relays {
        tasks: JoinSet::new(),
        sockets: Vec::with_capacity(3),
    };
    for (name, service, limit) in [
        ("sstate.sock", None, SSTATE_CONNECTIONS),
        (
            "hashserv.sock",
            Some(BbservService::Hashequiv),
            BBSERV_CONNECTIONS,
        ),
        (
            "prserv.sock",
            Some(BbservService::Prserv),
            BBSERV_CONNECTIONS,
        ),
    ] {
        let path = dir.join(name);
        let listener = bind(dir, name).context("bind Yocto relay socket")?;
        relays.sockets.push(path.clone());
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        let state = Arc::clone(&state);
        relays.tasks.spawn(async move {
            if let Err(error) = listen(listener, state, service, limit).await {
                tracing::warn!(%error, "Yocto relay listener stopped");
            }
        });
    }
    Ok(relays)
}

async fn listen(
    listener: UnixListener,
    state: Arc<State>,
    service: Option<BbservService>,
    limit: usize,
) -> io::Result<()> {
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            done = connections.join_next(), if !connections.is_empty() => {
                if let Some(Err(error)) = done {
                    tracing::warn!(%error, "Yocto relay connection task failed");
                }
            }
            incoming = listener.accept(), if connections.len() < limit => {
                let (stream, _) = incoming?;
                let state = Arc::clone(&state);
                connections.spawn(async move {
                    let result = match service {
                        Some(service) => bbserv(stream, state, service).await,
                        None => timeout(SSTATE_TIMEOUT, serve_http(stream, state))
                            .await.map_err(anyhow::Error::from)
                            .and_then(|result| result.map_err(anyhow::Error::from)),
                    };
                    if let Err(error) = result {
                        tracing::debug!(%error, "Yocto relay connection closed");
                    }
                });
            }
        }
    }
}

async fn bbserv(mut stream: UnixStream, state: Arc<State>, service: BbservService) -> Result<()> {
    let mut upstream = timeout(
        BBSERV_CONNECT_TIMEOUT,
        state
            .client
            .connect_bbserv(state.domains[0], service, &state.cap),
    )
    .await??;
    copy_bidirectional(&mut stream, &mut upstream).await?;
    Ok(())
}

async fn serve_http(stream: UnixStream, state: Arc<State>) -> Result<(), hyper::Error> {
    http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_TIMEOUT)
        .max_buf_size(8192)
        .keep_alive(false)
        .serve_connection(
            TokioIo::new(stream),
            service_fn(move |request| {
                let state = Arc::clone(&state);
                async move { Ok::<_, std::convert::Infallible>(sstate(request, &state).await) }
            }),
        )
        .await
}

async fn sstate(request: Request<Incoming>, state: &State) -> Response<Body> {
    let head = request.method() == Method::HEAD;
    if !head && request.method() != Method::GET {
        let mut response = empty(StatusCode::METHOD_NOT_ALLOWED);
        response
            .headers_mut()
            .insert(header::ALLOW, HeaderValue::from_static("GET, HEAD"));
        return response;
    }
    if request.headers().contains_key(header::TRANSFER_ENCODING)
        || request
            .headers()
            .get_all(header::CONTENT_LENGTH)
            .iter()
            .any(|value| value != "0")
    {
        return empty(StatusCode::BAD_REQUEST);
    }
    let Some(key) = sstate_key(request.uri(), state.domains[0]) else {
        return empty(StatusCode::BAD_REQUEST);
    };
    let path = key.path().as_str();
    if ignored_pn(path, &state.ignored) {
        return empty(StatusCode::NOT_FOUND);
    }
    match fetch(state, path, head).await {
        Ok(Some(response)) => response,
        Ok(None) => empty(StatusCode::NOT_FOUND),
        Err(error) => {
            tracing::debug!(%error, "Yocto sstate read failed");
            empty(StatusCode::BAD_GATEWAY)
        }
    }
}

fn sstate_key(uri: &Uri, domain: i64) -> Option<CacheKey> {
    let raw = uri.path().strip_prefix('/')?;
    if uri.scheme().is_some()
        || uri.authority().is_some()
        || uri.query().is_some()
        || raw
            .as_bytes()
            .windows(3)
            .any(|bytes| bytes.eq_ignore_ascii_case(b"%2f"))
    {
        return None;
    }
    let path = percent_decode_str(raw).decode_utf8().ok()?;
    CacheKey::new(domain, CacheClass::Sstate, &path).ok()
}

fn ignored_pn(path: &str, ignored: &HashSet<String>) -> bool {
    // Both supported oe-core releases put the exact PN in field 2 of
    // SSTATE_PKGSPEC and SSTATE_SWSPEC (including the .siginfo sidecar).
    path.rsplit('/')
        .next()
        .and_then(|name| name.strip_prefix("sstate:"))
        .and_then(|name| name.split_once(':'))
        .is_some_and(|(pn, _)| ignored.contains(pn))
}

#[derive(Default)]
struct Pins(HashMap<String, Vec<(i64, Sha256)>>);

impl Pins {
    fn from_task(task: &YoctoTask, domains: &[i64]) -> Result<Self> {
        let mut pins = Self::default();
        for &domain in domains {
            for input in task.inputs.iter().filter(|input| {
                input.kind == YoctoInputKind::Sstate as i32 && input.domain == domain
            }) {
                let key = CacheKey::new(domain, CacheClass::Sstate, &input.path)?;
                let digest = input.sha256.parse()?;
                let domains = pins.0.entry(key.path().as_str().to_owned()).or_default();
                if let Some((_, previous)) = domains.last().filter(|entry| entry.0 == domain) {
                    ensure!(
                        previous == &digest,
                        "conflicting sstate pins for one object"
                    );
                } else {
                    domains.push((domain, digest));
                }
            }
        }
        Ok(pins)
    }

    fn candidates<'a>(
        &'a self,
        path: &str,
        domains: &'a [i64],
    ) -> impl Iterator<Item = (i64, Option<&'a Sha256>)> {
        let pins = self.0.get(path).map_or(&[][..], Vec::as_slice);
        pins.iter().map(|(domain, sha)| (*domain, Some(sha))).chain(
            domains
                .iter()
                .copied()
                .filter(move |domain| !pins.iter().any(|pin| pin.0 == *domain))
                .map(|domain| (domain, None)),
        )
    }
}

async fn fetch(state: &State, path: &str, head: bool) -> Result<Option<Response<Body>>> {
    for (domain, expected) in state.pins.candidates(path, &state.domains) {
        let key = CacheKey::new(domain, CacheClass::Sstate, path)?;
        // Even HEAD is based on verified bytes, rather than trusting remote
        // headers. Name the spool in the worker-only directory so workspace
        // disk accounting sees it during both the download and the response.
        let (file, path_guard) = NamedTempFile::new_in(&state.spool)?.into_parts();
        let mut spool = LimitedFile {
            file: File::from_std(file),
            remaining: state.max_bytes,
        };
        let verified = match expected {
            Some(digest) => {
                state
                    .client
                    .read(&key, digest, &state.cap, &mut spool)
                    .await
            }
            None => {
                state
                    .client
                    .read_sstate_by_name(&key, &state.cap, &mut spool)
                    .await
            }
        };
        match verified {
            Ok(metadata) => {
                return Ok(Some(
                    verified_response(spool.file, path_guard, metadata, head).await?,
                ));
            }
            Err(CacheError::Transfer(DataPlaneError::NotFound)) => continue,
            Err(error) => return Err(error.into()),
        }
    }
    Ok(None)
}

async fn verified_response(
    mut file: File,
    path_guard: TempPath,
    metadata: CacheMetadata,
    head: bool,
) -> Result<Response<Body>> {
    let body = if head {
        empty_body()
    } else {
        file.rewind().await?;
        StreamBody::new(
            ReaderStream::with_capacity(file, CHUNK_BYTES).map(move |chunk| {
                // Unlink when Hyper drops the body, including on disconnect.
                let _guard = &path_guard;
                chunk.map(Frame::data)
            }),
        )
        .boxed_unsync()
    };
    Ok(Response::builder()
        .header(header::CONTENT_LENGTH, metadata.size)
        .body(body)?)
}

fn empty_body() -> Body {
    Empty::new().map_err(|never| match never {}).boxed_unsync()
}

fn empty(status: StatusCode) -> Response<Body> {
    let mut response = Response::new(empty_body());
    *response.status_mut() = status;
    response
}

#[cfg(test)]
mod tests {
    use obsr_proto::worker::v1::{YoctoExecution, YoctoInputRef};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    use super::*;

    #[test]
    fn rejects_ambiguous_request_targets() -> Result<()> {
        for target in [
            "http://example/path",
            "/",
            "//cache/path",
            "/ab/%2e%2e/name",
            "/ab/x%2fetc",
            "/ab/x%5cetc",
            "/ab/archive?download=1",
        ] {
            assert!(sstate_key(&target.parse()?, 1).is_none(), "{target}");
        }
        let target = "/ab/cd/sstate%3Alib%2Btest%3Aarch.tar.zst.siginfo".parse()?;
        let key = sstate_key(&target, 1).context("expected a valid sstate key")?;
        assert_eq!(
            key.path().as_str(),
            "ab/cd/sstate:lib+test:arch.tar.zst.siginfo"
        );
        Ok(())
    }

    #[test]
    fn ignores_exact_pn_for_archive_and_sidecar_but_not_native_or_prefix_matches() {
        let ignored = HashSet::from(["lib".to_owned()]);
        assert!(ignored_pn("ab/cd/sstate:lib:arch.tar.zst", &ignored));
        assert!(ignored_pn(
            "arch/ab/cd/sstate:lib:arch.tar.zst.siginfo",
            &ignored
        ));
        assert!(!ignored_pn(
            "ab/cd/sstate:lib-native:arch.tar.zst",
            &ignored
        ));
        assert!(!ignored_pn("ab/cd/sstate:libfoo:arch.tar.zst", &ignored));
        assert!(!ignored_pn("ab/cd/sstate:foo:lib.tar.zst", &ignored));
    }

    #[test]
    fn probes_pins_first_without_allowing_unpinned_reads_of_those_keys() -> Result<()> {
        let pin = |domain, sha: char| YoctoInputRef {
            kind: YoctoInputKind::Sstate as i32,
            domain,
            path: "ab/cd/object".into(),
            sha256: sha.to_string().repeat(64),
        };
        let task = YoctoTask {
            inputs: vec![pin(1, 'a'), pin(3, 'b')],
            ..Default::default()
        };
        let chain = [4, 3, 2, 1];
        let pins = Pins::from_task(&task, &chain)?;
        let reads: Vec<_> = pins
            .candidates("ab/cd/object", &chain)
            .map(|(domain, pin)| (domain, pin.map(Sha256::as_str)))
            .collect();
        assert_eq!(
            reads,
            [
                (3, Some(task.inputs[1].sha256.as_str())),
                (1, Some(task.inputs[0].sha256.as_str())),
                (4, None),
                (2, None)
            ]
        );
        Ok(())
    }

    #[tokio::test]
    async fn spool_rejects_bytes_beyond_limit() -> Result<()> {
        let mut spool = LimitedFile {
            file: File::from_std(tempfile::tempfile()?),
            remaining: 3,
        };
        spool.write_all(b"abc").await?;
        assert!(spool.write_all(b"d").await.is_err());
        spool.flush().await?;
        assert_eq!(spool.file.metadata().await?.len(), 3);
        Ok(())
    }

    #[tokio::test]
    async fn local_relay_denies_writes_and_reports_ignored_pn_as_a_miss() -> Result<()> {
        let root = tempfile::tempdir()?;
        let sockets = root.path().join("sockets");
        let spool = root.path().join("spool");
        let task = YoctoTask {
            execution: Some(YoctoExecution {
                domain_chain: vec![1],
                ..Default::default()
            }),
            ignore_sstate: vec!["pkg".into()],
            ..Default::default()
        };
        let client = CacheClient::builder("https://cache.invalid")?.build()?;
        let (_sender, cap) = watch::channel("obsrcap.test".to_owned().try_into()?);
        let relays = relays(client, cap, &task, &sockets, &spool, 1024)?;
        let path = sockets.join("sstate.sock");
        for (method, target, expected) in [
            ("PUT", "/unused", "HTTP/1.1 405 "),
            ("GET", "/ab/%2e%2e/object", "HTTP/1.1 400 "),
            ("GET", "/ab/cd/sstate%3Apkg%3Aarch.tar.zst", "HTTP/1.1 404 "),
            (
                "HEAD",
                "/ab/cd/sstate:pkg:arch.tar.zst.siginfo",
                "HTTP/1.1 404 ",
            ),
        ] {
            let mut stream = UnixStream::connect(&path).await?;
            stream
                .write_all(
                    format!("{method} {target} HTTP/1.1\r\nHost: localhost\r\n\r\n").as_bytes(),
                )
                .await?;
            let mut response = String::new();
            timeout(Duration::from_secs(2), stream.read_to_string(&mut response)).await??;
            assert!(response.starts_with(expected), "{response}");
        }
        drop(relays);
        for name in ["sstate.sock", "hashserv.sock", "prserv.sock"] {
            assert!(!sockets.join(name).exists(), "{name} was not removed");
        }
        Ok(())
    }
}
