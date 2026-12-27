//! CID-scoped Yocto guest transport. The guest can send bytes, never host paths or file descriptors.

use std::{
    convert::Infallible,
    future::{Future, poll_fn},
    io::{self, Read as _},
    net::Shutdown,
    os::fd::{AsRawFd as _, OwnedFd},
    path::Path,
    pin::Pin,
    sync::atomic::{AtomicU64, Ordering},
    task::{Context as PollContext, Poll, ready},
    time::Duration,
};

use anyhow::{Context as _, Result, ensure};
use rustix::{
    fs::{AtFlags, CWD, Mode, OFlags, ResolveFlags, mkdirat, openat2, statat},
    io::Errno,
};
use socket2::{SockAddr, Socket, Type};
use tokio::{
    fs::File,
    io::{
        AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, Interest, ReadBuf,
        copy_bidirectional, unix::AsyncFd,
    },
    net::UnixStream,
    time::{self, Instant},
};

const HOST_CID: u32 = 2;
const ANY_PORT: u32 = u32::MAX;
const CONNECT_TIME: Duration = Duration::from_secs(30);
const SSTATE_TIME: Duration = Duration::from_secs(600);
const RELAY_IDLE: Duration = Duration::from_secs(900);
const FRAME_HEADER_TIME: Duration = Duration::from_secs(30);
const PAYLOAD_IDLE: Duration = Duration::from_secs(60);
const MAX_PATH: usize = 4095;
const MAX_DEPTH: usize = 17;
const MAX_FRAMES: usize = 65_536;
const MAX_DIRECTORIES: usize = MAX_FRAMES;
const MAX_REPORT: u64 = 8 * 1024 * 1024;
const CHUNK_BYTES: usize = 64 * 1024;
const DIR: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);
const CONFINED: ResolveFlags = ResolveFlags::BENEATH
    .union(ResolveFlags::NO_SYMLINKS)
    .union(ResolveFlags::NO_XDEV);

pub(in crate::yocto) struct Channels {
    output: Listener,
    cache: [Listener; 3],
    progress: Listener,
}

#[derive(Debug)]
pub(super) struct GuestResult {
    pub stdout: Vec<u8>,
    pub status: u8,
}

impl Channels {
    pub(in crate::yocto) fn bind() -> Result<Self> {
        let output = Listener::bind(1).context("bind Yocto output vsock")?;
        // Use the reserved local port itself, not a lossy mapping. Live attempts
        // using this allocation cannot share a CID; vhost also rejects any CID
        // already registered by another VM provider.
        ensure!(
            (HOST_CID + 1..ANY_PORT).contains(&output.port),
            "AF_VSOCK assigned a reserved Yocto guest CID"
        );
        Ok(Self {
            output,
            cache: [
                Listener::bind(32).context("bind Yocto sstate vsock")?,
                Listener::bind(8).context("bind Yocto hashserv vsock")?,
                Listener::bind(8).context("bind Yocto prserv vsock")?,
            ],
            progress: Listener::bind(4).context("bind Yocto progress vsock")?,
        })
    }

    pub(super) fn cid(&self) -> u32 {
        self.output.port
    }

    pub(in crate::yocto) fn cache_ports(&self) -> [u32; 3] {
        self.cache.each_ref().map(|listener| listener.port)
    }

    pub(super) fn output_port(&self) -> u32 {
        self.output.port
    }

    pub(super) fn progress_port(&self) -> u32 {
        self.progress.port
    }

    pub(super) async fn serve(
        &self,
        root: &Path,
        work: &Path,
        disk_limit: u64,
    ) -> Result<GuestResult> {
        let sockets = open_dir(&root.join("sockets")).context("open Yocto relay directory")?;
        let cid = self.cid();
        let output = async {
            let mut guest = Vsock::new(self.output.accept(cid).await?);
            receive(&mut guest, work, disk_limit).await
        };
        let relays = async {
            tokio::try_join!(
                self.cache[0].bridge(cid, &sockets, "sstate.sock", Some(SSTATE_TIME)),
                self.cache[1].bridge(cid, &sockets, "hashserv.sock", None),
                self.cache[2].bridge(cid, &sockets, "prserv.sock", None),
                self.progress.bridge(cid, &sockets, "progress", None),
            )
        };
        tokio::select! {
            result = output => result,
            result = relays => match result {
                Err(error) => Err(error).context("serve Yocto vsock relays"),
                Ok((never, _, _, _)) => match never {},
            }
        }
    }
}

struct Listener {
    socket: AsyncFd<Socket>,
    port: u32,
    cap: usize,
}

impl Listener {
    fn bind(cap: u16) -> Result<Self> {
        let address = SockAddr::vsock(HOST_CID, ANY_PORT);
        let socket = Socket::new(address.domain(), Type::STREAM, None)?;
        socket.bind(&address)?;
        socket.listen(i32::from(cap))?;
        let (_, port) = socket
            .local_addr()?
            .as_vsock_address()
            .context("expected an AF_VSOCK listener port")?;
        Ok(Self {
            socket: register(socket)?,
            port,
            cap: usize::from(cap),
        })
    }

    async fn accept(&self, cid: u32) -> io::Result<AsyncFd<Socket>> {
        loop {
            match self
                .socket
                .async_io(Interest::READABLE, Socket::accept)
                .await
            {
                Ok((socket, address)) if admits(cid, &address) => return register(socket),
                Ok(_) => {}
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::Interrupted | io::ErrorKind::ConnectionAborted
                    ) => {}
                Err(error) => return Err(error),
            }
            // A nonmatching VM must not monopolize the executor by continuously
            // filling a listener backlog.
            tokio::task::yield_now().await;
        }
    }

    async fn bridge(
        &self,
        cid: u32,
        sockets: &OwnedFd,
        name: &str,
        deadline: Option<Duration>,
    ) -> io::Result<Infallible> {
        let path = format!("{}/{name}", fd_path(sockets));
        // Local futures, not detached tasks: cancellation closes every active
        // socket even when the receiving stream does not finish.
        let mut active = Vec::with_capacity(self.cap);
        loop {
            tokio::select! {
                index = completed(&mut active), if !active.is_empty() => {
                    drop(active.swap_remove(index));
                }
                incoming = self.accept(cid), if active.len() < self.cap => {
                    active.push(Box::pin(relay(incoming?, Path::new(&path), deadline)));
                }
            }
        }
    }
}

fn admits(cid: u32, address: &SockAddr) -> bool {
    address
        .as_vsock_address()
        .is_some_and(|(peer, _)| peer == cid)
}

#[allow(
    deprecated,
    reason = "Tokio's replacement requires unsafe; Socket owns an immutable fd"
)]
fn register(socket: Socket) -> io::Result<AsyncFd<Socket>> {
    socket.set_nonblocking(true)?;
    AsyncFd::new(socket)
}

async fn completed<F: Future>(active: &mut [Pin<Box<F>>]) -> usize {
    poll_fn(|cx| {
        active
            .iter_mut()
            .position(|future| future.as_mut().poll(cx).is_ready())
            .map_or(Poll::Pending, Poll::Ready)
    })
    .await
}

async fn relay(socket: AsyncFd<Socket>, path: &Path, deadline: Option<Duration>) {
    let Ok(Ok(mut host)) = time::timeout(CONNECT_TIME, UnixStream::connect(path)).await else {
        return;
    };
    let activity = Activity {
        start: Instant::now(),
        elapsed_ms: AtomicU64::new(0),
    };
    let mut guest = Vsock {
        socket,
        activity: Some(&activity),
    };
    let absolute = async {
        match deadline {
            Some(duration) => time::sleep_until(activity.start + duration).await,
            None => std::future::pending().await,
        }
    };
    tokio::select! {
        _ = copy_bidirectional(&mut guest, &mut host) => {}
        _ = activity.idle() => {}
        _ = absolute => {}
    }
}

struct Activity {
    start: Instant,
    elapsed_ms: AtomicU64,
}

impl Activity {
    fn record(&self) {
        let elapsed_ms = u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.elapsed_ms.store(elapsed_ms, Ordering::Relaxed);
    }

    async fn idle(&self) {
        loop {
            let last = self.elapsed_ms.load(Ordering::Relaxed);
            time::sleep_until(self.start + Duration::from_millis(last) + RELAY_IDLE).await;
            if self.elapsed_ms.load(Ordering::Relaxed) == last {
                return;
            }
        }
    }
}

struct Vsock<'a> {
    socket: AsyncFd<Socket>,
    activity: Option<&'a Activity>,
}

impl Vsock<'_> {
    fn new(socket: AsyncFd<Socket>) -> Self {
        Self {
            socket,
            activity: None,
        }
    }

    fn transferred(&self, size: usize) {
        if size != 0
            && let Some(activity) = self.activity
        {
            activity.record();
        }
    }
}

impl AsyncRead for Vsock<'_> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut PollContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            let mut guard = ready!(self.socket.poll_read_ready(cx))?;
            let budget = ready!(tokio::task::coop::poll_proceed(cx));
            match guard.try_io(|socket| socket.get_ref().read(buf.initialize_unfilled())) {
                Ok(Ok(size)) => {
                    budget.made_progress();
                    buf.advance(size);
                    self.transferred(size);
                    return Poll::Ready(Ok(()));
                }
                Ok(Err(error)) => return Poll::Ready(Err(error)),
                Err(_) => {}
            }
        }
    }
}

impl AsyncWrite for Vsock<'_> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut PollContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        loop {
            let mut guard = ready!(self.socket.poll_write_ready(cx))?;
            let budget = ready!(tokio::task::coop::poll_proceed(cx));
            // Linux MSG_NOSIGNAL. socket2 exposes the platform flags directly.
            match guard.try_io(|socket| socket.get_ref().send_with_flags(buf, MSG_NOSIGNAL)) {
                Ok(Ok(size)) => {
                    budget.made_progress();
                    self.transferred(size);
                    return Poll::Ready(Ok(size));
                }
                Ok(Err(error)) => return Poll::Ready(Err(error)),
                Err(_) => {}
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut PollContext<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut PollContext<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(self.socket.get_ref().shutdown(Shutdown::Write))
    }
}

// linux/socket.h; its value is identical across Linux architectures.
const MSG_NOSIGNAL: i32 = 0x4000;

async fn receive(
    guest: &mut (impl AsyncRead + Unpin),
    work: &Path,
    mut remaining: u64,
) -> Result<GuestResult> {
    let work = open_dir(work).context("open Yocto output directory")?;
    let mut stdout: Option<Vec<u8>> = None;
    let mut directories = MAX_DIRECTORIES;
    let mut frames = 0;
    let mut path = [0; MAX_PATH];
    let mut buffer = None;
    loop {
        let mut header = [0; 12];
        // A healthy guest can wait a whole build task between files. The caller
        // bounds that wait with the job deadline; a started frame cannot stall.
        if guest.read(&mut header[..1]).await? == 0 {
            // A clean frame boundary, but no runner exit status to publish.
            return Ok(GuestResult {
                stdout: Vec::new(),
                status: 1,
            });
        }
        let deadline = Instant::now() + FRAME_HEADER_TIME;
        time::timeout_at(deadline, guest.read_exact(&mut header[1..]))
            .await
            .map_err(frame_timeout)??;
        let mut header = header.as_slice();
        let name_len = header.read_u32().await? as usize;
        let length = header.read_u64().await?;
        if name_len == 0 {
            let status =
                u8::try_from(length).map_err(|_| invalid("invalid Yocto runner status"))?;
            let trailing = time::timeout(FRAME_HEADER_TIME, guest.read(&mut [0; 1]))
                .await
                .map_err(frame_timeout)??;
            if trailing != 0 {
                return Err(invalid("unexpected data after Yocto runner status").into());
            }
            let stdout = stdout.unwrap_or_default();
            if status == 0 && stdout.is_empty() {
                return Err(invalid("successful Yocto runner omitted its report").into());
            }
            return Ok(GuestResult { stdout, status });
        }
        frames += 1;
        if name_len > MAX_PATH || frames > MAX_FRAMES || length > remaining {
            return Err(invalid("Yocto output exceeds its frame, path, or byte limit").into());
        }
        remaining -= length;
        let path = &mut path[..name_len];
        time::timeout_at(deadline, guest.read_exact(path))
            .await
            .map_err(frame_timeout)??;
        let path = std::str::from_utf8(path).map_err(|_| invalid("non-UTF-8 Yocto output path"))?;
        if path == "result.json" {
            if stdout.is_some() || length > MAX_REPORT {
                return Err(invalid("duplicate or oversized Yocto result.json").into());
            }
            let mut report = vec![0; length as usize];
            read_payload(guest, &mut report).await?;
            stdout = Some(report);
        } else {
            let (parent, name) = file_destination(&work, path, &mut directories)?;
            match statat(&parent, name, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(_) => return Err(invalid("duplicate or occupied Yocto output path").into()),
                Err(Errno::NOENT) => {}
                Err(error) => return Err(error).context("check Yocto output path"),
            }
            // Stage outside the published output trees so concurrent sstate
            // writeback can never observe a partial object.
            let temp =
                tempfile::NamedTempFile::new_in(fd_path(&work)).context("stage Yocto output")?;
            let mut file = File::from_std(temp.reopen()?);
            let mut left = length;
            while left != 0 {
                let buffer = buffer.get_or_insert_with(|| vec![0; CHUNK_BYTES]);
                let chunk = &mut buffer[..left.min(CHUNK_BYTES as u64) as usize];
                read_payload(guest, chunk).await?;
                file.write_all(chunk).await.context("write Yocto output")?;
                left -= chunk.len() as u64;
            }
            file.flush().await.context("flush Yocto output")?;
            let target = Path::new(&fd_path(&parent)).join(name);
            temp.persist_noclobber(target)
                .context("publish complete Yocto output")?;
        }
    }
}

async fn read_payload(
    guest: &mut (impl AsyncRead + Unpin),
    mut bytes: &mut [u8],
) -> io::Result<()> {
    while !bytes.is_empty() {
        let count = time::timeout(PAYLOAD_IDLE, guest.read(bytes))
            .await
            .map_err(frame_timeout)??;
        if count == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated Yocto output",
            ));
        }
        bytes = &mut bytes[count..];
    }
    Ok(())
}

fn file_destination<'a>(
    work: &OwnedFd,
    path: &'a str,
    directories: &mut usize,
) -> Result<(OwnedFd, &'a str)> {
    let invalid_path = || invalid("invalid Yocto output path");
    let (kind, tail) = path.split_once('/').ok_or_else(invalid_path)?;
    let depth = tail.split('/').count();
    if !matches!(kind, "logs" | "artifacts" | "sstate-cache")
        || depth > MAX_DEPTH
        || (kind == "logs" && (depth != 1 || !tail.ends_with(".log")))
        || tail.split('/').any(|part| {
            part.is_empty()
                || part.len() > 255
                || matches!(part, "." | "..")
                || part.chars().any(char::is_control)
        })
    {
        return Err(invalid_path().into());
    }
    let (parents, name) = path.rsplit_once('/').ok_or_else(invalid_path)?;
    let mut parent = None;
    for part in parents.split('/') {
        let base = parent.as_ref().unwrap_or(work);
        let open = || openat2(base, part, DIR, Mode::empty(), CONFINED);
        parent = Some(match open() {
            Ok(fd) => fd,
            Err(Errno::NOENT) => {
                if *directories == 0 {
                    return Err(invalid("too many Yocto output directories").into());
                }
                mkdirat(base, part, Mode::RWXU).context("create Yocto output directory")?;
                *directories -= 1;
                open().context("open new Yocto output directory")?
            }
            Err(Errno::NOTDIR | Errno::LOOP | Errno::XDEV) => return Err(invalid_path().into()),
            Err(error) => return Err(error).context("open confined Yocto output directory"),
        });
    }
    Ok((parent.ok_or_else(invalid_path)?, name))
}

fn open_dir(path: &Path) -> rustix::io::Result<OwnedFd> {
    openat2(CWD, path, DIR, Mode::empty(), ResolveFlags::NO_SYMLINKS)
}

fn fd_path(fd: &OwnedFd) -> String {
    format!("/proc/self/fd/{}", fd.as_raw_fd())
}

fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

fn frame_timeout(_: time::error::Elapsed) -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "Yocto guest stalled mid-frame")
}

#[cfg(test)]
mod tests {
    use std::{fs, os::unix::fs::symlink};

    use super::*;

    fn header(path_len: u32, length: u64) -> Vec<u8> {
        [
            path_len.to_be_bytes().as_slice(),
            length.to_be_bytes().as_slice(),
        ]
        .concat()
    }

    fn frame(path: &str, contents: &[u8]) -> Vec<u8> {
        let mut bytes = header(path.len() as u32, contents.len() as u64);
        bytes.extend_from_slice(path.as_bytes());
        bytes.extend_from_slice(contents);
        bytes
    }

    async fn reject(work: &Path, mut bytes: &[u8], limit: u64, kind: io::ErrorKind) {
        let error = receive(&mut bytes, work, limit)
            .await
            .expect_err("invalid guest stream");
        assert_eq!(
            error.downcast_ref::<io::Error>().map(io::Error::kind),
            Some(kind)
        );
    }

    #[test]
    fn admission_requires_the_assigned_vsock_peer_cid() -> Result<()> {
        let cid = 1025;
        assert!(!admits(cid, &SockAddr::vsock(HOST_CID, cid)));
        assert!(!admits(cid, &SockAddr::vsock(cid + 1, cid)));
        assert!(!admits(cid, &SockAddr::unix("/some/socket")?));
        assert!(admits(cid, &SockAddr::vsock(cid, 6027)));
        Ok(())
    }

    #[tokio::test]
    async fn rejects_bad_paths_statuses_and_symlinks() -> Result<()> {
        let work = tempfile::tempdir()?;
        let outside = tempfile::tempdir()?;
        symlink(outside.path(), work.path().join("artifacts"))?;
        for path in [
            "artifacts/no-escape",
            "sstate-cache/../no-escape",
            "sstate-cache//file",
            "sstate-cache/a\0b",
            "logs/nested/unit.log",
            "downloads/object",
            "/artifacts/image",
        ] {
            reject(
                work.path(),
                &frame(path, b"x"),
                1024,
                io::ErrorKind::InvalidData,
            )
            .await;
        }
        let mut bad_utf8 = header(1, 0);
        bad_utf8.push(0xff);
        reject(work.path(), &bad_utf8, 1024, io::ErrorKind::InvalidData).await;
        reject(
            work.path(),
            &header(0, 256),
            1024,
            io::ErrorKind::InvalidData,
        )
        .await;
        reject(work.path(), &header(0, 0), 1024, io::ErrorKind::InvalidData).await;
        assert!(fs::read_dir(outside.path())?.next().is_none());
        Ok(())
    }

    #[tokio::test]
    async fn rejects_oversized_frames_without_writing_payloads() -> Result<()> {
        let work = tempfile::tempdir()?;
        let invalid_data = io::ErrorKind::InvalidData;
        reject(
            work.path(),
            &header(MAX_PATH as u32 + 1, 0),
            0,
            invalid_data,
        )
        .await;
        reject(
            work.path(),
            &frame("artifacts/file", b"abc"),
            2,
            invalid_data,
        )
        .await;
        let mut oversized = header(11, MAX_REPORT + 1);
        oversized.extend_from_slice(b"result.json");
        reject(work.path(), &oversized, MAX_REPORT + 1, invalid_data).await;
        assert!(fs::read_dir(work.path())?.next().is_none());
        Ok(())
    }

    #[tokio::test]
    async fn truncation_is_not_published_and_subsequent_attempt_can_succeed() -> Result<()> {
        let work = tempfile::tempdir()?;
        let object = "sstate-cache/ab/object.tar.zst";
        let bytes = frame(object, b"archive");
        for cut in [1, 13, bytes.len() - 1] {
            reject(
                work.path(),
                &bytes[..cut],
                1024,
                io::ErrorKind::UnexpectedEof,
            )
            .await;
        }
        assert!(!work.path().join(object).exists());
        assert_eq!(fs::read_dir(work.path())?.count(), 1);
        let bytes = [
            bytes,
            frame("artifacts/images/rootfs", b"image"),
            frame("logs/unit.log", b"task log"),
            frame("result.json", b"{}"),
            header(0, 0),
        ]
        .concat();
        let result = receive(&mut bytes.as_slice(), work.path(), 1024).await?;
        assert_eq!(result.status, 0);
        assert_eq!(result.stdout, b"{}");
        assert_eq!(fs::read(work.path().join(object))?, b"archive");
        assert_eq!(
            fs::read(work.path().join("artifacts/images/rootfs"))?,
            b"image"
        );
        assert_eq!(fs::read(work.path().join("logs/unit.log"))?, b"task log");
        Ok(())
    }

    #[tokio::test]
    async fn duplicate_objects_cannot_replace_a_published_file() -> Result<()> {
        let work = tempfile::tempdir()?;
        let path = "sstate-cache/obj.tar.zst";
        let bytes = [frame(path, b"first object"), frame(path, b"replacement")].concat();
        reject(work.path(), &bytes, 1024, io::ErrorKind::InvalidData).await;
        assert_eq!(fs::read(work.path().join(path))?, b"first object");
        let bytes = [frame("result.json", b""), frame("result.json", b"{}")].concat();
        reject(work.path(), &bytes, 1024, io::ErrorKind::InvalidData).await;
        Ok(())
    }

    #[tokio::test]
    async fn frame_boundary_eof_and_explicit_failure_do_not_require_a_report() -> Result<()> {
        let work = tempfile::tempdir()?;
        let explicit = header(0, 73);
        for (mut bytes, status) in [(&b""[..], 1), (explicit.as_slice(), 73)] {
            let result = receive(&mut bytes, work.path(), 1024).await?;
            assert_eq!(result.status, status);
            assert!(result.stdout.is_empty());
        }
        let trailing = [explicit.as_slice(), b"unexpected data"].concat();
        reject(work.path(), &trailing, 1024, io::ErrorKind::InvalidData).await;
        Ok(())
    }

    #[tokio::test]
    async fn output_stream_completes_after_guest_half_closes() -> Result<()> {
        let work = tempfile::tempdir()?;
        let (rx, tx) = std::os::unix::net::UnixStream::pair()?;
        let mut rx = Vsock::new(register(rx.into())?);
        let mut tx = Vsock::new(register(tx.into())?);
        let receiver = receive(&mut rx, work.path(), 1024);
        let sender = async {
            tx.write_all(&frame("result.json", b"{}")).await?;
            tx.write_all(&header(0, 0)).await?;
            tx.shutdown().await?;
            Ok::<_, anyhow::Error>(())
        };
        let (result, ()) = time::timeout(Duration::from_secs(2), async {
            tokio::try_join!(receiver, sender)
        })
        .await??;
        assert_eq!(result.status, 0);
        assert_eq!(result.stdout, b"{}");
        Ok(())
    }
}
