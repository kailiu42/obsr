// SPDX-License-Identifier: GPL-2.0-or-later

use std::{
    cell::Cell,
    fs::{self, File},
    io::{self, Read, Write},
    os::fd::OwnedFd,
    os::unix::fs::FileTypeExt as _,
    path::{Path, PathBuf},
    task::Poll,
    thread,
    time::{Duration, Instant},
};

use anyhow::{Context as _, Result, bail, ensure};
use hmac::{Hmac, KeyInit as _, Mac as _};
use obsr_proto::builder::{
    PROTOCOL_MAJOR, PROTOCOL_MINOR, decode_frame, encode_frame, frame_body_len,
    v1::{Capabilities, Envelope, Hello, envelope::Body},
};
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    fs::{OFlags, fcntl_getfl, fcntl_setfl},
    io::Errno,
};
use sha2::Sha256;
use socket2::{SockAddr, Socket, Type};
use zeroize::Zeroizing;

use super::qemu::BootStage;
use crate::{
    core::{BASE_FEATURES, SUPPORTED_FEATURES, ValidatedSpec},
    driver::envelope,
    local::{LocalMode, LocalStart},
};

const HOST_CID: u32 = 2;
const ANY_PORT: u32 = u32::MAX;
const BOOT_POLL: Duration = Duration::from_millis(25);
const GUEST_CONNECT: Duration = Duration::from_secs(10);
const DISK_DISCOVERY: Duration = Duration::from_secs(2);
const PREFIX_LEN: usize = size_of::<u32>();
pub(super) const SECRET_LEN: usize = 32;
pub(super) type Secret = Zeroizing<[u8; SECRET_LEN]>;
const LOCAL_ROOT_FEATURE: &str = "local-root-v1";

/// Authenticated, independently sequenced guest protocol lanes.
#[derive(Debug)]
pub(crate) struct GuestConnection {
    /// Bidirectional control lane; Hello and Capabilities consumed sequence 1.
    pub control: File,
    /// Guest-to-host log lane, starting at sequence 1.
    pub logs: File,
    /// Guest-to-host artifact lane, starting at sequence 1.
    pub artifacts: File,
    /// Identity of the authenticated run.
    pub run_id: String,
    /// Negotiated builder protocol minor.
    pub minor: u32,
}

/// Connect guest PID 1 to its host, authenticate all three lanes, and negotiate the protocol.
///
/// # Errors
/// Fails closed if trusted boot parameters or the credential disk are absent,
/// a lane connection fails, or the peer cannot authenticate.
pub(crate) fn guest_connect(mut auth: File) -> Result<GuestConnection> {
    let cmdline = fs::read_to_string("/proc/cmdline").context("read guest boot parameters")?;
    let (run_id, ports) = boot_parameters(&cmdline)?;
    let local = local_mode(&cmdline)?;
    let mut secret = Secret::new([0; SECRET_LEN]);
    auth.read_exact(secret.as_mut())?;
    drop(auth);

    let deadline = Instant::now() + GUEST_CONNECT;
    let mut boot = BootWait::new(deadline, || Ok(()));
    let [control, logs, artifacts] = ports;
    let mut control = guest_lane(control, 0, run_id, &secret, &mut boot)?;
    let logs = guest_lane(logs, 1, run_id, &secret, &mut boot)?;
    let artifacts = guest_lane(artifacts, 2, run_id, &secret, &mut boot)?;
    let message = boot_frame(&mut control, &mut boot)?;
    check_handshake(&message, run_id)?;
    let Some(Body::Hello(hello)) = message.body else {
        bail!("guest expected authenticated Hello");
    };
    let challenge: [u8; SECRET_LEN] = hello.challenge.as_slice().try_into()?;
    let capabilities = Capabilities {
        challenge_response: response(&secret, run_id, &challenge)
            .finalize()
            .into_bytes()
            .to_vec(),
        supported_features: if local.is_some() {
            BASE_FEATURES
        } else {
            SUPPORTED_FEATURES
        }
        .iter()
        .copied()
        .chain(local.map(|_| LOCAL_ROOT_FEATURE))
        .map(str::to_owned)
        .collect(),
        architecture: std::env::consts::ARCH.into(),
    };
    let mut encoded = Vec::new();
    encode_frame(
        &envelope(run_id, 1, Body::Capabilities(capabilities)),
        &mut encoded,
    )?;
    boot.write(&mut control, &encoded)?;
    for lane in [&control, &logs, &artifacts] {
        fcntl_setfl(lane, fcntl_getfl(lane)? - OFlags::NONBLOCK)?;
    }

    Ok(GuestConnection {
        control,
        logs,
        artifacts,
        run_id: run_id.into(),
        minor: PROTOCOL_MINOR,
    })
}

fn boot_parameters(cmdline: &str) -> Result<(&str, [u32; 3])> {
    let mut run_id = None;
    let mut ports = None;
    for token in cmdline.split_ascii_whitespace() {
        if let Some(value) = token.strip_prefix("obsr.run=") {
            ensure!(run_id.replace(value).is_none(), "duplicate run ID");
        }
        if let Some(value) = token.strip_prefix("obsr.vsock=") {
            ensure!(ports.replace(value).is_none(), "duplicate vsock settings");
        }
    }
    let run_id = run_id.context("missing run ID")?;
    ensure!(valid_run_id(run_id), "invalid boot run ID");
    let mut fields = ports.context("missing vsock settings")?.split(',');
    let mut ports = [0; 3];
    for port in &mut ports {
        *port = fields.next().context("missing vsock port")?.parse()?;
        ensure!(*port > 1023 && *port != ANY_PORT, "invalid vsock port");
    }
    ensure!(
        fields.next().is_none()
            && ports[0] != ports[1]
            && ports[0] != ports[2]
            && ports[1] != ports[2],
        "expected three distinct vsock ports"
    );
    Ok((run_id, ports))
}

pub(crate) fn boot_local_mode() -> Result<Option<LocalMode>> {
    let cmdline = fs::read_to_string("/proc/cmdline").context("read guest boot parameters")?;
    local_mode(&cmdline)
}

fn local_mode(cmdline: &str) -> Result<Option<LocalMode>> {
    let mut mode = None;
    for token in cmdline.split_ascii_whitespace() {
        ensure!(token != "obsr.local", "missing KVM local mode value");
        if let Some(value) = token.strip_prefix("obsr.local=") {
            ensure!(mode.is_none(), "duplicate KVM local mode");
            mode = Some(
                value
                    .parse()
                    .map_err(|_| anyhow::anyhow!("invalid KVM local mode"))?,
            );
        }
    }
    Ok(mode)
}

pub(super) fn valid_run_id(run_id: &str) -> bool {
    !run_id.is_empty()
        && run_id.len() <= 255
        && run_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}

pub(crate) fn guest_disk(serial: &str) -> Result<PathBuf> {
    let deadline = Instant::now() + DISK_DISCOVERY;
    loop {
        let mut disk = None;
        for entry in fs::read_dir("/sys/class/block")? {
            let entry = entry?;
            match fs::read_to_string(entry.path().join("serial")) {
                Ok(value) if value.trim_end() == serial => {
                    ensure!(disk.is_none(), "duplicate guest disk serial {serial}");
                    disk = Some(Path::new("/dev").join(entry.file_name()));
                }
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error).context("read virtio disk serial"),
            }
        }
        if let Some(path) = disk {
            match fs::metadata(&path) {
                Ok(metadata) => {
                    ensure!(
                        metadata.file_type().is_block_device(),
                        "guest {serial} is not a block device"
                    );
                    return Ok(path);
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error).context("stat guest virtio disk"),
            }
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        ensure!(!remaining.is_zero(), "missing guest disk {serial}");
        thread::sleep(remaining.min(BOOT_POLL));
    }
}

pub(super) fn random(output: &mut [u8]) -> Result<()> {
    File::open("/dev/urandom")?.read_exact(output)?;
    Ok(())
}

pub(super) struct Listeners([Socket; 3]);

pub(super) enum Boot<'a> {
    Service(&'a ValidatedSpec),
    Local {
        start: LocalStart,
        run_id: &'a str,
        architecture: &'a str,
    },
}

impl Boot<'_> {
    pub(super) fn run_id(&self) -> &str {
        match self {
            Self::Service(spec) => &spec.spec().run_id,
            Self::Local { run_id, .. } => run_id,
        }
    }

    pub(super) fn mode(&self) -> Option<LocalMode> {
        match self {
            Self::Service(_) => None,
            Self::Local { start, .. } => Some(start.mode),
        }
    }

    fn require_features(&self, features: &[String]) -> Result<()> {
        let has_feature = |name: &str| features.iter().any(|feature| feature == name);
        ensure!(
            match self {
                Self::Service(spec) => spec.spec().required_features.iter().all(|f| has_feature(f)),
                Self::Local { .. } => {
                    has_feature(LOCAL_ROOT_FEATURE)
                        && BASE_FEATURES.iter().copied().all(has_feature)
                }
            },
            "guest does not support the required builder features"
        );
        Ok(())
    }
}

impl Listeners {
    pub(super) fn bind() -> Result<Self> {
        let address = SockAddr::vsock(HOST_CID, ANY_PORT);
        Self::bind_each(|_| {
            let socket = Socket::new(address.domain(), Type::STREAM, None)?;
            socket.bind(&address)?;
            Ok(socket)
        })
        .context("listen on three private AF_VSOCK ports")
    }

    pub(super) fn bind_each(mut bind: impl FnMut(usize) -> Result<Socket>) -> Result<Self> {
        let mut one = |index| -> Result<Socket> {
            let socket = bind(index)?;
            socket.listen(8)?;
            socket.set_nonblocking(true)?;
            Ok(socket)
        };
        Ok(Self([one(0)?, one(1)?, one(2)?]))
    }

    pub(super) fn ports(&self) -> Result<[u32; 3]> {
        let mut ports = [0; 3];
        for (port, socket) in ports.iter_mut().zip(&self.0) {
            *port = socket
                .local_addr()?
                .as_vsock_address()
                .context("expected AF_VSOCK")?
                .1;
        }
        Ok(ports)
    }

    pub(super) fn authenticate(
        self,
        cid: u32,
        session: Boot<'_>,
        secret: &Secret,
        deadline: Instant,
        stage: &Cell<BootStage>,
        heartbeat: impl FnMut() -> Result<()>,
    ) -> Result<Lanes> {
        let run_id = session.run_id();
        let mut boot = BootWait::new(deadline, heartbeat);
        let [control, log, artifact] = self.0;
        let mut control = host_lane(control, cid, 0, run_id, secret, &mut boot)?;
        let logs = host_lane(log, cid, 1, run_id, secret, &mut boot)?;
        let artifacts = host_lane(artifact, cid, 2, run_id, secret, &mut boot)?;
        stage.set(BootStage::Ready);
        let mut challenge = [0; SECRET_LEN];
        random(&mut challenge)?;
        let mut encoded = Vec::new();
        encode_frame(
            &envelope(
                run_id,
                1,
                Body::Hello(Hello {
                    challenge: challenge.to_vec(),
                }),
            ),
            &mut encoded,
        )?;
        boot.write(&mut control, &encoded)?;
        let reply = boot_frame(&mut control, &mut boot)?;
        check_handshake(&reply, run_id)?;
        let Some(Body::Capabilities(capabilities)) = reply.body else {
            bail!("host expected authenticated Capabilities");
        };
        response(secret, run_id, &challenge)
            .verify_slice(&capabilities.challenge_response)
            .map_err(|_| anyhow::anyhow!("invalid guest challenge proof"))?;
        let architecture = match &session {
            Boot::Service(spec) => spec.spec().build_arch.as_str(),
            Boot::Local { architecture, .. } => architecture,
        };
        ensure!(
            capabilities.architecture == architecture,
            "guest architecture mismatch"
        );
        session.require_features(&capabilities.supported_features)?;
        if let Boot::Local { start, .. } = session {
            stage.set(BootStage::Start);
            encoded.clear();
            start.write(&mut encoded)?;
            boot.write(&mut control, &encoded)?;
        }
        Ok(Lanes {
            files: [control, logs, artifacts],
            frames: std::array::from_fn(|_| Frame::default()),
            closed: [false; 3],
            accepted: false,
            finished: None,
            send: encoded,
        })
    }
}

fn check_handshake(message: &Envelope, run_id: &str) -> Result<()> {
    ensure!(
        message.run_id == run_id
            && message.major == PROTOCOL_MAJOR
            && message.minor == PROTOCOL_MINOR
            && message.seq == 1,
        "invalid builder handshake envelope"
    );
    Ok(())
}

fn socket_file(socket: Socket) -> File {
    File::from(OwnedFd::from(socket))
}

fn guest_lane(
    port: u32,
    lane: u8,
    run_id: &str,
    secret: &Secret,
    boot: &mut BootWait<impl FnMut() -> Result<()>>,
) -> Result<File> {
    let address = SockAddr::vsock(HOST_CID, port);
    let socket = Socket::new(address.domain(), Type::STREAM, None)?;
    socket.connect_timeout(&address, boot.remaining()?)?;
    socket.set_nonblocking(true)?;
    let mut file = socket_file(socket);
    let mut guest = [0; SECRET_LEN];
    random(&mut guest)?;
    boot.write(&mut file, &guest)?;
    let mut host = [0; SECRET_LEN];
    let mut tag = [0; SECRET_LEN];
    boot.read(&mut file, &mut host)?;
    boot.read(&mut file, &mut tag)?;
    lane_mac(secret, run_id, lane, b"host", &host, &guest)
        .verify_slice(&tag)
        .map_err(|_| anyhow::anyhow!("invalid host lane proof"))?;
    let tag = lane_mac(secret, run_id, lane, b"guest", &host, &guest)
        .finalize()
        .into_bytes();
    boot.write(&mut file, &tag)?;
    Ok(file)
}

fn host_lane(
    listener: Socket,
    cid: u32,
    lane: u8,
    run_id: &str,
    secret: &Secret,
    boot: &mut BootWait<impl FnMut() -> Result<()>>,
) -> Result<File> {
    let socket = loop {
        boot.ready(&listener, PollFlags::IN)?;
        match listener.accept() {
            Ok((socket, address))
                if address
                    .as_vsock_address()
                    .is_some_and(|(peer, _)| peer == cid) =>
            {
                break socket;
            }
            Ok(_) => {}
            Err(error) if retry(&error) => {}
            Err(error) => return Err(error).context("accept guest vsock lane"),
        }
    };
    socket.set_nonblocking(true)?;
    let mut file = socket_file(socket);
    let mut guest = [0; SECRET_LEN];
    boot.read(&mut file, &mut guest)?;
    let mut host = [0; SECRET_LEN];
    random(&mut host)?;
    let tag = lane_mac(secret, run_id, lane, b"host", &host, &guest)
        .finalize()
        .into_bytes();
    boot.write(&mut file, &host)?;
    boot.write(&mut file, &tag)?;
    let mut proof = [0; SECRET_LEN];
    boot.read(&mut file, &mut proof)?;
    lane_mac(secret, run_id, lane, b"guest", &host, &guest)
        .verify_slice(&proof)
        .map_err(|_| anyhow::anyhow!("invalid guest lane proof"))?;
    Ok(file)
}

type AuthMac = Hmac<Sha256>;

fn auth_mac(secret: &Secret, domain: &[u8], run_id: &str) -> AuthMac {
    let mut mac = AuthMac::new_from_slice(secret.as_ref()).expect("HMAC accepts any key length");
    mac.update(b"obsr-kvm-v1\0");
    mac.update(domain);
    mac.update(b"\0");
    mac.update(run_id.as_bytes());
    mac.update(b"\0");
    mac
}

fn lane_mac(
    secret: &Secret,
    run_id: &str,
    lane: u8,
    role: &[u8],
    host: &[u8; SECRET_LEN],
    guest: &[u8; SECRET_LEN],
) -> AuthMac {
    let mut mac = auth_mac(secret, role, run_id);
    mac.update(&[lane]);
    mac.update(host);
    mac.update(guest);
    mac
}

fn response(secret: &Secret, run_id: &str, challenge: &[u8; SECRET_LEN]) -> AuthMac {
    let mut mac = auth_mac(secret, b"capabilities", run_id);
    mac.update(challenge);
    mac
}

fn boot_frame(
    file: &mut File,
    boot: &mut BootWait<impl FnMut() -> Result<()>>,
) -> Result<Envelope> {
    let mut prefix = [0; PREFIX_LEN];
    boot.read(file, &mut prefix)?;
    let mut wire = vec![0; PREFIX_LEN + frame_body_len(&prefix)?];
    wire[..PREFIX_LEN].copy_from_slice(&prefix);
    boot.read(file, &mut wire[PREFIX_LEN..])?;
    Ok(decode_frame(&wire)?.0)
}

struct BootWait<F> {
    deadline: Instant,
    heartbeat: F,
}

impl<F: FnMut() -> Result<()>> BootWait<F> {
    fn new(deadline: Instant, heartbeat: F) -> Self {
        Self {
            deadline,
            heartbeat,
        }
    }

    fn remaining(&mut self) -> Result<Duration> {
        (self.heartbeat)()?;
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        ensure!(!remaining.is_zero(), "KVM boot authentication timed out");
        Ok(remaining)
    }

    fn ready(&mut self, fd: &impl std::os::fd::AsFd, events: PollFlags) -> Result<()> {
        loop {
            let timeout = self.remaining()?.min(BOOT_POLL);
            if poll_until(&mut [PollFd::new(fd, events)], timeout)? {
                return Ok(());
            }
        }
    }

    fn read(&mut self, file: &mut File, mut bytes: &mut [u8]) -> Result<()> {
        while !bytes.is_empty() {
            self.ready(file, PollFlags::IN)?;
            match file.read(bytes) {
                Ok(0) => bail!("EOF during KVM authentication"),
                Ok(count) => bytes = &mut bytes[count..],
                Err(error) if retry(&error) => {}
                Err(error) => return Err(error).context("read KVM authentication"),
            }
        }
        Ok(())
    }

    fn write(&mut self, file: &mut File, bytes: &[u8]) -> Result<()> {
        write_nonblocking(file, bytes, |file| self.ready(file, PollFlags::OUT))
    }
}

fn poll_until(fds: &mut [PollFd<'_>], timeout: Duration) -> Result<bool> {
    let timeout = Timespec::try_from(timeout).context("invalid vsock deadline")?;
    match poll(fds, Some(&timeout)) {
        Ok(count) => Ok(count != 0),
        Err(Errno::INTR) => Ok(false),
        Err(error) => Err(error).context("poll builder vsock"),
    }
}

fn retry(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
    )
}

fn write_nonblocking(
    file: &mut File,
    mut bytes: &[u8],
    mut ready: impl FnMut(&File) -> Result<()>,
) -> Result<()> {
    while !bytes.is_empty() {
        ready(file)?;
        match file.write(bytes) {
            Ok(0) => bail!("cannot write builder vsock"),
            Ok(count) => bytes = &bytes[count..],
            Err(error) if retry(&error) => {}
            Err(error) => return Err(error).context("write builder vsock"),
        }
    }
    Ok(())
}

pub(super) struct Lanes {
    files: [File; 3],
    frames: [Frame; 3],
    closed: [bool; 3],
    accepted: bool,
    finished: Option<Envelope>,
    send: Vec<u8>,
}

impl Lanes {
    pub(super) fn control(&mut self) -> &mut File {
        &mut self.files[0]
    }

    pub(super) fn send(
        &mut self,
        envelope: &Envelope,
        deadline: Instant,
        allowed: impl Fn() -> bool,
    ) -> Result<()> {
        ensure!(
            !matches!(envelope.body, Some(Body::Log(_) | Body::File(_))),
            "host attempted to send guest data"
        );
        self.send.clear();
        encode_frame(envelope, &mut self.send)?;
        write_nonblocking(&mut self.files[0], &self.send, |file| {
            loop {
                ensure!(allowed(), "KVM control send canceled");
                let remaining = deadline.saturating_duration_since(Instant::now());
                ensure!(!remaining.is_zero(), "builder control send timed out");
                if poll_until(
                    &mut [PollFd::new(file, PollFlags::OUT)],
                    remaining.min(BOOT_POLL),
                )? {
                    ensure!(allowed(), "KVM control send canceled");
                    return Ok(());
                }
            }
        })
    }

    pub(super) fn receive(&mut self, deadline: Instant) -> Result<Option<Envelope>> {
        loop {
            if self.closed[1] && self.closed[2] && self.finished.is_some() {
                return Ok(self.finished.take());
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Ok(None);
            }
            let active = [
                !self.closed[0] && self.finished.is_none(),
                !self.closed[1] && self.accepted,
                !self.closed[2] && self.accepted,
            ];
            let mut fds = self
                .files
                .each_ref()
                .map(|file| PollFd::new(file, PollFlags::IN));
            let mut indices = [0; 3];
            let mut count = 0;
            for (index, active) in active.into_iter().enumerate() {
                if active {
                    fds.swap(count, index);
                    indices[count] = index;
                    count += 1;
                }
            }
            if !poll_until(&mut fds[..count], remaining)? {
                continue;
            }
            let ready = fds.map(|fd| !fd.revents().is_empty());
            for (index, is_ready) in indices[..count].iter().copied().zip(ready) {
                if !is_ready {
                    continue;
                }
                match self.frames[index].read(&mut self.files[index])? {
                    Poll::Pending => {}
                    Poll::Ready(None) => {
                        ensure!(index != 0, "KVM control disconnected before Finished");
                        self.closed[index] = true;
                    }
                    Poll::Ready(Some(message)) => {
                        let valid = match &message.body {
                            Some(Body::Log(_)) => index == 1,
                            Some(Body::File(_)) => index == 2,
                            _ => index == 0,
                        };
                        ensure!(valid, "builder event arrived on the wrong KVM lane");
                        if matches!(message.body, Some(Body::Finished(_))) && self.accepted {
                            // Separate streams can deliver their buffered tails after Finished.
                            self.finished = Some(message);
                        } else {
                            self.accepted |= matches!(message.body, Some(Body::Accepted(_)));
                            return Ok(Some(message));
                        }
                    }
                }
            }
        }
    }
}

#[derive(Default)]
pub(crate) struct Frame {
    prefix: [u8; PREFIX_LEN],
    bytes: usize,
    wire: Vec<u8>,
}

impl Frame {
    pub(crate) fn read(&mut self, input: &mut impl Read) -> Result<Poll<Option<Envelope>>> {
        if self.bytes < PREFIX_LEN {
            match input.read(&mut self.prefix[self.bytes..]) {
                Ok(0) if self.bytes == 0 => return Ok(Poll::Ready(None)),
                Ok(0) => bail!("truncated builder frame prefix"),
                Ok(count) => self.bytes += count,
                Err(error) if retry(&error) => return Ok(Poll::Pending),
                Err(error) => return Err(error).context("read builder frame prefix"),
            }
            if self.bytes < PREFIX_LEN {
                return Ok(Poll::Pending);
            }
            self.wire
                .resize(PREFIX_LEN + frame_body_len(&self.prefix)?, 0);
            self.wire[..PREFIX_LEN].copy_from_slice(&self.prefix);
        }
        if self.bytes < self.wire.len() {
            match input.read(&mut self.wire[self.bytes..]) {
                Ok(0) => bail!("truncated builder frame payload"),
                Ok(count) => self.bytes += count,
                Err(error) if retry(&error) => return Ok(Poll::Pending),
                Err(error) => return Err(error).context("read builder frame payload"),
            }
        }
        if self.bytes != self.wire.len() {
            return Ok(Poll::Pending);
        }
        self.bytes = 0;
        Ok(Poll::Ready(Some(decode_frame(&self.wire)?.0)))
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixStream;

    use obsr_proto::builder::v1::{Accepted, BuildSpec, Finished, Heartbeat, Log};
    use prost::Message as _;

    use super::*;
    use crate::core::{
        PESIGN_HANDOFF_FEATURE, PESIGN_REPACKAGE_FEATURE,
        tests::{RUN, pesign_repackage_spec, project_material_spec, start},
        validate,
    };

    #[test]
    fn local_mode_is_explicit_and_unambiguous() -> Result<()> {
        assert_eq!(local_mode("rdinit=/init obsr.run=service")?, None);
        assert_eq!(local_mode("obsr.local=install")?, Some(LocalMode::Install));
        assert_eq!(local_mode("obsr.local=build")?, Some(LocalMode::Build));
        assert_eq!(local_mode("obsr.local=enter")?, Some(LocalMode::Enter));
        for invalid in [
            "obsr.local",
            "obsr.local=",
            "obsr.local=service",
            "obsr.local=enter obsr.local=enter",
            "obsr.local=enter obsr.local=build",
        ] {
            assert!(local_mode(invalid).is_err(), "{invalid}");
        }
        Ok(())
    }

    #[test]
    fn handshake_requires_the_minor_used_by_the_session() -> Result<()> {
        let mut hello = envelope("run", 1, Body::Hello(Hello::default()));
        check_handshake(&hello, "run")?;
        hello.minor = PROTOCOL_MINOR.wrapping_add(1);
        assert!(check_handshake(&hello, "run").is_err());
        Ok(())
    }

    #[test]
    fn an_old_guest_can_run_baseline_rpm_but_neither_pesign_stage() -> Result<()> {
        let (mut handoff, profile) = project_material_spec(&["_projectcert.crt"]);
        let old_guest = ["input-v1".to_owned()];
        let validate_spec =
            |spec: &BuildSpec| validate(&start(spec.encode_to_vec()), RUN, &profile, 32);
        let baseline = validate_spec(&handoff)?;
        Boot::Service(&baseline).require_features(&old_guest)?;

        handoff
            .required_features
            .push(PESIGN_HANDOFF_FEATURE.into());
        let (repackage, _) = pesign_repackage_spec();
        for (spec, required, other) in [
            (handoff, PESIGN_HANDOFF_FEATURE, PESIGN_REPACKAGE_FEATURE),
            (repackage, PESIGN_REPACKAGE_FEATURE, PESIGN_HANDOFF_FEATURE),
        ] {
            let spec = validate_spec(&spec)?;
            let boot = Boot::Service(&spec);
            assert!(boot.require_features(&old_guest).is_err());
            let mut advertised = vec![old_guest[0].clone(), other.into()];
            assert!(boot.require_features(&advertised).is_err());
            advertised[1] = required.into();
            boot.require_features(&advertised)?;
        }
        Ok(())
    }

    #[test]
    fn lane_proof_is_not_valid_for_another_lane_role_or_run() {
        let key = Secret::new([2; SECRET_LEN]);
        let host = [3; SECRET_LEN];
        let guest = [4; SECRET_LEN];
        let tag = lane_mac(&key, "run", 0, b"guest", &host, &guest)
            .finalize()
            .into_bytes();
        for (run, lane, role) in [
            ("other", 0, &b"guest"[..]),
            ("run", 1, b"guest"),
            ("run", 0, b"host"),
        ] {
            assert!(
                lane_mac(&key, run, lane, role, &host, &guest)
                    .verify_slice(&tag)
                    .is_err()
            );
        }
    }

    #[test]
    fn partial_prefix_and_payload_do_not_lose_frame_progress() -> Result<()> {
        let (socket, mut writer) = UnixStream::pair()?;
        socket.set_nonblocking(true)?;
        let mut reader = File::from(OwnedFd::from(socket));
        let mut frame = Frame::default();
        let mut wire = Vec::new();
        let expected = envelope("run", 2, Body::Heartbeat(Heartbeat {}));
        encode_frame(&expected, &mut wire)?;
        writer.write_all(&wire[..2])?;
        assert!(matches!(frame.read(&mut reader)?, Poll::Pending));
        writer.write_all(&wire[2..PREFIX_LEN + 1])?;
        assert!(matches!(frame.read(&mut reader)?, Poll::Pending));
        writer.write_all(&wire[PREFIX_LEN + 1..])?;
        let Poll::Ready(Some(decoded)) = frame.read(&mut reader)? else {
            bail!("partial builder frame was not retained");
        };
        assert_eq!(decoded, expected);
        Ok(())
    }

    #[test]
    fn finished_does_not_discard_logs_that_arrive_on_the_other_lane() -> Result<()> {
        fn pair() -> Result<(File, UnixStream)> {
            let (socket, peer) = UnixStream::pair()?;
            socket.set_nonblocking(true)?;
            Ok((File::from(OwnedFd::from(socket)), peer))
        }
        fn send(peer: &mut UnixStream, seq: u64, body: Body) -> Result<()> {
            let mut wire = Vec::new();
            encode_frame(&envelope("run", seq, body), &mut wire)?;
            peer.write_all(&wire)?;
            Ok(())
        }
        let (control, mut guest_control) = pair()?;
        let (logs, mut guest_logs) = pair()?;
        let (artifacts, guest_artifacts) = pair()?;
        let mut lanes = Lanes {
            files: [control, logs, artifacts],
            frames: std::array::from_fn(|_| Frame::default()),
            closed: [false; 3],
            accepted: false,
            finished: None,
            send: Vec::new(),
        };
        let deadline = || Instant::now() + Duration::from_millis(100);
        send(
            &mut guest_control,
            2,
            Body::Accepted(Accepted {
                spec_sha256: vec![0; 32],
            }),
        )?;
        assert!(matches!(
            lanes.receive(deadline())?.and_then(|e| e.body),
            Some(Body::Accepted(_))
        ));
        send(
            &mut guest_control,
            3,
            Body::Finished(Finished {
                report: Some(obsr_proto::builder::v1::BuildReport {
                    outcome: obsr_proto::builder::v1::Outcome::InfrastructureFailure as i32,
                    ..Default::default()
                }),
            }),
        )?;
        send(
            &mut guest_logs,
            1,
            Body::Log(Log {
                offset: 0,
                data: b"tail".to_vec(),
            }),
        )?;
        assert!(
            matches!(lanes.receive(deadline())?.and_then(|e| e.body), Some(Body::Log(log)) if log.data == b"tail")
        );
        drop(guest_logs);
        drop(guest_artifacts);
        assert!(matches!(
            lanes.receive(deadline())?.and_then(|e| e.body),
            Some(Body::Finished(_))
        ));
        Ok(())
    }
}
