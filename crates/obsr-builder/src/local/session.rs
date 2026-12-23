// SPDX-License-Identifier: GPL-2.0-or-later

//! Bounded terminal forwarding on the private local-launch transport.

use std::{
    fs::File,
    io::{self, Read, Write},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail, ensure};
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    fs::{OFlags, fcntl_getfl, fcntl_setfl},
    io::Errno,
};

use crate::driver::Cancellation;

/// How the isolated interactive shell terminated.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ShellExit {
    /// The shell exited with this status code.
    Code(i32),
    /// The shell was terminated by this Linux signal number.
    Signal(i32),
}

/// Signals a terminal frontend can explicitly deliver to the foreground job.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PtySignal {
    /// SIGHUP.
    Hangup,
    /// SIGINT.
    Interrupt,
    /// SIGQUIT.
    Quit,
    /// SIGTERM.
    Terminate,
}

/// A terminal frontend event, returned in the order it occurred.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PtyInput {
    /// This many bytes were placed at the beginning of the supplied buffer.
    Data(usize),
    /// The current terminal dimensions, in character cells.
    Resize {
        /// Height.
        rows: u16,
        /// Width.
        cols: u16,
    },
    /// An explicit signal to the terminal's foreground process group.
    Signal(PtySignal),
    /// Send the terminal's EOF character once; subsequent input may contain only controls.
    Eof,
    /// Abandon the entire isolated session, rather than sending terminal EOF.
    Disconnect,
}

/// Nonblocking input and output of a local terminal frontend.
///
/// Both methods must return promptly even if no terminal or downstream consumer
/// is ready. The caller polls again and enforces cancellation independently.
pub trait PtyIo {
    /// Return the next event, filling `buf` for [`PtyInput::Data`].
    ///
    /// # Errors
    /// Return `WouldBlock` if no event is ready, or another I/O error on failure.
    fn try_read(&mut self, buf: &mut [u8]) -> io::Result<PtyInput>;

    /// Consume as much of `buf` as the frontend can accept without blocking.
    ///
    /// # Errors
    /// Return `WouldBlock` if no bytes can be accepted yet, or another I/O error
    /// on failure. A zero-byte write of nonempty data is a disconnection.
    fn try_write(&mut self, buf: &[u8]) -> io::Result<usize>;
}

const HEADER: usize = 3;
pub(crate) const DATA_LIMIT: usize = 4096;
const DATA: u8 = 1;
const RESIZE: u8 = 2;
const SIGNAL: u8 = 3;
const EOF: u8 = 4;
const EXIT_CODE: u8 = 5;
const EXIT_SIGNAL: u8 = 6;
const POLL_INTERVAL: Duration = Duration::from_millis(10);

pub(crate) enum Frame<'a> {
    Data(&'a [u8]),
    Resize { rows: u16, cols: u16 },
    Signal(PtySignal),
    Eof,
    Exit(ShellExit),
}

pub(crate) struct Receiver {
    buf: [u8; HEADER + DATA_LIMIT],
    filled: usize,
    end: usize,
}

impl Receiver {
    pub(crate) const fn new() -> Self {
        Self {
            buf: [0; HEADER + DATA_LIMIT],
            filled: 0,
            end: HEADER,
        }
    }

    pub(crate) fn ready(&self) -> bool {
        self.filled == self.end
    }

    // Read no more than one frame, so a blocked consumer backpressures the sender.
    pub(crate) fn read(&mut self, input: &mut dyn Read) -> Result<bool> {
        let Some(count) = nonblocking(input.read(&mut self.buf[self.filled..self.end]))? else {
            return Ok(false);
        };
        ensure!(count > 0, "PTY transport closed before the session ended");
        self.filled += count;
        if self.filled == HEADER {
            let [tag, high, low] = self.buf[..HEADER].try_into()?;
            let len = usize::from(u16::from_be_bytes([high, low]));
            ensure!(
                match tag {
                    DATA => (1..=DATA_LIMIT).contains(&len),
                    RESIZE | EXIT_CODE | EXIT_SIGNAL => len == 4,
                    SIGNAL => len == 1,
                    EOF => len == 0,
                    _ => false,
                },
                "invalid PTY frame tag or length"
            );
            self.end += len;
        }
        Ok(true)
    }

    pub(crate) fn frame(&self) -> Result<Frame<'_>> {
        let payload = &self.buf[HEADER..self.end];
        Ok(match self.buf[0] {
            DATA => Frame::Data(payload),
            RESIZE => Frame::Resize {
                rows: u16::from_be_bytes(payload[..2].try_into()?),
                cols: u16::from_be_bytes(payload[2..].try_into()?),
            },
            SIGNAL => Frame::Signal(match payload[0] {
                1 => PtySignal::Hangup,
                2 => PtySignal::Interrupt,
                3 => PtySignal::Quit,
                4 => PtySignal::Terminate,
                _ => bail!("invalid PTY signal"),
            }),
            EOF => Frame::Eof,
            tag @ (EXIT_CODE | EXIT_SIGNAL) => {
                let status = i32::from_be_bytes(payload.try_into()?);
                Frame::Exit(match tag {
                    EXIT_CODE if (0..=255).contains(&status) => ShellExit::Code(status),
                    EXIT_SIGNAL if (1..=64).contains(&status) => ShellExit::Signal(status),
                    _ => bail!("invalid PTY exit status"),
                })
            }
            _ => bail!("invalid PTY frame tag"),
        })
    }

    pub(crate) fn consume(&mut self) {
        self.filled = 0;
        self.end = HEADER;
    }
}

pub(crate) struct Sender {
    buf: [u8; HEADER + DATA_LIMIT],
    start: usize,
    end: usize,
}

impl Sender {
    pub(crate) const fn new() -> Self {
        Self {
            buf: [0; HEADER + DATA_LIMIT],
            start: 0,
            end: 0,
        }
    }

    pub(crate) fn empty(&self) -> bool {
        self.start == self.end
    }

    pub(crate) fn data_buffer(&mut self) -> &mut [u8] {
        &mut self.buf[HEADER..]
    }

    pub(crate) fn data(&mut self, len: usize) -> Result<()> {
        ensure!((1..=DATA_LIMIT).contains(&len), "invalid PTY data length");
        self.header(DATA, len)
    }

    fn control(&mut self, tag: u8, payload: &[u8]) -> Result<()> {
        self.buf[HEADER..HEADER + payload.len()].copy_from_slice(payload);
        self.header(tag, payload.len())
    }

    fn header(&mut self, tag: u8, len: usize) -> Result<()> {
        let [high, low] = u16::try_from(len)?.to_be_bytes();
        self.buf[..HEADER].copy_from_slice(&[tag, high, low]);
        self.start = 0;
        self.end = HEADER + len;
        Ok(())
    }

    pub(crate) fn flush(&mut self, output: &mut dyn Write) -> io::Result<bool> {
        let Some(count) = nonblocking(output.write(&self.buf[self.start..self.end]))? else {
            return Ok(false);
        };
        if count == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        self.start += count;
        Ok(true)
    }
}

pub(crate) fn exit_frame(status: ShellExit) -> [u8; HEADER + 4] {
    let (tag, status) = match status {
        ShellExit::Code(status) => (EXIT_CODE, status),
        ShellExit::Signal(status) => (EXIT_SIGNAL, status),
    };
    let [a, b, c, d] = status.to_be_bytes();
    [tag, 0, 4, a, b, c, d]
}

pub(crate) fn nonblocking<T>(result: io::Result<T>) -> io::Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
            ) =>
        {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

// The callers pass private files (or clones of the same private socket).
// In particular this must never modify the flags of a user's actual terminal.
pub(crate) struct Nonblocking<'a> {
    file: &'a File,
    restore: Option<OFlags>,
}

impl<'a> Nonblocking<'a> {
    pub(crate) fn new(file: &'a File) -> Result<Self> {
        let flags = fcntl_getfl(file)?;
        let restore = if flags.contains(OFlags::NONBLOCK) {
            None
        } else {
            fcntl_setfl(file, flags | OFlags::NONBLOCK)?;
            Some(flags)
        };
        Ok(Self { file, restore })
    }
}

impl Drop for Nonblocking<'_> {
    fn drop(&mut self) {
        if let Some(flags) = self.restore {
            let _ = fcntl_setfl(self.file, flags);
        }
    }
}

pub(crate) fn poll_io(fds: &mut [PollFd<'_>], deadline: Instant, progress: bool) -> Result<()> {
    let wait = if progress {
        Duration::ZERO
    } else {
        POLL_INTERVAL.min(deadline.saturating_duration_since(Instant::now()))
    };
    let timeout = Timespec::try_from(wait)?;
    match poll(fds, Some(&timeout)) {
        Ok(_) | Err(Errno::INTR) => Ok(()),
        Err(error) => Err(error).context("poll PTY transport"),
    }
}

pub(super) fn enter(
    mut read: &File,
    mut write: &File,
    tty: &mut dyn PtyIo,
    cancellation: &Cancellation,
    deadline: Instant,
) -> Result<ShellExit> {
    let _read = Nonblocking::new(read)?;
    let _write = Nonblocking::new(write)?;
    let mut incoming = Receiver::new();
    let mut outgoing = Sender::new();
    let mut delivered = 0;
    let mut eof = false;
    let mut write_closed = false;

    loop {
        ensure!(cancellation.reason().is_none(), "PTY session cancelled");
        ensure!(Instant::now() < deadline, "PTY session timed out");

        let mut progress = false;
        if !incoming.ready() {
            progress |= incoming.read(&mut read)?;
        }
        if incoming.ready() {
            match incoming.frame()? {
                Frame::Data(bytes) => {
                    if let Some(count) = nonblocking(tty.try_write(&bytes[delivered..]))? {
                        ensure!(
                            (1..=bytes.len() - delivered).contains(&count),
                            "invalid terminal write or terminal disconnected"
                        );
                        delivered += count;
                        if delivered == bytes.len() {
                            delivered = 0;
                            incoming.consume();
                        }
                        progress = true;
                    }
                }
                Frame::Exit(status) => return Ok(status),
                _ => bail!("unexpected PTY guest frame"),
            }
        }

        if !write_closed {
            if outgoing.empty()
                && let Some(event) = nonblocking(tty.try_read(outgoing.data_buffer()))?
            {
                match event {
                    PtyInput::Data(len) => {
                        ensure!(!eof, "terminal sent data after EOF");
                        outgoing.data(len)?;
                    }
                    PtyInput::Resize { rows, cols } => {
                        let [rh, rl] = rows.to_be_bytes();
                        let [ch, cl] = cols.to_be_bytes();
                        outgoing.control(RESIZE, &[rh, rl, ch, cl])?;
                    }
                    PtyInput::Signal(signal) => outgoing.control(
                        SIGNAL,
                        &[match signal {
                            PtySignal::Hangup => 1,
                            PtySignal::Interrupt => 2,
                            PtySignal::Quit => 3,
                            PtySignal::Terminate => 4,
                        }],
                    )?,
                    PtyInput::Eof => {
                        ensure!(!eof, "duplicate terminal EOF");
                        eof = true;
                        outgoing.control(EOF, &[])?;
                    }
                    PtyInput::Disconnect => bail!("terminal disconnected"),
                }
            }
            if !outgoing.empty() {
                match outgoing.flush(&mut write) {
                    Ok(wrote) => progress |= wrote,
                    Err(error)
                        if matches!(
                            error.kind(),
                            io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
                        ) =>
                    {
                        // A final status can already be queued in the opposite direction.
                        write_closed = true;
                        progress = true;
                    }
                    Err(error) => return Err(error).context("send terminal input"),
                }
            }
        }

        if progress {
            continue;
        }
        let mut fds = [
            PollFd::new(read, PollFlags::empty()),
            PollFd::new(write, PollFlags::empty()),
        ];
        let mut count = 0;
        if !incoming.ready() {
            fds[count] = PollFd::new(read, PollFlags::IN);
            count += 1;
        }
        if !write_closed && !outgoing.empty() {
            fds[count] = PollFd::new(write, PollFlags::OUT);
            count += 1;
        }
        poll_io(&mut fds[..count], deadline, false)?;
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::VecDeque, os::fd::OwnedFd, os::unix::net::UnixStream, thread};

    use obsr_proto::builder::v1::StopReason;

    use super::*;

    fn socket_pair() -> (File, UnixStream) {
        let (host, guest) = UnixStream::pair().expect("private test socket pair");
        (File::from(OwnedFd::from(host)), guest)
    }

    #[derive(Default)]
    struct Terminal<'a> {
        input: VecDeque<PtyInput>,
        output: Vec<u8>,
        cancel_on_write: Option<&'a Cancellation>,
    }

    impl PtyIo for Terminal<'_> {
        fn try_read(&mut self, buf: &mut [u8]) -> io::Result<PtyInput> {
            let event = self.input.pop_front().ok_or(io::ErrorKind::WouldBlock)?;
            if let PtyInput::Data(count) = event {
                buf[..count].fill(b'x');
            }
            Ok(event)
        }

        fn try_write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if let Some(cancel) = self.cancel_on_write {
                cancel.stop(StopReason::Timeout);
                return Err(io::ErrorKind::WouldBlock.into());
            }
            self.output.push(buf[0]);
            Ok(1)
        }
    }

    #[test]
    fn terminal_data_is_delivered_in_order_before_status_even_on_partial_writes() {
        for status in [ShellExit::Code(130), ShellExit::Signal(libc::SIGINT)] {
            let (host, mut guest) = socket_pair();
            guest.write_all(&[DATA, 0, 3, 0, 0xff, 1]).expect("data");
            guest.write_all(&exit_frame(status)).expect("status");
            drop(guest);

            let mut terminal = Terminal::default();
            let result = enter(
                &host,
                &host,
                &mut terminal,
                &Cancellation::default(),
                Instant::now() + Duration::from_secs(1),
            )
            .expect("complete terminal session");
            assert_eq!(terminal.output, [0, 0xff, 1]);
            assert_eq!(result, status);
        }
    }

    #[test]
    fn disconnect_mid_frame_does_not_report_exit_or_deliver_partial_data() {
        let (host, mut guest) = socket_pair();
        guest.write_all(&[DATA, 0, 3, 0xff]).expect("partial frame");
        drop(guest);

        let mut terminal = Terminal::default();
        let error = enter(
            &host,
            &host,
            &mut terminal,
            &Cancellation::default(),
            Instant::now() + Duration::from_secs(1),
        )
        .expect_err("partial data is not a successful exit");
        assert!(error.to_string().contains("transport closed"));
        assert!(terminal.output.is_empty());
    }

    #[test]
    fn cancellation_is_observed_while_terminal_output_is_blocked() {
        let (host, mut guest) = socket_pair();
        guest.write_all(&[DATA, 0, 1, b'a']).expect("data");
        let cancel = Cancellation::default();
        let mut terminal = Terminal {
            cancel_on_write: Some(&cancel),
            ..Terminal::default()
        };
        let error = enter(
            &host,
            &host,
            &mut terminal,
            &cancel,
            Instant::now() + Duration::from_secs(1),
        )
        .expect_err("session cancelled with blocked terminal");
        assert!(error.to_string().contains("session cancelled"));
    }

    #[test]
    fn fragmented_control_frames_and_oversized_payloads_are_handled() {
        let mut receiver = Receiver::new();
        for byte in [RESIZE, 0, 4, 0, 24, 0, 80] {
            assert!(receiver.read(&mut &[byte][..]).expect("resize byte"));
        }
        assert!(matches!(
            receiver.frame().expect("resize"),
            Frame::Resize { rows: 24, cols: 80 }
        ));
        receiver.consume();
        let [high, low] = u16::try_from(DATA_LIMIT + 1)
            .expect("wire bound")
            .to_be_bytes();
        receiver
            .read(&mut &[DATA, high, low][..])
            .expect_err("oversized frames are rejected from their header");
    }

    #[test]
    fn frontend_events_arrive_at_guest_in_order() {
        let (host, mut guest) = socket_pair();
        guest
            .set_read_timeout(Some(Duration::from_secs(1)))
            .expect("bound test peer read");
        thread::scope(|scope| {
            let peer = scope.spawn(move || {
                let mut receiver = Receiver::new();
                for kind in 0..4 {
                    while !receiver.ready() {
                        assert!(receiver.read(&mut guest).expect("frontend frame"));
                    }
                    assert!(match receiver.frame().expect("decoded frontend frame") {
                        Frame::Resize { rows: 35, cols: 95 } => kind == 0,
                        Frame::Data(b"xx") => kind == 1,
                        Frame::Signal(PtySignal::Quit) => kind == 2,
                        Frame::Eof => kind == 3,
                        _ => false,
                    });
                    receiver.consume();
                }
                guest
                    .write_all(&exit_frame(ShellExit::Code(0)))
                    .expect("send status");
            });
            let mut terminal = Terminal {
                input: VecDeque::from([
                    PtyInput::Resize { rows: 35, cols: 95 },
                    PtyInput::Data(2),
                    PtyInput::Signal(PtySignal::Quit),
                    PtyInput::Eof,
                ]),
                ..Terminal::default()
            };
            enter(
                &host,
                &host,
                &mut terminal,
                &Cancellation::default(),
                Instant::now() + Duration::from_secs(1),
            )
            .expect("complete session after frontend EOF");
            peer.join().expect("verify inbound frames");
        });
    }
}
