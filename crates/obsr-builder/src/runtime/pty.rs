// SPDX-License-Identifier: GPL-2.0-or-later

use std::{
    fs::File,
    io::{self, Read, Write},
    os::unix::process::ExitStatusExt,
    path::Path,
    process::{Child, Command, Stdio},
    time::Instant,
};

use anyhow::{Context, Result, bail, ensure};
use rustix::{
    event::{PollFd, PollFlags},
    fs::{Gid, Mode, OFlags, Uid, fchown, open},
    io::Errno,
    process::{Pid, Signal, kill_process_group},
    pty::{OpenptFlags, ioctl_tiocgptpeer, unlockpt},
    termios::{SpecialCodeIndex, Winsize, tcgetattr, tcgetpgrp, tcsetwinsize},
};

use super::{BUILD_GID, BUILD_UID, guest::ToolLauncher, isolation};
use crate::local::{
    PtySignal, ShellExit,
    session::{Frame, Nonblocking, Receiver, Sender, exit_frame, nonblocking, poll_io},
};

pub(super) fn run(
    input: File,
    output: File,
    root: &Path,
    launcher: &ToolLauncher,
    deadline: Instant,
) -> Result<ShellExit> {
    let _input = Nonblocking::new(&input)?;
    let _output = Nonblocking::new(&output)?;
    ensure!(Instant::now() < deadline, "PTY session timed out");
    let (master, slave) = open_pty(root)?;
    let mut shell = Command::new("/usr/bin/chroot");
    shell
        .arg(format!("--userspec={BUILD_UID}:{BUILD_GID}"))
        .arg(format!("--groups={BUILD_GID}"))
        .arg(root)
        .args(["/bin/sh", "-i"]);
    let mut command = launcher.wrap_pty(&shell);
    command
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LANG", "C.UTF-8")
        .env("TERM", "xterm")
        .env("HOME", "/")
        .env("USER", "obsrbuild")
        .env("LOGNAME", "obsrbuild")
        .env("SHELL", "/bin/sh")
        .stdin(launcher.stdin())
        .stdout(Stdio::from(slave.try_clone()?))
        .stderr(Stdio::from(slave));

    let mut child = command.spawn().context("launch isolated shell")?;
    // Command retains its stdio descriptors after spawn. Drop all slave copies
    // now so the master can observe the end of output when the shell exits.
    drop(command);

    let result = launcher
        .release(&mut child)
        .and_then(|()| bridge(&input, &output, &master, &mut child, deadline));
    if let Err(error) = result {
        // Reap every descendant, including job-control groups and programs
        // that detached from the shell. The isolation boundary is PID-private.
        isolation::reap_children().with_context(|| format!("clean up failed PTY: {error:#}"))?;
        return Err(error);
    }
    result
}

pub(super) fn write_exit(mut output: &File, status: ShellExit, deadline: Instant) -> Result<()> {
    let _output = Nonblocking::new(output)?;
    let frame = exit_frame(status);
    let mut remaining = frame.as_slice();
    while !remaining.is_empty() {
        ensure!(Instant::now() < deadline, "PTY exit status write timed out");
        match nonblocking(output.write(remaining))? {
            Some(0) => return Err(io::Error::from(io::ErrorKind::WriteZero).into()),
            Some(count) => remaining = &remaining[count..],
            None => poll_io(&mut [PollFd::new(output, PollFlags::OUT)], deadline, false)?,
        }
    }
    Ok(())
}

fn open_pty(root: &Path) -> Result<(File, File)> {
    let master = File::from(
        open(
            root.join("dev/pts/ptmx"),
            OFlags::RDWR | OFlags::NOCTTY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .context("open isolated devpts master")?,
    );
    unlockpt(&master).context("unlock isolated PTY")?;
    let slave = File::from(
        ioctl_tiocgptpeer(
            &master,
            OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC,
        )
        .context("open isolated devpts slave")?,
    );
    fchown(
        &slave,
        Some(Uid::from_raw(BUILD_UID)),
        Some(Gid::from_raw(BUILD_GID)),
    )
    .context("set isolated PTY ownership")?;
    resize(&master, 24, 80)?;
    Ok((master, slave))
}

fn resize(master: &File, rows: u16, cols: u16) -> io::Result<()> {
    tcsetwinsize(
        master,
        Winsize {
            ws_row: rows,
            ws_col: cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        },
    )?;
    Ok(())
}

fn signal(master: &File, signal: PtySignal) -> io::Result<bool> {
    let signal = match signal {
        PtySignal::Hangup => Signal::HUP,
        PtySignal::Interrupt => Signal::INT,
        PtySignal::Quit => Signal::QUIT,
        PtySignal::Terminate => Signal::TERM,
    };
    // Get the foreground group, which can differ from the interactive shell's
    // group when job control is active.
    let group = match tcgetpgrp(master) {
        Ok(group) => group,
        // The launch helper may not have attached the controlling tty yet.
        Err(Errno::OPNOTSUPP) => return Ok(false),
        Err(error) => return Err(error.into()),
    };
    if group == Pid::INIT {
        return Err(io::Error::other(
            "invalid terminal foreground process group",
        ));
    }
    match kill_process_group(group, signal) {
        Ok(()) | Err(Errno::SRCH) => Ok(true),
        Err(error) => Err(error.into()),
    }
}

fn eof_character(master: &File) -> io::Result<u8> {
    Ok(tcgetattr(master)?.special_codes[SpecialCodeIndex::VEOF])
}

fn terminal_gone(error: &io::Error) -> bool {
    matches!(error.raw_os_error(), Some(libc::EIO | libc::ENOTTY))
}

fn bridge(
    mut input: &File,
    mut output: &File,
    mut master: &File,
    child: &mut Child,
    deadline: Instant,
) -> Result<ShellExit> {
    let mut incoming = Receiver::new();
    let mut outgoing = Sender::new();
    let mut delivered = 0;
    let mut eof = false;
    let mut master_closed = false;
    let mut status = None;

    loop {
        ensure!(Instant::now() < deadline, "PTY session timed out");
        if status.is_none()
            && let Some(exit) = child.try_wait()?
        {
            isolation::reap_children()?;
            status = Some(match (exit.code(), exit.signal()) {
                (Some(code), _) => ShellExit::Code(code),
                (_, Some(signal)) => ShellExit::Signal(signal),
                _ => bail!("shell returned no exit code or signal"),
            });
        }
        if master_closed
            && outgoing.empty()
            && let Some(status) = status
        {
            return Ok(status);
        }

        let mut progress = false;
        if outgoing.empty() && !master_closed {
            match nonblocking(master.read(outgoing.data_buffer())) {
                Ok(Some(0)) => master_closed = true,
                Ok(Some(count)) => {
                    outgoing.data(count)?;
                    progress = true;
                }
                Ok(None) => {}
                Err(error) if terminal_gone(&error) => master_closed = true,
                Err(error) => return Err(error).context("read isolated terminal"),
            }
        }
        if !outgoing.empty() {
            progress |= outgoing
                .flush(&mut output)
                .context("send terminal output")?;
        }

        let mut wait_master_write = false;
        if status.is_none() && !master_closed {
            if !incoming.ready() {
                progress |= incoming.read(&mut input)?;
            }
            if incoming.ready() {
                let result = match incoming.frame()? {
                    Frame::Data(bytes) => {
                        ensure!(!eof, "terminal data after EOF");
                        wait_master_write = true;
                        nonblocking(master.write(&bytes[delivered..])).map(|count| {
                            if let Some(count) = count {
                                delivered += count;
                                progress |= count != 0;
                            }
                            delivered == bytes.len()
                        })
                    }
                    Frame::Resize { rows, cols } => resize(master, rows, cols).map(|()| true),
                    Frame::Signal(event) => signal(master, event),
                    Frame::Eof => {
                        ensure!(!eof, "duplicate terminal EOF");
                        wait_master_write = true;
                        eof_character(master)
                            .and_then(|byte| nonblocking(master.write(&[byte])))
                            .map(|count| {
                                eof = count == Some(1);
                                eof
                            })
                    }
                    Frame::Exit(_) => bail!("unexpected PTY host frame"),
                };
                match result {
                    Ok(true) => {
                        incoming.consume();
                        delivered = 0;
                        progress = true;
                    }
                    Ok(false) => {}
                    // A concurrent shell exit does not turn an otherwise
                    // successful session into a terminal input error.
                    Err(error) if terminal_gone(&error) => incoming.consume(),
                    Err(error) => return Err(error).context("write isolated terminal"),
                }
            }
        }

        let input_events = if status.is_none() && !master_closed && !incoming.ready() {
            PollFlags::IN | PollFlags::RDHUP
        } else {
            PollFlags::RDHUP
        };
        let output_events = if outgoing.empty() {
            PollFlags::empty()
        } else {
            PollFlags::OUT
        };
        let mut terminal_events = PollFlags::empty();
        if outgoing.empty() {
            terminal_events |= PollFlags::IN;
        }
        if wait_master_write && incoming.ready() {
            terminal_events |= PollFlags::OUT;
        }
        let mut fds = [
            PollFd::new(input, input_events),
            PollFd::new(output, output_events),
            PollFd::new(master, terminal_events),
        ];
        // Monitor peer shutdown even with a full terminal-input frame. Omit
        // the master when it cannot do work, since POLLHUP is level-triggered.
        let count = if master_closed || terminal_events.is_empty() {
            2
        } else {
            3
        };
        poll_io(&mut fds[..count], deadline, progress)?;
        ensure!(
            !fds[0]
                .revents()
                .intersects(PollFlags::HUP | PollFlags::RDHUP | PollFlags::ERR | PollFlags::NVAL)
                && !fds[1]
                    .revents()
                    .intersects(PollFlags::HUP | PollFlags::ERR | PollFlags::NVAL),
            "PTY peer disconnected"
        );
    }
}
