// SPDX-License-Identifier: GPL-2.0-or-later

use std::{
    fs::{self, File},
    os::{
        fd::AsRawFd,
        unix::fs::{FileTypeExt, MetadataExt},
    },
    path::Path,
    thread,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use obsr_proto::builder::v1::{
    Phase, Pressure, PressureStall, Sample, SampleKind, SampleProvenance,
};
use rustix::{
    fs::{OFlags, fcntl_getfl, major, minor, statvfs},
    io::{Errno, FdFlags, fcntl_getfd},
    process::{Pid, PidfdFlags, Signal, WaitOptions, pidfd_open, pidfd_send_signal, wait},
};

use crate::{
    core::Budget,
    local::{LocalMode, LocalStart},
};

pub(super) const CGROUP: &str = "/sys/fs/cgroup";
pub(super) const DEVICES: [(&str, u32, u32); 5] = [
    ("null", 1, 3),
    ("zero", 1, 5),
    ("random", 1, 8),
    ("urandom", 1, 9),
    ("tty", 5, 0),
];

pub(super) fn link_process_descriptors(root: &Path) -> Result<()> {
    // Package shell tools use /dev/fd for process substitution. Its target is
    // always the private PID namespace's read-only proc mount.
    let link = root.join("dev/fd");
    let target = Path::new("/proc/self/fd");
    match std::os::unix::fs::symlink(target, &link) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            ensure!(fs::read_link(link)? == target, "invalid buildroot /dev/fd");
            Ok(())
        }
        Err(error) => Err(error).context("create buildroot /dev/fd"),
    }
}

pub(super) fn preflight(
    root: &Path,
    objects: Option<&File>,
    budget: Budget,
    local: Option<LocalStart>,
    arch_install: bool,
) -> Result<()> {
    ensure!(
        root == Path::new("/buildroot") && std::process::id() == 1,
        "runner requires a dedicated PID namespace and fixed root"
    );
    let status = fs::read_to_string("/proc/self/status")?;
    let status_value = |key: &str| {
        status
            .lines()
            .find_map(|line| line.strip_prefix(key))
            .map(str::trim)
    };
    ensure!(
        status_value("NoNewPrivs:") == Some("1"),
        "no_new_privs is not active"
    );
    // CHOWN, DAC_OVERRIDE, FOWNER, KILL, SETGID, SETUID and SYS_CHROOT only.
    const ALLOWED: u64 = 0x4_00eb;
    const SETFCAP: u64 = 1 << 31;
    let allowed = ALLOWED | if arch_install { SETFCAP } else { 0 };
    for key in ["CapPrm:", "CapEff:", "CapBnd:", "CapAmb:", "CapInh:"] {
        let caps = u64::from_str_radix(status_value(key).context("missing capability state")?, 16)?;
        ensure!(
            caps & !allowed == 0
                && (caps & SETFCAP != 0 || !arch_install || !matches!(key, "CapPrm:" | "CapEff:"))
                && (!matches!(key, "CapAmb:" | "CapInh:") || caps & SETFCAP == 0),
            "unexpected runner capability in {key}"
        );
    }
    if let Some(objects) = objects {
        ensure!(
            fcntl_getfl(objects)?.intersection(OFlags::ACCMODE) == OFlags::RDONLY
                && fcntl_getfd(objects)?.contains(FdFlags::CLOEXEC),
            "object file must be read-only and close-on-exec"
        );
    }
    // Collect paths, not DirEntry values: they retain the directory FD on Linux.
    let fd_paths = fs::read_dir("/proc/self/fd")?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<std::io::Result<Vec<_>>>()?;
    for path in fd_paths {
        let fd: i32 = path
            .file_name()
            .and_then(std::ffi::OsStr::to_str)
            .context("invalid FD filename")?
            .parse()?;
        ensure!(
            fd <= 2
                || objects.is_some_and(|objects| fd == objects.as_raw_fd())
                || fs::read_link(path).is_err_and(|err| err.kind() == std::io::ErrorKind::NotFound),
            "unexpected inherited descriptor {fd}"
        );
    }
    for fd in 0..=2 {
        let kind = fs::metadata(format!("/proc/self/fd/{fd}"))?.file_type();
        ensure!(kind.is_fifo(), "runner stdio must use private pipes");
    }
    let interfaces = fs::read_to_string("/proc/net/dev")?;
    ensure!(
        interfaces.lines().skip(2).all(|line| line
            .split_once(':')
            .is_some_and(|(name, _)| name.trim() == "lo")),
        "network namespace exposes a non-loopback interface"
    );
    ensure!(
        fs::read_to_string("/proc/self/cgroup")?.trim() == "0::/",
        "dedicated cgroup namespace required"
    );
    let cpu = fs::read_to_string(format!("{CGROUP}/cpu.max"))?;
    let mut fields = cpu.split_whitespace();
    let quota: u64 = fields.next().context("missing CPU quota")?.parse()?;
    let period: u64 = fields.next().context("missing CPU period")?.parse()?;
    ensure!(
        period != 0
            && u128::from(quota) * 1000 == u128::from(period) * u128::from(budget.cpu_limit_millis),
        "CPU ceiling does not match build budget"
    );
    ensure!(
        cgroup_number(CGROUP, "memory.max") == Some(budget.memory_bytes),
        "memory ceiling does not match build budget"
    );
    ensure!(
        cgroup_number(CGROUP, "memory.swap.max") == Some(0),
        "runner swap is not disabled"
    );
    ensure!(
        cgroup_number(CGROUP, "pids.max").is_some_and(|max| (2..=4096).contains(&max)),
        "missing bounded process budget"
    );
    let mounts = fs::read_to_string("/proc/self/mountinfo")?;
    let mut root_mount = false;
    let mut proc_mount = false;
    let mut outer_mount = false;
    let mut object_mount = false;
    let mut private_pty = false;
    let mut temporary_mounts = 0;
    for line in mounts.lines() {
        let (identity, filesystem) = line.split_once(" - ").context("invalid mount info")?;
        let parts: Vec<_> = identity.split_ascii_whitespace().collect();
        let [_, _, _, _, path, options, propagation @ ..] = parts.as_slice() else {
            anyhow::bail!("incomplete mount info");
        };
        let has = |option: &str| options.split(',').any(|value| value == option);
        ensure!(
            !propagation
                .iter()
                .any(|field| field.starts_with("shared:") || field.starts_with("master:")),
            "mounts must not share propagation"
        );
        let fs_type = filesystem
            .split_ascii_whitespace()
            .next()
            .context("missing filesystem type")?;
        match *path {
            "/" => outer_mount = has("ro"),
            "/objects" => {
                ensure!(objects.is_some() && has("ro"), "unexpected object mount");
                object_mount = true;
            }
            "/sys/fs/cgroup" => ensure!(
                has("ro") && fs_type == "cgroup2",
                "writable or non-v2 cgroup mount"
            ),
            "/buildroot" => {
                root_mount = (local.is_some() || fs_type == "tmpfs")
                    && has("rw")
                    && has("nosuid")
                    && has("nodev")
                    && !has("noexec")
            }
            "/buildroot/proc" => {
                proc_mount =
                    fs_type == "proc" && has("ro") && has("nosuid") && has("nodev") && has("noexec")
            }
            "/buildroot/dev/pts" => {
                private_pty = fs_type == "devpts"
                    && has("nosuid")
                    && has("noexec")
                    && fs::metadata(path)?.dev() != fs::metadata("/dev/pts")?.dev();
            }
            "/buildroot/dev/shm" | "/buildroot/run" => {
                let capacity = statvfs(*path)?;
                ensure!(
                    fs_type == "tmpfs"
                        && has("nosuid")
                        && has("nodev")
                        && has("noexec")
                        && capacity
                            .f_blocks
                            .checked_mul(capacity.f_frsize)
                            .is_some_and(|bytes| bytes <= 16 * 1024 * 1024),
                    "unbounded temporary mount at {path}"
                );
                temporary_mounts += 1;
            }
            path if path.starts_with("/buildroot/dev/") => {
                let name = path
                    .strip_prefix("/buildroot/dev/")
                    .context("unknown device")?;
                let (_, expected_major, expected_minor) = DEVICES
                    .iter()
                    .find(|(device, ..)| *device == name)
                    .context("unexpected device mount")?;
                let meta = fs::symlink_metadata(path)?;
                ensure!(
                    meta.file_type().is_char_device()
                        && major(meta.rdev()) == *expected_major
                        && minor(meta.rdev()) == *expected_minor,
                    "incorrect device for {name}"
                );
            }
            path if path.starts_with("/buildroot/") => {
                anyhow::bail!("unexpected mount in buildroot: {path}")
            }
            _ => {}
        }
    }
    ensure!(
        outer_mount
            && root_mount
            && object_mount == objects.is_some()
            && proc_mount
            && private_pty
            && temporary_mounts == 2,
        "required isolation mounts not found"
    );
    let pid_namespace = fs::read_link("/proc/self/ns/pid")?;
    ensure!(
        fs::read_link("/proc/1/ns/pid")? == pid_namespace
            && fs::read_link("/buildroot/proc/1/ns/pid")? == pid_namespace,
        "proc mounts do not expose the runner PID namespace"
    );
    if local.is_none_or(|start| start.mode == LocalMode::Install) {
        require_fresh_root(root)?;
    }
    if let Some(local) = local {
        ensure!(
            local.stamp.root_bytes == budget.disk_bytes,
            "local container root size disagrees with the build budget"
        );
        let meta = fs::symlink_metadata(root)?;
        ensure!(
            meta.is_dir()
                && meta.uid() == rustix::process::geteuid().as_raw()
                && meta.mode() & 0o022 == 0,
            "local container root must have trusted directory ownership"
        );
    }
    ensure!(
        fs::read_link("/buildroot/dev/ptmx")? == Path::new("pts/ptmx"),
        "buildroot ptmx is not bound to its devpts instance"
    );
    ensure!(
        fs::metadata("/buildroot/dev/null")?
            .file_type()
            .is_char_device(),
        "private /dev/null is missing"
    );
    let capacity = statvfs(root)?;
    ensure!(
        capacity.f_blocks.checked_mul(capacity.f_frsize) == Some(budget.disk_bytes),
        "buildroot capacity does not match build budget"
    );
    Ok(())
}

pub(super) fn require_fresh_root(root: &Path) -> Result<()> {
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        ensure!(
            entry.file_type()?.is_dir()
                && matches!(entry.file_name().to_str(), Some("proc" | "dev" | "run")),
            "buildroot is not fresh"
        );
    }
    Ok(())
}

fn cgroup_number(cgroup: &str, key: &str) -> Option<u64> {
    fs::read_to_string(Path::new(cgroup).join(key))
        .ok()?
        .trim()
        .parse()
        .ok()
}

fn cgroup_field(cgroup: &str, file: &str, field: &str) -> Option<u64> {
    counter(
        &fs::read_to_string(Path::new(cgroup).join(file)).ok()?,
        field,
    )
}

fn counter(contents: &str, field: &str) -> Option<u64> {
    contents.lines().find_map(|line| {
        let (key, value) = line.split_once(' ')?;
        (key == field).then(|| value.trim().parse().ok()).flatten()
    })
}

fn cgroup_pressure(cgroup: &Path, file: &str) -> Option<Pressure> {
    let contents = fs::read_to_string(cgroup.join(file)).ok()?;
    let mut pressure = Pressure::default();
    for line in contents.lines() {
        let mut fields = line.split_ascii_whitespace();
        let counter = match fields.next() {
            Some("some") => &mut pressure.some_usec,
            Some("full") => &mut pressure.full_usec,
            _ => continue,
        };
        *counter = fields
            .find_map(|field| field.strip_prefix("total="))
            .and_then(|value| value.parse().ok());
    }
    (pressure.some_usec.is_some() || pressure.full_usec.is_some()).then_some(pressure)
}

pub(super) fn sample(
    cgroup: Option<&str>,
    root: &Path,
    started: Instant,
    phase: Option<Phase>,
    kind: SampleKind,
) -> Sample {
    let root_usage = statvfs(root).ok().and_then(|stat| {
        stat.f_blocks
            .checked_sub(stat.f_bfree)?
            .checked_mul(stat.f_frsize)
    });
    let memory_events =
        cgroup.and_then(|path| fs::read_to_string(Path::new(path).join("memory.events")).ok());
    let psi = cgroup.map(Path::new).map(|path| PressureStall {
        cpu: cgroup_pressure(path, "cpu.pressure"),
        memory: cgroup_pressure(path, "memory.pressure"),
        io: cgroup_pressure(path, "io.pressure"),
    });
    Sample {
        memory_peak_bytes: cgroup.and_then(|path| cgroup_number(path, "memory.peak")),
        memory_working_set_bytes: cgroup.and_then(|path| {
            cgroup_number(path, "memory.current")
                .zip(cgroup_field(path, "memory.stat", "inactive_file"))
                .map(|(current, inactive)| current.saturating_sub(inactive))
        }),
        // The dedicated cgroup starts at zero, so these counters are run-local.
        oom_events: memory_events
            .as_deref()
            .and_then(|text| counter(text, "oom")),
        oom_kills: memory_events
            .as_deref()
            .and_then(|text| counter(text, "oom_kill")),
        cpu_usage_usec: cgroup.and_then(|path| cgroup_field(path, "cpu.stat", "usage_usec")),
        psi: psi.filter(|psi| psi.cpu.is_some() || psi.memory.is_some() || psi.io.is_some()),
        root_used_peak_bytes: root_usage,
        elapsed_millis: u64::try_from(started.elapsed().as_millis()).ok(),
        provenance: SampleProvenance::Guest as i32,
        kind: kind as i32,
        phase: phase.map(|phase| phase as i32),
    }
}

fn proc_children(procfs: &str) -> Result<Vec<Pid>> {
    let mut result = Vec::new();
    for entry in fs::read_dir(procfs)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(pid) = name
            .to_str()
            .and_then(|name| name.parse::<i32>().ok())
            .filter(|pid| *pid > 1)
        else {
            continue;
        };
        // VM PID 1 also sees guest kernel threads. They are not build
        // descendants, cannot be reaped, and must not hold the run open.
        match fs::read_to_string(entry.path().join("status")) {
            Ok(status)
                if status.lines().any(|line| {
                    line.strip_prefix("Kthread:")
                        .is_some_and(|value| value.trim() == "1")
                }) =>
            {
                continue;
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error).context("read isolated process status"),
        }
        if let Some(pid) = Pid::from_raw(pid) {
            result.push(pid);
        }
    }
    Ok(result)
}

pub(super) fn kill_children_in(procfs: &str) -> Result<()> {
    for pid in proc_children(procfs)? {
        match pidfd_open(pid, PidfdFlags::empty())
            .and_then(|fd| pidfd_send_signal(fd, Signal::KILL))
        {
            Ok(()) | Err(Errno::SRCH) => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

pub(super) fn reap_children() -> Result<()> {
    reap_children_in("/proc")
}

pub(super) fn reap_children_in(procfs: &str) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        kill_children_in(procfs)?;
        loop {
            match wait(WaitOptions::NOHANG) {
                Ok(Some(_)) | Err(Errno::INTR) => {}
                Ok(None) | Err(Errno::CHILD) => break,
                Err(error) => return Err(error.into()),
            }
        }
        if proc_children(procfs)?.is_empty() {
            return Ok(());
        }
        ensure!(
            Instant::now() < deadline,
            "failed to reap isolated build processes"
        );
        thread::sleep(Duration::from_millis(10));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oom_events_without_a_kill_are_distinct() -> Result<()> {
        let cgroup = tempfile::tempdir()?;
        fs::write(cgroup.path().join("memory.events"), "oom 3\noom_kill 0\n")?;
        let path = cgroup.path().to_str().context("non-UTF-8 cgroup path")?;
        let observed = sample(
            Some(path),
            cgroup.path(),
            Instant::now(),
            None,
            SampleKind::Final,
        );
        assert_eq!(observed.oom_events, Some(3));
        assert_eq!(observed.oom_kills, Some(0));
        Ok(())
    }

    #[test]
    fn oom_kills_are_not_counted_as_oom_events() -> Result<()> {
        let cgroup = tempfile::tempdir()?;
        fs::write(
            cgroup.path().join("memory.events"),
            "oom_group_kill 1\noom_kill 2\noom 4\n",
        )?;
        let path = cgroup.path().to_str().context("non-UTF-8 cgroup path")?;
        let observed = sample(
            Some(path),
            cgroup.path(),
            Instant::now(),
            None,
            SampleKind::Final,
        );
        assert_eq!(observed.oom_events, Some(4));
        assert_eq!(observed.oom_kills, Some(2));
        fs::write(cgroup.path().join("memory.events"), "oom 4\n")?;
        let observed = sample(
            Some(path),
            cgroup.path(),
            Instant::now(),
            None,
            SampleKind::Final,
        );
        assert_eq!(observed.oom_events, Some(4));
        assert_eq!(observed.oom_kills, None);
        Ok(())
    }

    #[test]
    fn psi_is_absent_when_no_stall_total_can_be_read() -> Result<()> {
        let cgroup = tempfile::tempdir()?;
        fs::write(cgroup.path().join("cpu.pressure"), "some avg10=0.00\n")?;
        fs::write(
            cgroup.path().join("memory.pressure"),
            "some total=invalid\n",
        )?;
        let path = cgroup.path().to_str().context("non-UTF-8 cgroup path")?;
        let observed = sample(
            Some(path),
            cgroup.path(),
            Instant::now(),
            None,
            SampleKind::Final,
        );
        assert_eq!(observed.psi, None);
        Ok(())
    }

    #[test]
    fn psi_uses_cumulative_totals_and_preserves_missing_stall_classes() -> Result<()> {
        let cgroup = tempfile::tempdir()?;
        fs::write(
            cgroup.path().join("cpu.pressure"),
            "some avg10=12.30 avg60=0.00 avg300=0.00 total=0\n",
        )?;
        fs::write(
            cgroup.path().join("memory.pressure"),
            "some avg10=1.00 total=12345\nfull avg10=0.25 total=867\n",
        )?;
        fs::write(
            cgroup.path().join("io.pressure"),
            "some avg10=0.20 total=82\nfull avg10=0.10 total=41\n",
        )?;
        let path = cgroup.path().to_str().context("non-UTF-8 cgroup path")?;
        let psi = sample(
            Some(path),
            cgroup.path(),
            Instant::now(),
            None,
            SampleKind::Final,
        )
        .psi
        .context("missing cgroup PSI")?;
        let cpu = psi.cpu.context("missing CPU pressure")?;
        let memory = psi.memory.context("missing memory pressure")?;
        let io = psi.io.context("missing IO pressure")?;
        assert_eq!((cpu.some_usec, cpu.full_usec), (Some(0), None));
        assert_eq!(
            (memory.some_usec, memory.full_usec),
            (Some(12345), Some(867))
        );
        assert_eq!((io.some_usec, io.full_usec), (Some(82), Some(41)));
        Ok(())
    }
}
