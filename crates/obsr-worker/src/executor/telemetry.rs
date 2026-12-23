//! Best-effort observations of a single obs-build process and its workload.

use std::collections::HashSet;
use std::fmt::Write as _;
use std::path::Path;
use std::sync::{
    Arc, LazyLock,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;

use obsr_proto::{
    MAX_EVIDENCE_BYTES,
    worker::v1::{LogSignal, ResourceTelemetry},
};
use regex::bytes::Regex;
use rustix::{
    fs::{Dir, FileType, Mode, OFlags, ResolveFlags, fstat, open, openat, openat2},
    io::{Errno, Result},
};
use tokio::{fs, task::JoinHandle};

use super::{VmType, result_metadata::ObsStatistics};
use crate::{cgroup::JobCgroup, resources::MIB};

pub(crate) const SAMPLE_INTERVAL: Duration = Duration::from_secs(1);
const DISK_INTERVAL: Duration = Duration::from_secs(30);
const USEC_PER_MSEC: u64 = 1_000;

pub(crate) struct Samples {
    vm: VmType,
    elapsed: Duration,
    cpu: Vec<(Duration, u64)>,
    pressure: [Option<u64>; 3],
    count: u32,
    working_set: Option<u64>,
    memory_peak: Option<u64>,
    oom_kills: Option<u32>,
    disk_peak: Option<u64>,
    disk_scan: Option<DiskScan>,
    next_disk: Duration,
    log: Log,
}

impl Samples {
    pub(crate) fn new(vm: VmType) -> Self {
        Self {
            vm,
            elapsed: Duration::ZERO,
            cpu: Vec::new(),
            pressure: [None; 3],
            count: 0,
            working_set: None,
            memory_peak: None,
            oom_kills: None,
            disk_peak: None,
            disk_scan: None,
            next_disk: DISK_INTERVAL,
            log: Log::default(),
        }
    }

    pub(super) async fn observe(
        &mut self,
        group: Option<&JobCgroup>,
        build_root: Option<&Path>,
        elapsed: Duration,
    ) {
        self.observe_path(group.map(JobCgroup::path), build_root, elapsed)
            .await;
    }

    pub(crate) async fn observe_path(
        &mut self,
        group: Option<&Path>,
        build_root: Option<&Path>,
        elapsed: Duration,
    ) {
        self.elapsed = elapsed;
        if self.vm != VmType::Kvm
            && let Some(root) = build_root
            && elapsed >= self.next_disk
        {
            if self
                .disk_scan
                .as_ref()
                .is_some_and(|scan| scan.task.is_finished())
            {
                self.record_disk().await;
            }
            if self.disk_scan.is_none() {
                self.disk_scan = Some(DiskScan::start(root));
                self.next_disk = elapsed.saturating_add(DISK_INTERVAL);
            }
        }

        let Some(path) = group else {
            return;
        };
        let (cpu, cpu_psi, memory_psi, io_psi) = tokio::join!(
            fs::read_to_string(path.join("cpu.stat")),
            fs::read_to_string(path.join("cpu.pressure")),
            fs::read_to_string(path.join("memory.pressure")),
            fs::read_to_string(path.join("io.pressure")),
        );
        let cpu = cpu.ok().and_then(|text| counter(&text, "usage_usec"));
        let pressure = [cpu_psi, memory_psi, io_psi].map(|text| text.ok().and_then(|s| psi(&s)));
        if let Some(cpu) = cpu {
            self.cpu.push((elapsed, cpu));
        }
        for (observed, value) in self.pressure.iter_mut().zip(pressure) {
            *observed = value.or(*observed);
        }

        let (working, peak, oom) = if self.vm != VmType::Kvm {
            let podman;
            let container = if self.vm == VmType::Podman {
                podman = path.join("libpod_parent");
                &podman
            } else {
                path
            };
            let (stats, peak, events) = tokio::join!(
                fs::read_to_string(container.join("memory.stat")),
                number(container.join("memory.peak")),
                fs::read_to_string(path.join("memory.events")),
            );
            (
                stats.ok().and_then(|text| working_set(&text)),
                peak,
                events
                    .ok()
                    .and_then(|text| counter(&text, "oom_kill"))
                    .and_then(|count| u32::try_from(count).ok()),
            )
        } else {
            (None, number(path.join("memory.peak")).await, None)
        };
        if cpu.is_some()
            || pressure.iter().any(Option::is_some)
            || working.is_some()
            || peak.is_some()
            || oom.is_some()
        {
            self.count += 1;
        }
        self.working_set = self.working_set.max(working);
        self.memory_peak = self.memory_peak.max(peak);
        self.oom_kills = self.oom_kills.max(oom);
    }

    pub(crate) fn log(&mut self, bytes: &[u8], elapsed: Duration) {
        self.log.ingest(bytes, elapsed);
    }

    async fn record_disk(&mut self) {
        if let Some(mut scan) = self.disk_scan.take()
            && let Ok(Ok(bytes)) = (&mut scan.task).await
        {
            self.disk_peak = self.disk_peak.max(Some(bytes));
        }
    }

    pub(super) async fn finish_disk(&mut self, build_root: &Path) {
        self.record_disk().await;
        self.disk_scan = Some(DiskScan::start(build_root));
        self.record_disk().await;
    }

    /// `stats` has only host-accepted values; failed KVM builds have no guest statistics.
    pub(super) fn finish(mut self, stats: &ObsStatistics) -> ResourceTelemetry {
        self.log.flush(self.elapsed, 0);
        self.report(stats)
    }

    /// Returns cumulative measurements so a controller can retain the last live sample.
    pub(crate) fn snapshot(&self) -> ResourceTelemetry {
        self.report(&ObsStatistics::default())
    }

    fn report(&self, stats: &ObsStatistics) -> ResourceTelemetry {
        let main_start = self.log.main.map(|start| start.min(self.elapsed));
        let setup_end = main_start.unwrap_or(self.elapsed);
        let main_end = main_start.map(|start| {
            stats.main_seconds().map_or(self.elapsed, |seconds| {
                start
                    .saturating_add(Duration::from_secs(seconds))
                    .min(self.elapsed)
            })
        });
        let post_start = main_end.filter(|_| stats.main_seconds().is_some());
        let [cpu_pressure_us, memory_pressure_us, io_pressure_us] = self.pressure;
        let (working_set_peak_bytes, memory_peak_bytes, disk_peak_bytes) = match self.vm {
            VmType::Podman | VmType::Kube => (self.working_set, self.memory_peak, self.disk_peak),
            VmType::Kvm => {
                let guest = mib_to_bytes(stats.memory_size);
                if let Some(overhead) = self
                    .memory_peak
                    .zip(guest)
                    .and_then(|(host, guest)| host.checked_sub(guest))
                {
                    // These are distinct peaks, not simultaneous readings.
                    metrics::gauge!("obsr_worker_qemu_peak_overhead_bytes").set(overhead as f64);
                }
                (guest, None, mib_to_bytes(stats.disk_size))
            }
        };
        let (log_signals, evidence) = self.log.evidence(self.oom_kills);
        ResourceTelemetry {
            setup_wall_ms: Some(millis(setup_end)),
            setup_cpu_ms: cpu_between(&self.cpu, Duration::ZERO, setup_end),
            main_wall_ms: main_start
                .zip(main_end)
                .map(|(start, end)| millis(end - start)),
            main_cpu_ms: main_start
                .zip(main_end)
                .and_then(|(start, end)| cpu_between(&self.cpu, start, end)),
            post_wall_ms: post_start.map(|start| millis(self.elapsed - start)),
            post_cpu_ms: post_start.and_then(|start| cpu_between(&self.cpu, start, self.elapsed)),
            working_set_peak_bytes,
            memory_peak_bytes,
            disk_peak_bytes,
            oom_kills: self.oom_kills,
            cpu_pressure_us,
            memory_pressure_us,
            io_pressure_us,
            sample_interval_ms: (self.count != 0).then_some(millis(SAMPLE_INTERVAL) as u32),
            sample_count: (self.count != 0).then_some(self.count),
            log_signals,
            evidence,
            disk_evictions: None,
        }
    }
}

fn mib_to_bytes(value: Option<u64>) -> Option<u64> {
    value?.checked_mul(MIB)
}

fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

fn cpu_between(samples: &[(Duration, u64)], start: Duration, end: Duration) -> Option<u64> {
    Some(cpu_at(samples, end)?.checked_sub(cpu_at(samples, start)?)? / USEC_PER_MSEC)
}

fn cpu_at(samples: &[(Duration, u64)], at: Duration) -> Option<u64> {
    if samples.is_empty() {
        return None;
    }
    let i = samples.partition_point(|(time, _)| *time < at);
    let &(end, end_cpu) = samples.get(i)?;
    if end == at {
        return Some(end_cpu);
    }
    let (start, start_cpu) = if i == 0 {
        // Each attempt starts with a new cgroup.
        (Duration::ZERO, 0)
    } else {
        samples[i - 1]
    };
    let delta = u128::from(end_cpu.checked_sub(start_cpu)?);
    let offset = (at - start).as_micros();
    let span = (end - start).as_micros();
    let cpu = delta.checked_mul(offset)?.checked_div(span)?;
    Some(start_cpu + u64::try_from(cpu).ok()?)
}

async fn number(path: impl AsRef<Path>) -> Option<u64> {
    fs::read_to_string(path)
        .await
        .ok()?
        .trim_ascii()
        .parse()
        .ok()
}

fn counter(text: &str, key: &str) -> Option<u64> {
    text.lines().find_map(|line| {
        let (name, value) = line.split_once(' ')?;
        (name == key).then(|| value.trim_ascii().parse().ok())?
    })
}

fn psi(text: &str) -> Option<u64> {
    text.lines()
        .find_map(|line| line.strip_prefix("some "))?
        .split_ascii_whitespace()
        .find_map(|field| field.strip_prefix("total="))?
        .parse()
        .ok()
}

fn working_set(text: &str) -> Option<u64> {
    let mut anon = None;
    let mut kernel: Option<u64> = None;
    let mut reclaimable = 0;
    let mut legacy_kernel: u64 = 0;
    let mut other: u64 = 0;
    for line in text.lines() {
        let Some((name, value)) = line.split_once(' ') else {
            continue;
        };
        match name {
            "anon" => anon = Some(value.parse::<u64>().ok()?),
            "kernel" => kernel = Some(value.parse().ok()?),
            "slab_reclaimable" => reclaimable = value.parse().ok()?,
            "kernel_stack" | "pagetables" | "sec_pagetables" | "percpu" | "vmalloc"
            | "slab_unreclaimable" => {
                legacy_kernel = legacy_kernel.checked_add(value.parse().ok()?)?;
            }
            "shmem" | "sock" | "file_dirty" | "file_writeback" => {
                other = other.checked_add(value.parse().ok()?)?;
            }
            _ => {}
        }
    }
    anon?
        .checked_add(other)?
        .checked_add(kernel.map_or(legacy_kernel, |bytes| bytes.saturating_sub(reclaimable)))
}

const MAIN: &[u8] = b"----- building";
const OOM: &[u8] = b"Out of memory: Killed process ";
const CGROUP_OOM: &[u8] = b"Memory cgroup out of memory: Killed process ";
const ENOSPC: &[u8] = b"No space left on device";
// Preserve enough of a long line to catch a signature straddling two windows.
const LOG_OVERLAP: usize = CGROUP_OOM.len() - 1;

// Match only file races or partial build outputs, not generic compiler failures.
static PARALLEL_RACE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?-u)[Tt]ext file busy",
        r"|: file (?:truncated|too short)",
        r"|: no more archived files",
        r"|truncated or malformed archive \(",
        r"|smaller than an ELF header",
        r"|, as it was replaced while being copied",
        r"|cannot create regular file .*: File exists",
    ))
    .expect("parallel race signatures must be a valid regex")
});

#[derive(Default)]
struct Log {
    partial: Vec<u8>,
    main: Option<Duration>,
    oom: Option<String>,
    no_space: Option<String>,
    race: Option<String>,
}

impl Log {
    fn ingest(&mut self, bytes: &[u8], elapsed: Duration) {
        for mut line in bytes.split_inclusive(|&byte| byte == b'\n') {
            while !line.is_empty() {
                let count = line.len().min(MAX_EVIDENCE_BYTES - self.partial.len());
                let (chunk, rest) = line.split_at(count);
                self.partial.extend_from_slice(chunk);
                if chunk.ends_with(b"\n") {
                    self.flush(elapsed, 0);
                } else if self.partial.len() == MAX_EVIDENCE_BYTES {
                    self.flush(elapsed, LOG_OVERLAP);
                }
                line = rest;
            }
        }
    }

    fn flush(&mut self, elapsed: Duration, overlap: usize) {
        let line = self.partial.trim_ascii();
        let contains = |token: &[u8]| line.windows(token.len()).any(|window| window == token);
        if self.main.is_some() {
            if self.race.is_none() && PARALLEL_RACE.is_match(line) {
                self.race = Some(sanitize(line));
            }
        } else if contains(MAIN) {
            self.main = Some(elapsed);
        }
        if self.oom.is_none() && (contains(OOM) || contains(CGROUP_OOM)) {
            self.oom = Some(sanitize(line));
        }
        if self.no_space.is_none() && contains(ENOSPC) {
            self.no_space = Some(sanitize(line));
        }
        let tail = self.partial.len().saturating_sub(overlap);
        self.partial.copy_within(tail.., 0);
        self.partial.truncate(self.partial.len() - tail);
    }

    fn evidence(&self, oom_kills: Option<u32>) -> (Vec<i32>, String) {
        let mut signals = Vec::new();
        let mut evidence = String::new();
        if let Some(kills) = oom_kills.filter(|&kills| kills > 0) {
            let _ = write!(evidence, "memory.events: oom_kill {kills}");
        }
        for (line, signal) in [
            (&self.oom, LogSignal::KernelOom),
            (&self.no_space, LogSignal::NoSpace),
            (&self.race, LogSignal::ParallelRace),
        ] {
            if let Some(line) = line {
                signals.push(signal as i32);
                if !evidence.is_empty() {
                    evidence.push('\n');
                }
                evidence.push_str(line);
            }
        }
        evidence.truncate(evidence.floor_char_boundary(MAX_EVIDENCE_BYTES));
        (signals, evidence)
    }
}

fn sanitize(bytes: &[u8]) -> String {
    let mut text = String::from_utf8_lossy(bytes).into_owned();
    text.retain(|ch| ch != '\0');
    text.truncate(text.floor_char_boundary(MAX_EVIDENCE_BYTES));
    text
}

struct DiskScan {
    task: JoinHandle<Result<u64>>,
    cancel: Arc<AtomicBool>,
}

impl DiskScan {
    fn start(root: &Path) -> Self {
        let root = root.to_owned();
        let cancel = Arc::new(AtomicBool::new(false));
        let task = {
            let cancel = Arc::clone(&cancel);
            tokio::task::spawn_blocking(move || disk_bytes(&root, &cancel))
        };
        Self { task, cancel }
    }
}

impl Drop for DiskScan {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Relaxed);
    }
}

fn disk_bytes(root: &Path, cancel: &AtomicBool) -> Result<u64> {
    const DIRECTORY: OFlags = OFlags::RDONLY
        .union(OFlags::CLOEXEC)
        .union(OFlags::DIRECTORY)
        .union(OFlags::NOFOLLOW);
    const CONFINED: ResolveFlags = ResolveFlags::BENEATH
        .union(ResolveFlags::NO_SYMLINKS)
        .union(ResolveFlags::NO_XDEV);
    // st_blocks counts allocated 512-byte blocks, including for sparse files.
    const BLOCK_BYTES: u64 = 512;

    let root = open(root, DIRECTORY, Mode::empty())?;
    let mut blocks = u64::try_from(fstat(&root)?.st_blocks).map_err(|_| Errno::OVERFLOW)?;
    let mut dirs = vec![Dir::new(root)?];
    let mut hardlinks = HashSet::new();
    while let Some(dir) = dirs.last_mut() {
        if cancel.load(Ordering::Relaxed) {
            return Err(Errno::CANCELED);
        }
        let Some(entry) = dir.read().transpose()? else {
            dirs.pop();
            continue;
        };
        let name = entry.file_name();
        if name == c"." || name == c".." {
            continue;
        }
        let fd = match openat2(
            dir.fd()?,
            name,
            OFlags::PATH | OFlags::CLOEXEC,
            Mode::empty(),
            CONFINED,
        ) {
            Ok(fd) => fd,
            // A disappearing file, mount point or symlink is not part of the sample.
            Err(Errno::NOENT | Errno::XDEV | Errno::LOOP) => continue,
            Err(error) => return Err(error),
        };
        let stat = fstat(&fd)?;
        let kind = FileType::from_raw_mode(stat.st_mode);
        if kind.is_dir() {
            if dirs.len() >= MAX_DISK_SCAN_DEPTH {
                return Err(Errno::OVERFLOW);
            }
            dirs.push(Dir::new(openat(&fd, c".", DIRECTORY, Mode::empty())?)?);
        } else if stat.st_nlink > 1 && !hardlinks.insert(stat.st_ino) {
            continue;
        }
        let count = u64::try_from(stat.st_blocks).map_err(|_| Errno::OVERFLOW)?;
        blocks = blocks.checked_add(count).ok_or(Errno::OVERFLOW)?;
    }
    blocks.checked_mul(BLOCK_BYTES).ok_or(Errno::OVERFLOW)
}

// Each level holds a directory descriptor; abandon an over-deep sample.
const MAX_DISK_SCAN_DEPTH: usize = 64;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disk_sample_does_not_hold_descriptors_for_unbounded_depth() -> anyhow::Result<()> {
        let root = tempfile::tempdir()?;
        let mut directory = root.path().to_owned();
        for _ in 0..MAX_DISK_SCAN_DEPTH {
            directory.push("sub");
            std::fs::create_dir(&directory)?;
        }
        assert_eq!(
            disk_bytes(root.path(), &AtomicBool::new(false)),
            Err(Errno::OVERFLOW)
        );
        Ok(())
    }

    #[test]
    fn accounts_for_old_kernel_memory_fields_without_using_clean_file_cache() {
        let old = "anon 10\nshmem 5\nsock 3\nfile_dirty 2\nfile_writeback 1\n\
            kernel_stack 3\npagetables 4\nsec_pagetables 2\npercpu 5\nvmalloc 1\n\
            slab_unreclaimable 6\nslab_reclaimable 40\nfile 100000\nslab 46\n";
        assert_eq!(working_set(old), Some(42));
        assert_eq!(working_set(&format!("{old}kernel 80\n")), Some(61));
        assert_eq!(working_set("file 100000\n"), None);
    }

    #[test]
    fn missing_psi_is_not_zero_stall() {
        assert_eq!(psi("full avg10=0.00 total=5\n"), None);
        assert_eq!(psi("some avg10=0.00\n"), None);
        assert_eq!(psi("some avg10=0.00 total=0\nfull total=2\n"), Some(0));
    }

    #[test]
    fn assembles_split_signals_and_sanitizes_bounded_utf8_evidence() {
        let mut log = Log::default();
        log.ingest(b"t=0 ----- buil", Duration::ZERO);
        log.ingest(b"ding demo.spec\nOut of mem", Duration::from_millis(400));
        log.ingest(b"ory: Killed process 1\0 ", Duration::from_millis(500));
        log.ingest("🦀".repeat(1400).as_bytes(), Duration::from_millis(500));
        log.ingest(b"\nopen: No spa", Duration::from_millis(500));
        log.ingest(b"ce left on device", Duration::from_millis(500));
        log.flush(Duration::from_millis(500), 0);
        assert_eq!(log.main, Some(Duration::from_millis(400)));
        let (signals, evidence) = log.evidence(Some(4));
        assert_eq!(
            signals,
            [LogSignal::KernelOom as i32, LogSignal::NoSpace as i32]
        );
        assert!(
            evidence.starts_with("memory.events: oom_kill 4\nOut of memory: Killed process 1 🦀")
        );
        assert!(!evidence.contains('\0'));
        assert!((MAX_EVIDENCE_BYTES - 3..=MAX_EVIDENCE_BYTES).contains(&evidence.len()));
    }

    #[test]
    fn reports_each_parallel_race_signature_with_its_evidence_line() {
        for line in [
            "sh: ./gen: Text file busy",
            "fork/exec ./gen: text file busy",
            "ar: libpartial.a: file truncated",
            "ld: libpartial.so: file too short",
            "ld: libpartial.a: no more archived files",
            "llvm-ar: error: truncated or malformed archive (remaining size too small)",
            "ld.lld: error: partial.o is smaller than an ELF header",
            "cp: skipping file 'generated.o', as it was replaced while being copied",
            "install: cannot create regular file 'bin/gen': File exists",
        ] {
            let mut samples = Samples::new(VmType::Kvm);
            samples.log(b"----- building demo.spec\n", Duration::ZERO);
            samples.log(line.as_bytes(), Duration::ZERO);
            let telemetry = samples.finish(&ObsStatistics::default());
            assert_eq!(telemetry.log_signals, [LogSignal::ParallelRace as i32]);
            assert_eq!(telemetry.evidence, line);
        }
    }

    #[test]
    fn ignores_setup_and_generic_failures_for_parallel_races() {
        let mut log = Log::default();
        log.ingest(
            b"sh: ./setup: Text file busy\n\
              ----- building demo.spec\n\
              main.c: error: expected ';'\n\
              fatal error: config.h: No such file or directory\n\
              ld: undefined reference to 'main'\n\
              FAIL: checksuite\n\
              ld: file format not recognized\n\
              mkdir: cannot create directory 'out': File exists\n\
              install: cannot create regular file 'bin/gen': Permission denied\n\
              sh: create 'other': File exists\n",
            Duration::ZERO,
        );
        let (signals, evidence) = log.evidence(None);
        assert!(signals.is_empty(), "{signals:?}");
        assert!(evidence.is_empty(), "{evidence}");
    }

    #[test]
    fn reports_parallel_race_split_across_ingests_and_long_line_windows() {
        let mut log = Log::default();
        log.ingest(b"----- building demo.spec\n", Duration::ZERO);
        // The first window ends with "Text"; the next ingest starts mid-signature.
        log.ingest(&vec![b'x'; MAX_EVIDENCE_BYTES - 4], Duration::ZERO);
        log.ingest(b"Text fi", Duration::ZERO);
        log.ingest(b"le busy\n", Duration::ZERO);
        let (signals, evidence) = log.evidence(None);
        assert_eq!(signals, [LogSignal::ParallelRace as i32]);
        assert!(evidence.ends_with("Text file busy"), "{evidence}");
    }

    #[test]
    fn keeps_first_race_evidence_after_oom_and_disk_signals() {
        let mut log = Log::default();
        log.ingest(
            b"----- building demo.spec\n\
              sh: ./gen: Text file busy\n\
              ld: partial.o: file too short\n\
              write: No space left on device\n\
              Out of memory: Killed process 1\n",
            Duration::ZERO,
        );
        let (signals, evidence) = log.evidence(None);
        assert_eq!(
            signals,
            [
                LogSignal::KernelOom as i32,
                LogSignal::NoSpace as i32,
                LogSignal::ParallelRace as i32,
            ]
        );
        assert_eq!(
            evidence,
            "Out of memory: Killed process 1\nwrite: No space left on device\n\
             sh: ./gen: Text file busy"
        );
    }

    #[test]
    fn interpolates_cpu_at_phase_boundaries_and_keeps_unknown_post_absent() {
        for (text, main, post) in [
            ("TIME_main_build: 1\n", 1000, Some(500)),
            ("TIME_main_build: NaN\n", 1500, None),
        ] {
            let mut samples = Samples::new(VmType::Kvm);
            samples.elapsed = Duration::from_secs(2);
            samples.cpu = vec![
                (Duration::from_secs(1), 100_000),
                (samples.elapsed, 300_000),
            ];
            samples.log(b"----- building demo.spec\n", Duration::from_millis(500));
            let telemetry = samples.finish(&ObsStatistics::parse(text, VmType::Kvm));
            assert_eq!(telemetry.setup_wall_ms, Some(500));
            assert_eq!(telemetry.setup_cpu_ms, Some(50));
            assert_eq!(telemetry.main_wall_ms, Some(main));
            assert_eq!(
                telemetry.main_cpu_ms,
                Some(if post.is_some() { 150 } else { 250 })
            );
            assert_eq!(telemetry.post_wall_ms, post);
            assert_eq!(telemetry.post_cpu_ms, post.map(|_| 100));
            assert_eq!(telemetry.oom_kills, None);
        }
    }

    #[test]
    fn disk_sample_does_not_follow_symlinks_or_double_count_hardlinks() -> anyhow::Result<()> {
        let root = tempfile::tempdir()?;
        let build = root.path().join("build");
        let nested = build.join("nested");
        std::fs::create_dir_all(&nested)?;
        let file = build.join("package");
        std::fs::write(&file, vec![1u8; 16 * 1024])?;
        let outside = root.path().join("outside");
        std::fs::write(&outside, vec![1u8; 16 * 1024])?;
        std::fs::hard_link(&file, nested.join("package"))?;
        std::os::unix::fs::symlink(&outside, nested.join("outside"))?;

        use std::os::unix::fs::MetadataExt as _;
        let expected = [build.as_path(), &nested, &file]
            .into_iter()
            .map(|path| std::fs::metadata(path).map(|meta| meta.blocks() * 512))
            .sum::<std::io::Result<u64>>()?;
        assert_eq!(disk_bytes(&build, &AtomicBool::new(false))?, expected);
        Ok(())
    }
}
