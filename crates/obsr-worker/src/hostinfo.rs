//! Host discovery and OBS-compatible host-to-build architecture mapping.

use std::{
    collections::{BTreeSet, HashSet},
    fs,
    io::{self, Read},
    iter,
    path::Path,
    sync::LazyLock,
};

use anyhow::{Context, Result, bail};
use obsr_proto::worker::v1::{CrateVersion, ExecutionClass, Hardware, Hello, Linux};
use rustix::{fs::statvfs, io::Errno};

use crate::{component, config::WorkerConfig, executor::VmType, resources::MIB};

static INCARNATION: LazyLock<io::Result<String>> = LazyLock::new(|| {
    let mut bytes = [0; 16];
    fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(hex::encode(bytes))
});

/// Probe the host and assemble the initial worker advertisement. The session adds resume entries.
pub(crate) fn hello(config: &WorkerConfig) -> Result<Hello> {
    let worker = &config.worker;
    let build = &config.build;
    let cpuinfo = fs::read_to_string("/proc/cpuinfo").context("reading /proc/cpuinfo")?;
    let cpu = parse_cpuinfo(&worker.hostarch, &cpuinfo);
    let version = fs::read_to_string("/proc/version").context("reading /proc/version")?;
    let linux = parse_linux(&version);
    let (memory, swap, disk) = match build.vm_type {
        VmType::Kvm => (
            u64::from(build.vm.memory) * MIB,
            u64::from(build.vm.swap) * MIB,
            u64::from(build.vm.disk) * MIB,
        ),
        VmType::Podman => {
            let (memory, swap) = physical_memory()?;
            (memory, swap, disk_capacity(&build.root_dir)?)
        }
        VmType::Kube => {
            let capacity = config
                .capacity
                .as_ref()
                .context("missing Kubernetes capacity")?;
            (
                capacity
                    .memory
                    .context("missing Kubernetes memory capacity")?
                    * MIB,
                0,
                capacity.disk.context("missing Kubernetes disk capacity")? * MIB,
            )
        }
    };
    Ok(Hello {
        worker_id: worker.id.clone(),
        pool: worker.pool.clone(),
        hostarch: worker.hostarch.clone(),
        buildarch: if config.native_only() {
            vec![worker.hostarch.clone()]
        } else {
            build_arches(&worker.hostarch, cpu.nativeonly)?
        },
        hardware: Some(Hardware {
            cpu_flags: cpu.flags.into_iter().map(str::to_owned).collect(),
            processors: cpu.processors,
            jobs: worker.jobs,
            memory,
            swap,
            disk,
            nativeonly: cpu.nativeonly,
        }),
        sandbox: build.vm_type.as_str().to_owned(),
        hostlabels: worker.hostlabels.clone(),
        linux,
        worker_version: component::VERSION.to_owned(),
        protocol_revision: 1,
        slots: worker.slots,
        resume: Vec::new(),
        git_commit: component::GIT_COMMIT.to_owned(),
        crates: component::CRATES
            .iter()
            .map(|&(name, version)| CrateVersion {
                name: name.to_owned(),
                version: version.to_owned(),
            })
            .collect(),
        capacity: None,
        execution_class: ExecutionClass::Unspecified as i32,
        capabilities: Vec::new(),
        incarnation: Some(
            INCARNATION
                .as_deref()
                .map_err(|error| anyhow::anyhow!("generating worker process incarnation: {error}"))?
                .to_owned(),
        ),
    })
}

pub(crate) fn physical_memory() -> Result<(u64, u64)> {
    let meminfo = fs::read_to_string("/proc/meminfo").context("reading /proc/meminfo")?;
    parse_meminfo(&meminfo)
}

/// Return a personality helper if the host can build the architecture but needs one.
pub(crate) fn helper(hostarch: &str, arch: &str) -> Result<Option<&'static str>> {
    for entry in supported(hostarch)? {
        let (target, helper) = split_entry(entry);
        if arch == target {
            return Ok(helper);
        }
    }
    bail!("architecture {arch} cannot be built on {hostarch}")
}

pub(crate) fn validate_hostarch(hostarch: &str) -> Result<()> {
    supported(hostarch).map(|_| ())
}

fn build_arches(hostarch: &str, nativeonly: bool) -> Result<Vec<String>> {
    Ok(supported(hostarch)?
        .iter()
        .map(|entry| split_entry(entry))
        .filter(|(_, helper)| !nativeonly || helper.is_none())
        .map(|(arch, _)| arch.to_owned())
        .collect())
}

fn split_entry(entry: &'static str) -> (&'static str, Option<&'static str>) {
    match entry.split_once(':') {
        Some((arch, helper)) => (arch, Some(helper)),
        None => (entry, None),
    }
}

// Host mappings from upstream OBS BSCando.pm. Order is the upstream buildarch order.
fn supported(hostarch: &str) -> Result<&'static [&'static str]> {
    Ok(match hostarch {
        "aarch64" => &[
            "aarch64",
            "aarch64_ilp32",
            "armv8l:linux32",
            "armv7l:linux32",
            "armv7hl:linux32",
            "armv6l:linux32",
            "armv6hl:linux32",
        ],
        "aarch64_ilp32" => &["aarch64_ilp32", "aarch64"],
        "armv4l" => &["armv4l"],
        "armv5l" => &["armv4l", "armv5l", "armv5el"],
        "armv6l" => &["armv4l", "armv5l", "armv6l", "armv5el", "armv6el"],
        "armv7l" => &[
            "armv4l", "armv5l", "armv6l", "armv7l", "armv5el", "armv6el", "armv6hl", "armv7el",
            "armv7hl",
        ],
        "armv8l" => &[
            "armv4l", "armv5l", "armv6l", "armv7l", "armv5el", "armv6el", "armv6hl", "armv7el",
            "armv7hl", "armv8el", "armv8hl", "armv8l",
        ],
        "sh4" => &["sh4"],
        "i586" => &["i586"],
        "i686" => &["i586", "i686"],
        "x86_64" => &["x86_64", "i586:linux32", "i686:linux32"],
        "k1om" => &["k1om"],
        "parisc" => &["hppa", "hppa64:linux64"],
        "parisc64" => &["hppa64", "hppa:linux32"],
        "ppc" => &["ppc"],
        "ppc64" => &["ppc64le", "ppc64", "ppc:linux32"],
        "ppc64p7" => &["ppc64le", "ppc64p7", "ppc:linux32"],
        "ppc64le" => &["ppc64le", "ppc64", "ppc:linux32"],
        "ia64" => &["ia64"],
        "loongarch64" => &["loongarch64"],
        "riscv64" => &["riscv64"],
        "s390" => &["s390"],
        "s390x" => &["s390x", "s390:linux32"],
        "sparc" => &["sparcv8", "sparc"],
        "sparc64" => &[
            "sparc64v",
            "sparc64",
            "sparcv9v",
            "sparcv9",
            "sparcv8:linux32",
            "sparc:linux32",
        ],
        "mips" => &["mips"],
        "mips64" => &["mips64", "mips:mips32"],
        "m68k" => &["m68k"],
        "local" => &["local"],
        _ => bail!("worker.hostarch is not supported by the OBS cando table"),
    })
}

#[derive(Debug, Default)]
struct CpuInfo<'a> {
    flags: BTreeSet<&'a str>,
    processors: u32,
    nativeonly: bool,
}

#[derive(Default)]
struct ArmCpu {
    implementer: Option<u16>,
    variant: Option<u16>,
    part: Option<u16>,
}

impl ArmCpu {
    /// Upstream aarch32 compatibility check, including the EL0-only cases.
    fn arm32(&self) -> (bool, bool) {
        match (self.implementer, self.part, self.variant) {
            (Some(0x50), _, Some(0 | 1 | 3)) => (true, false),
            (Some(0x41), Some(0xd0c | 0xd0e), _) => (true, true),
            (Some(0x41), Some(part), _) if part < 0xd0c => (true, false),
            _ => (false, false),
        }
    }
}

fn parse_cpuinfo<'a>(hostarch: &str, text: &'a str) -> CpuInfo<'a> {
    let mut cpu = CpuInfo::default();
    let mut flags_seen = false;
    let mut arm = ArmCpu::default();
    let mut arm_record = false;
    let mut arm_seen = false;
    let mut el0_only = false;
    let mut flags = HashSet::new();
    for line in text.lines().chain(iter::once("")) {
        if line.trim().is_empty() {
            if arm_record && hostarch == "aarch64" {
                let (compatible, el0) = arm.arm32();
                arm_seen = true;
                cpu.nativeonly |= !compatible;
                el0_only |= el0;
                arm = ArmCpu::default();
                arm_record = false;
            }
            continue;
        }
        let Some((field, value)) = line.split_once(':') else {
            continue;
        };
        let field = field.trim();
        let value = value.trim();
        match field {
            "flags" | "features" | "Features" => {
                flags.extend(value.split_ascii_whitespace());
                constrain_flags(&mut cpu.flags, &mut flags, &mut flags_seen);
            }
            "cpu" => {
                let generation = match value
                    .split(|ch: char| ch == ',' || ch.is_ascii_whitespace())
                    .next()
                {
                    Some("POWER7") => 1,
                    Some("POWER8") => 2,
                    Some("POWER9") => 3,
                    _ => 0,
                };
                if generation > 0 {
                    flags.extend(["power7", "power8", "power9"][..generation].iter().copied());
                    constrain_flags(&mut cpu.flags, &mut flags, &mut flags_seen);
                }
            }
            "CPU implementer" => {
                arm_record = true;
                arm.implementer = parse_hex(value);
            }
            "CPU variant" => arm.variant = parse_hex(value),
            "CPU part" => arm.part = parse_hex(value),
            // s390x spells per-processor lines `processor N: ...`.
            field if field.split_ascii_whitespace().next() == Some("processor") => {
                cpu.processors += 1;
                arm_record = true;
            }
            _ => {}
        }
    }

    if hostarch == "aarch64" {
        cpu.nativeonly |= !arm_seen;
        if el0_only && !cpu.nativeonly {
            cpu.flags.insert("EL0");
        }
    }
    if hostarch == "x86_64" {
        add_x86_levels(&mut cpu.flags);
    }
    cpu
}

fn constrain_flags<'a>(
    common: &mut BTreeSet<&'a str>,
    current: &mut HashSet<&'a str>,
    seen: &mut bool,
) {
    if *seen {
        // A build can run on any core; only advertise the features they share.
        common.retain(|flag| current.contains(flag));
        current.clear();
    } else {
        common.extend(current.drain());
        *seen = true;
    }
}

fn add_x86_levels(flags: &mut BTreeSet<&str>) {
    const LEVELS: [(&str, &[&str]); 3] = [
        (
            "x86-64-v2",
            &[
                "cx16", "lahf_lm", "popcnt", "pni", "sse4_1", "sse4_2", "ssse3",
            ],
        ),
        // Match the flags exposed by Linux that upstream OBS uses to infer v3.
        ("x86-64-v3", &["avx2", "bmi1", "bmi2", "f16c", "fma"]),
        (
            "x86-64-v4",
            &["avx512f", "avx512dq", "avx512cd", "avx512bw", "avx512vl"],
        ),
    ];
    for (level, required) in LEVELS {
        if !required.iter().all(|flag| flags.contains(flag)) {
            break;
        }
        flags.insert(level);
    }
}

fn parse_hex(value: &str) -> Option<u16> {
    u16::from_str_radix(value.strip_prefix("0x")?, 16).ok()
}

fn parse_linux(text: &str) -> Option<Linux> {
    let release = text
        .strip_prefix("Linux version ")?
        .split_ascii_whitespace()
        .next()?;
    let (version, flavor) = release.rsplit_once('-').unwrap_or((release, ""));
    Some(Linux {
        version: version.to_owned(),
        flavor: flavor.to_owned(),
    })
}

fn parse_meminfo(text: &str) -> Result<(u64, u64)> {
    let mut memory = None;
    let mut swap = None;
    for line in text.lines() {
        let Some((field, value)) = line.split_once(':') else {
            continue;
        };
        let slot = match field {
            "MemTotal" => &mut memory,
            "SwapTotal" => &mut swap,
            _ => continue,
        };
        let mut value = value.split_ascii_whitespace();
        let bytes = value
            .next()
            .and_then(|kib| kib.parse::<u64>().ok())
            .and_then(|kib| kib.checked_mul(1024));
        *slot = Some(
            bytes
                .filter(|_| value.next() == Some("kB") && value.next().is_none())
                .with_context(|| format!("invalid {field} in /proc/meminfo"))?,
        );
    }
    Ok((
        memory.context("missing MemTotal in /proc/meminfo")?,
        swap.unwrap_or(0),
    ))
}

fn disk_capacity(root: &Path) -> Result<u64> {
    for path in root.ancestors() {
        match statvfs(path) {
            Ok(stats) => return Ok(stats.f_blocks.saturating_mul(stats.f_frsize)),
            Err(Errno::NOENT) => {}
            Err(error) => return Err(error).context("reading build.root_dir filesystem capacity"),
        }
    }
    bail!("no existing build.root_dir filesystem")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn x86_cpuinfo_advertises_only_shared_flags_and_levels() {
        let cpu = parse_cpuinfo(
            "x86_64",
            "\
processor : 0
flags : cx16 lahf_lm popcnt pni sse4_1 sse4_2 ssse3 avx2 bmi1 bmi2 f16c fma avx512f

processor : 1
flags : cx16 lahf_lm popcnt pni sse4_1 sse4_2 ssse3 avx2 bmi1 bmi2 f16c fma
",
        );
        assert_eq!(cpu.processors, 2);
        assert!(cpu.flags.contains("x86-64-v2"));
        assert!(cpu.flags.contains("x86-64-v3"));
        assert!(!cpu.flags.contains("x86-64-v4"));
        assert!(!cpu.flags.contains("avx512f"));
    }

    #[test]
    fn aarch64_cpuinfo_distinguishes_el0_compatibility_and_native_only() -> Result<()> {
        let fixture = "\
processor       : 0
Features        : fp asimd evtstrm aes
CPU implementer : 0x41
CPU variant     : 0x3
CPU part        : 0xd0c
";
        let cpu = parse_cpuinfo("aarch64", fixture);
        assert_eq!(cpu.processors, 1);
        assert!(!cpu.nativeonly);
        assert!(cpu.flags.contains("asimd"));
        assert!(cpu.flags.contains("EL0"));
        assert!(build_arches("aarch64", cpu.nativeonly)?.contains(&"armv7hl".to_owned()));

        let mixed = format!("{fixture}\n{}", fixture.replace("0xd0c", "0xd40"));
        let cpu = parse_cpuinfo("aarch64", &mixed);
        assert!(cpu.nativeonly);
        assert_eq!(
            build_arches("aarch64", cpu.nativeonly)?,
            ["aarch64", "aarch64_ilp32"]
        );
        Ok(())
    }

    #[test]
    fn s390x_cpuinfo_counts_numbered_entries_not_summary() {
        let cpu = parse_cpuinfo(
            "s390x",
            "\
vendor_id       : IBM/S390
# processors    : 2
features        : esan3 zarch stfle msa ldisp eimm
processor 0: version = FF, identification = 000000, machine = 8561
processor 1: version = FF, identification = 000001, machine = 8561
",
        );
        assert_eq!(cpu.processors, 2);
        assert!(cpu.flags.contains("stfle"));
        assert!(!cpu.nativeonly);
    }

    #[test]
    fn powerpc_cpuinfo_infers_compatible_generations() {
        let cpu = parse_cpuinfo(
            "ppc64le",
            "\
processor : 0
cpu       : POWER9, altivec supported
clock     : 2200.000000MHz
processor : 1
cpu       : POWER9, altivec supported
",
        );
        assert_eq!(cpu.processors, 2);
        assert_eq!(
            cpu.flags.into_iter().collect::<Vec<_>>(),
            ["power7", "power8", "power9"]
        );
    }

    #[test]
    fn cando_preserves_personalities_and_rejects_unrelated_architectures() -> Result<()> {
        assert_eq!(build_arches("x86_64", false)?, ["x86_64", "i586", "i686"]);
        assert_eq!(helper("x86_64", "x86_64")?, None);
        assert_eq!(helper("x86_64", "i686")?, Some("linux32"));
        assert_eq!(helper("aarch64", "armv7hl")?, Some("linux32"));
        assert_eq!(helper("parisc", "hppa64")?, Some("linux64"));
        assert_eq!(helper("mips64", "mips")?, Some("mips32"));
        assert!(helper("x86_64", "aarch64").is_err());
        assert!(helper("unknown", "unknown").is_err());
        Ok(())
    }

    #[test]
    fn kernel_flavor_and_memory_capacity_are_parsed_from_proc() -> Result<()> {
        let linux = parse_linux("Linux version 6.12.0-160000.35-default (builder@host) #1")
            .context("missing Linux release")?;
        assert_eq!(linux.version, "6.12.0-160000.35");
        assert_eq!(linux.flavor, "default");
        assert_eq!(
            parse_meminfo("MemTotal:  16384 kB\nMemFree: 8192 kB\nSwapTotal: 1024 kB")?,
            (16 * MIB, MIB)
        );
        assert!(parse_meminfo("MemTotal: 18446744073709551615 kB").is_err());
        assert!(parse_meminfo("MemFree: 8192 kB").is_err());
        Ok(())
    }
}
