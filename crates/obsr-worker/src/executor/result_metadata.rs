//! Generate OBS result metadata outside the build's writable tree.

use std::borrow::Cow;
use std::fs::{DirBuilder, OpenOptions};
use std::io::Write as _;
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use obsr_buildrecipe::recipe::RecipeType;
use obsr_model::types::{Arch, MultibuildName, ProjectName, RepoName, RevSpec, SrcMd5};
use obsr_model::xml::{self, BuildInfo, buildinfo::BuildDependency};
use obsr_proto::worker::v1::{JobOutcome, ResourceTelemetry};
use serde::Serialize;

use super::{BuildResult, VmType};
use crate::resources::MIB;

pub(crate) const BUILDENV: &str = "_buildenv";
pub(crate) const STATISTICS: &str = "_statistics";
pub(crate) const STAGED_METADATA: &str = ".result-metadata";

/// Wall-clock origin and an independent monotonic clock for elapsed build time.
#[derive(Debug)]
pub(crate) struct BuildClock {
    start: SystemTime,
    monotonic: Option<Instant>,
}

impl BuildClock {
    /// Captures the worker's clocks before it prepares the build inputs.
    pub(crate) fn start() -> Self {
        Self {
            start: SystemTime::now(),
            monotonic: Some(Instant::now()),
        }
    }

    pub(crate) fn from_wall_clock(start: SystemTime) -> Self {
        Self {
            start,
            monotonic: None,
        }
    }

    fn finish(&self) -> Result<BuildTimes> {
        let end = SystemTime::now();
        let elapsed = self
            .monotonic
            .map_or_else(
                || end.duration_since(self.start).unwrap_or_default(),
                |time| time.elapsed(),
            )
            .as_secs();
        Ok(BuildTimes {
            start: self.start.duration_since(UNIX_EPOCH)?.as_secs(),
            end: end.duration_since(UNIX_EPOCH)?.as_secs(),
            elapsed,
        })
    }
}

struct BuildTimes {
    start: u64,
    end: u64,
    elapsed: u64,
}

/// Host-known inputs for metadata published after the final outcome is determined.
pub(crate) struct Metadata<'a> {
    pub(crate) info: &'a BuildInfo,
    pub(crate) config: &'a str,
    pub(crate) dependencies: &'a [BuildDependency],
    pub(crate) hostarch: &'a str,
    pub(crate) workerid: &'a str,
    pub(crate) jobid: u64,
    pub(crate) recipe: &'a str,
    pub(crate) clock: BuildClock,
}

impl<'a> Metadata<'a> {
    /// Stages metadata for successful outcomes and adds it to the files to upload.
    ///
    /// # Errors
    ///
    /// Returns an error if the worker cannot serialize or stage the metadata.
    pub(crate) async fn write(
        self,
        root: &Path,
        result: &mut BuildResult,
        stats: &mut ObsStatistics,
    ) -> Result<()> {
        let succeeded = match result.outcome {
            JobOutcome::Succeeded => true,
            JobOutcome::Unchanged => false,
            _ => return Ok(()),
        };
        let times = self.clock.finish().context("reading worker build times")?;
        let buildenv = succeeded.then(|| self.buildenv_xml()).transpose()?;
        let statistics = self.statistics().xml_at(times, stats)?;

        let dir = root.join(STAGED_METADATA);
        let (statistics, buildenv) = tokio::task::spawn_blocking(move || {
            DirBuilder::new()
                .mode(0o700)
                .create(&dir)
                .context("creating worker result metadata directory")?;
            let statistics = write_private(&dir, STATISTICS, &statistics)?;
            let buildenv = buildenv
                .map(|contents| write_private(&dir, BUILDENV, &contents))
                .transpose()?;
            Ok::<_, anyhow::Error>((statistics, buildenv))
        })
        .await??;

        result.files.insert(STATISTICS.to_owned(), statistics);
        if let Some(buildenv) = buildenv {
            result.files.insert(BUILDENV.to_owned(), buildenv);
        }
        Ok(())
    }

    pub(crate) fn buildenv_xml(&self) -> Result<String> {
        let info = self.info;
        xml::to_string(&BuildEnvironment {
            project: info.project.as_ref(),
            repository: info.repository.as_ref(),
            package: info.package.as_ref(),
            arch: info.arch.as_ref(),
            crossarch: info.crossarch.as_ref(),
            srcmd5: info.srcmd5.as_ref(),
            verifymd5: info.verifymd5.as_ref().or(info.srcmd5.as_ref()),
            versrel: info.versrel.as_deref(),
            bcnt: info.bcnt,
            release: info.release.as_deref(),
            config: self.config,
            dependencies: self.dependencies,
            modules: &info.modules,
            signflavor: info.signflavor.as_deref(),
        })
        .context("serializing worker build environment")
    }

    /// Project only the fields required after the build has finished.
    pub(crate) fn statistics(self) -> StatisticsMetadata<'a> {
        StatisticsMetadata {
            workerid: Cow::Borrowed(self.workerid),
            hostarch: Cow::Borrowed(self.hostarch),
            srcmd5: self.info.srcmd5.as_ref().map(Cow::Borrowed),
            verifymd5: self.info.verifymd5.as_ref().map(Cow::Borrowed),
            rev: self.info.rev.as_ref().map(Cow::Borrowed),
            recipe: Cow::Borrowed(self.recipe),
            readytime: self.info.readytime.or(self.info.legacy_readytime),
            jobid: self.jobid,
            clock: self.clock,
        }
    }
}

/// The small result-statistics projection, without paths or prepared inputs.
pub(crate) struct StatisticsMetadata<'a> {
    workerid: Cow<'a, str>,
    hostarch: Cow<'a, str>,
    srcmd5: Option<Cow<'a, SrcMd5>>,
    verifymd5: Option<Cow<'a, SrcMd5>>,
    rev: Option<Cow<'a, RevSpec>>,
    recipe: Cow<'a, str>,
    readytime: Option<u64>,
    jobid: u64,
    clock: BuildClock,
}

impl StatisticsMetadata<'_> {
    pub(crate) fn into_owned(self) -> StatisticsMetadata<'static> {
        StatisticsMetadata {
            workerid: Cow::Owned(self.workerid.into_owned()),
            hostarch: Cow::Owned(self.hostarch.into_owned()),
            srcmd5: self.srcmd5.map(|value| Cow::Owned(value.into_owned())),
            verifymd5: self.verifymd5.map(|value| Cow::Owned(value.into_owned())),
            rev: self.rev.map(|value| Cow::Owned(value.into_owned())),
            recipe: Cow::Owned(self.recipe.into_owned()),
            readytime: self.readytime,
            jobid: self.jobid,
            clock: self.clock,
        }
    }

    pub(crate) fn xml(&self, stats: &mut ObsStatistics) -> Result<String> {
        let times = self.clock.finish().context("reading worker build times")?;
        self.xml_at(times, stats)
    }

    fn xml_at(&self, times: BuildTimes, stats: &mut ObsStatistics) -> Result<String> {
        stats.times.total = Phase::seconds(times.elapsed);
        let usage = DiskUsage {
            size: stats.disk_size.map(Measurement::megabytes),
            io_requests: stats.requests.and_then(|sum| u64::try_from(sum).ok()),
            io_sectors: stats.sectors.and_then(|sum| u64::try_from(sum).ok()),
        };
        let disk =
            (usage.size.is_some() || usage.io_requests.is_some() || usage.io_sectors.is_some())
                .then_some(Resource { usage });

        xml::to_string(&BuildStatistics {
            disk,
            memory: stats.memory_size.map(|size| Resource {
                usage: MemoryUsage {
                    size: Measurement::megabytes(size),
                },
            }),
            times: &stats.times,
            info: ResultInfo {
                workerid: &self.workerid,
                hostarch: &self.hostarch,
                srcmd5: self.srcmd5.as_deref(),
                verifymd5: self.verifymd5.as_deref(),
                rev: self.rev.as_deref(),
                file: &self.recipe,
                buildtype: match RecipeType::from_recipe_name(self.recipe.as_bytes()) {
                    Some(RecipeType::Spec) => Some("spec"),
                    Some(RecipeType::Dsc) => Some("dsc"),
                    Some(RecipeType::Arch) => Some("arch"),
                    Some(RecipeType::Apk) => Some("apk"),
                    _ => None,
                },
                readytime: self.readytime,
                starttime: times.start,
                endtime: times.end,
                jobid: self.jobid,
            },
        })
        .context("serializing worker build statistics")
    }
}

fn write_private(dir: &Path, name: &str, contents: &str) -> Result<PathBuf> {
    let path = dir.join(name);
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .with_context(|| format!("creating worker result {name}"))?
        .write_all(contents.as_bytes())
        .with_context(|| format!("writing worker result {name}"))?;
    Ok(path)
}

// BSXML's buildinfo layout, limited to the fields OBS emits in _buildenv.
#[derive(Serialize)]
#[serde(rename = "buildinfo")]
struct BuildEnvironment<'a> {
    #[serde(rename = "@project", skip_serializing_if = "Option::is_none")]
    project: Option<&'a ProjectName>,
    #[serde(rename = "@repository", skip_serializing_if = "Option::is_none")]
    repository: Option<&'a RepoName>,
    #[serde(rename = "@package", skip_serializing_if = "Option::is_none")]
    package: Option<&'a MultibuildName>,
    #[serde(skip_serializing_if = "Option::is_none")]
    arch: Option<&'a Arch>,
    #[serde(skip_serializing_if = "Option::is_none")]
    crossarch: Option<&'a Arch>,
    #[serde(skip_serializing_if = "Option::is_none")]
    srcmd5: Option<&'a SrcMd5>,
    #[serde(skip_serializing_if = "Option::is_none")]
    verifymd5: Option<&'a SrcMd5>,
    #[serde(skip_serializing_if = "Option::is_none")]
    versrel: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    bcnt: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    release: Option<&'a str>,
    config: &'a str,
    // Prepared inputs are an explicit projection, not the dispatched dependency list.
    #[serde(rename = "bdep")]
    dependencies: &'a [BuildDependency],
    #[serde(rename = "module")]
    modules: &'a [String],
    #[serde(skip_serializing_if = "Option::is_none")]
    signflavor: Option<&'a str>,
}

// BSXML's buildstatistics layout. Build download counters are not available here.
#[derive(Serialize)]
#[serde(rename = "buildstatistics")]
struct BuildStatistics<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    disk: Option<Resource<DiskUsage>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    memory: Option<Resource<MemoryUsage>>,
    times: &'a PhaseTimes,
    info: ResultInfo<'a>,
}

#[derive(Serialize)]
struct ResultInfo<'a> {
    workerid: &'a str,
    hostarch: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    srcmd5: Option<&'a SrcMd5>,
    #[serde(skip_serializing_if = "Option::is_none")]
    verifymd5: Option<&'a SrcMd5>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rev: Option<&'a RevSpec>,
    // The dispatched VCS descriptor can contain credentials.
    file: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    buildtype: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    readytime: Option<u64>,
    starttime: u64,
    endtime: u64,
    jobid: u64,
}

#[derive(Serialize)]
struct Resource<T> {
    usage: T,
}

#[derive(Serialize)]
struct DiskUsage {
    #[serde(skip_serializing_if = "Option::is_none")]
    size: Option<Measurement>,
    #[serde(skip_serializing_if = "Option::is_none")]
    io_requests: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    io_sectors: Option<u64>,
}

#[derive(Serialize)]
struct MemoryUsage {
    size: Measurement,
}

#[derive(Debug, Serialize)]
struct Measurement {
    #[serde(rename = "@unit")]
    unit: &'static str,
    #[serde(rename = "$text")]
    value: u64,
}

impl Measurement {
    fn megabytes(value: u64) -> Self {
        Self { unit: "M", value }
    }
}

#[derive(Debug, Serialize)]
struct Phase {
    time: Measurement,
}

impl Default for Phase {
    fn default() -> Self {
        Self::seconds(0)
    }
}

impl Phase {
    fn seconds(value: u64) -> Self {
        Self {
            time: Measurement { unit: "s", value },
        }
    }
}

#[derive(Debug, Default, Serialize)]
struct PhaseTimes {
    total: Phase,
    #[serde(skip_serializing_if = "Option::is_none")]
    preinstall: Option<Phase>,
    #[serde(skip_serializing_if = "Option::is_none")]
    install: Option<Phase>,
    #[serde(skip_serializing_if = "Option::is_none")]
    main: Option<Phase>,
    #[serde(skip_serializing_if = "Option::is_none")]
    postchecks: Option<Phase>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rpmlint: Option<Phase>,
    #[serde(skip_serializing_if = "Option::is_none")]
    buildcmp: Option<Phase>,
    #[serde(skip_serializing_if = "Option::is_none")]
    deltarpms: Option<Phase>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cpusteal: Option<Phase>,
}

#[derive(Debug, Default)]
pub(crate) struct ObsStatistics {
    pub(super) disk_size: Option<u64>,
    pub(super) memory_size: Option<u64>,
    // Sum read and write entries without wrapping before checking the output range.
    requests: Option<u128>,
    sectors: Option<u128>,
    times: PhaseTimes,
}

impl ObsStatistics {
    pub(crate) fn from_sample(sample: Option<&ResourceTelemetry>) -> Self {
        let Some(sample) = sample else {
            return Self::default();
        };
        Self {
            disk_size: sample.disk_peak_bytes.map(|bytes| bytes.div_ceil(MIB)),
            memory_size: sample
                .memory_peak_bytes
                .or(sample.working_set_peak_bytes)
                .map(|bytes| bytes.div_ceil(MIB)),
            times: PhaseTimes {
                main: sample.main_wall_ms.map(|ms| Phase::seconds(ms / 1000)),
                ..PhaseTimes::default()
            },
            ..Self::default()
        }
    }

    pub(super) fn main_seconds(&self) -> Option<u64> {
        self.times.main.as_ref().map(|main| main.time.value)
    }

    pub(super) fn parse(text: &str, vm: VmType) -> Self {
        let mut stats = Self::default();
        for (key, value) in text.lines().filter_map(|line| line.split_once(": ")) {
            // Container builds sample their own cgroup instead of using guest-wide values.
            if vm != VmType::Kvm && (!key.starts_with("TIME_") || key == "TIME_cpusteal") {
                continue;
            }
            let value = value.trim_ascii();
            if !value.as_bytes().iter().all(u8::is_ascii_digit) {
                continue;
            }
            let Ok(value) = value.parse::<u64>() else {
                continue;
            };
            match key {
                "MAX_mb_used_on_disk" => stats.disk_size = Some(value),
                "MAX_mb_used_memory" => stats.memory_size = Some(value),
                "IO_requests_read" | "IO_requests_write" => {
                    *stats.requests.get_or_insert(0) += u128::from(value);
                }
                "IO_sectors_read" | "IO_sectors_write" => {
                    *stats.sectors.get_or_insert(0) += u128::from(value);
                }
                "TIME_preinstall" => stats.times.preinstall = Some(Phase::seconds(value)),
                "TIME_install" => stats.times.install = Some(Phase::seconds(value)),
                "TIME_main_build" => stats.times.main = Some(Phase::seconds(value)),
                "TIME_postchecks" => stats.times.postchecks = Some(Phase::seconds(value)),
                "TIME_rpmlint" => stats.times.rpmlint = Some(Phase::seconds(value)),
                "TIME_buildcmp" => stats.times.buildcmp = Some(Phase::seconds(value)),
                "TIME_deltarpms" => stats.times.deltarpms = Some(Phase::seconds(value)),
                "TIME_cpusteal" => stats.times.cpusteal = Some(Phase::seconds(value)),
                _ => {}
            }
        }
        stats
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SRCMD5: &str = "0123456789abcdef0123456789abcdef";
    const CONFIG: &str = "\n\t  Macros:\r\n%define sample <config>&\"'&#13; ]]> é\n:Macros\n \t";
    const DISPATCHED: &str = r#"<buildinfo project="home:test" repository="standard" package="demo"
        srcserver="https://user:secret@source.example" reposerver="https://user:secret@repo.example">
        <arch>x86_64</arch><hostarch>aarch64</hostarch><crossarch>i586</crossarch>
        <srcmd5>0123456789abcdef0123456789abcdef</srcmd5><rev>42</rev><readytime>1699999997</readytime>
        <vcs>https://user:secret@vcs.example</vcs><job>dispatched-job</job>
        <file>spoofed.dsc</file><versrel>1.0-2</versrel><bcnt>0</bcnt><release>2.1</release>
        <config>dispatched configuration</config><module>base:stable</module>
        <bdep name="dispatched-dependency" annotation="secret"/>
        <signflavor>standard</signflavor>
    </buildinfo>"#;

    fn metadata<'a>(info: &'a BuildInfo, dependencies: &'a [BuildDependency]) -> Metadata<'a> {
        Metadata {
            info,
            config: CONFIG,
            dependencies,
            hostarch: "x86_64",
            workerid: "worker&1",
            jobid: 37,
            recipe: "_service:fetch:demo.spec",
            clock: BuildClock::start(),
        }
    }

    #[test]
    fn buildenv_contains_prepared_inputs_and_preserves_config_text() {
        let mut dispatched: BuildInfo = xml::from_str(DISPATCHED).unwrap();
        let prepared: BuildInfo = xml::from_str(
            r#"<buildinfo><bdep name="glibc" preinstall="1" runscripts="0" version="2.40"
            arch="x86_64" hdrmd5="abcdef0123456789abcdef0123456789" project="Base"
            repository="standard"/></buildinfo>"#,
        )
        .unwrap();
        let generated = metadata(&dispatched, &prepared.build_dependencies)
            .buildenv_xml()
            .unwrap();
        let env: BuildInfo = xml::from_str(&generated).unwrap();
        assert_eq!(env.config.as_deref(), Some(CONFIG));
        assert_eq!(env.project, dispatched.project);
        assert_eq!(env.repository, dispatched.repository);
        assert_eq!(env.package, dispatched.package);
        assert_eq!(env.arch, dispatched.arch);
        assert_eq!(env.crossarch, dispatched.crossarch);
        assert_eq!(env.srcmd5, dispatched.srcmd5);
        assert_eq!(env.verifymd5, dispatched.srcmd5);
        assert_eq!(env.versrel, dispatched.versrel);
        assert_eq!(env.bcnt, Some(0));
        assert_eq!(env.release, dispatched.release);
        assert_eq!(env.modules, dispatched.modules);
        assert_eq!(env.signflavor, dispatched.signflavor);
        assert_eq!(env.build_dependencies, prepared.build_dependencies);
        assert!(!generated.contains("secret"));
        assert!(!generated.contains("spoofed.dsc"));

        dispatched.verifymd5 = Some("abcdef0123456789abcdef0123456789".parse().unwrap());
        let generated = metadata(&dispatched, &[]).buildenv_xml().unwrap();
        let env: BuildInfo = xml::from_str(&generated).unwrap();
        assert_eq!(env.verifymd5, dispatched.verifymd5);
    }

    #[test]
    fn statistics_accept_only_known_numeric_vm_metrics() {
        let mut dispatched: BuildInfo = xml::from_str(DISPATCHED).unwrap();
        dispatched.verifymd5 = Some("abcdef0123456789abcdef0123456789".parse().unwrap());
        let generated = metadata(&dispatched, &[])
            .statistics()
            .into_owned()
            .xml_at(
                BuildTimes {
                    start: 1_700_000_000,
                    end: 1_700_000_004,
                    elapsed: 9,
                },
                &mut ObsStatistics::parse(
                    "MAX_mb_used_on_disk: 1005\nMAX_mb_used_memory: 288\n\
                     IO_requests_read: 12\nIO_requests_write: 3\n\
                     IO_sectors_read: 18446744073709551615\nIO_sectors_write: 1\n\
                     TIME_preinstall: 0\nTIME_install: -1\nTIME_main_build: 7\n\
                     TIME_postchecks: 3: 4\nTIME_rpmlint: +2\nTIME_buildcmp: NaN\n\
                     TIME_deltarpms: 18446744073709551616\nTIME_cpusteal: 1\n\
                     TIME_total: 999\nTIME_download: 999\nworkerid: 999\njobid: 999\n\
                     endtime: 999\nMAX_mb_used_memory: <spoofed/>\n",
                    VmType::Kvm,
                ),
            )
            .unwrap();
        assert_eq!(
            generated,
            format!(
                r#"<buildstatistics>
  <disk>
    <usage>
      <size unit="M">1005</size>
      <io_requests>15</io_requests>
    </usage>
  </disk>
  <memory>
    <usage>
      <size unit="M">288</size>
    </usage>
  </memory>
  <times>
    <total>
      <time unit="s">9</time>
    </total>
    <preinstall>
      <time unit="s">0</time>
    </preinstall>
    <main>
      <time unit="s">7</time>
    </main>
    <cpusteal>
      <time unit="s">1</time>
    </cpusteal>
  </times>
  <info>
    <workerid>worker&amp;1</workerid>
    <hostarch>x86_64</hostarch>
    <srcmd5>{SRCMD5}</srcmd5>
    <verifymd5>abcdef0123456789abcdef0123456789</verifymd5>
    <rev>42</rev>
    <file>_service:fetch:demo.spec</file>
    <buildtype>spec</buildtype>
    <readytime>1699999997</readytime>
    <starttime>1700000000</starttime>
    <endtime>1700000004</endtime>
    <jobid>37</jobid>
  </info>
</buildstatistics>
"#
            )
        );
    }
}
