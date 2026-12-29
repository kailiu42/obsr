//! Qualification evidence for recipe check policy, not a release toggle.

mod builds;
mod contract;
mod schedule;

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Read as _;
use std::path::{Component, Path, PathBuf};
use std::process::{ExitCode, Stdio};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, de::DeserializeOwned};

const MAX_JSON_BYTES: u64 = 16 * 1024 * 1024;
const ORDINARY: [&str; 4] = ["rpm", "debian", "arch", "alpine"];
const RELEASES: [&str; 2] = ["kirkstone", "scarthgap"];
const WAVES: [&str; 2] = ["precise", "batch"];
const CACHES: [&str; 2] = ["cold", "warm"];

#[derive(clap::Subcommand)]
pub(crate) enum Command {
    /// Run the QA workflows against an isolated lab and validate their captures.
    Live {
        /// Fresh output directory; never reused.
        #[arg(long)]
        out: PathBuf,
        /// Lab directory containing matrix.json, browser configuration and lab adapters.
        #[arg(long)]
        lab: PathBuf,
        /// Limit in seconds per workflow slice.
        #[arg(long, default_value_t = 14400, value_parser = clap::value_parser!(u32).range(1..=86400))]
        timeout: u32,
    },
    /// Recheck saved evidence; do not execute a collector or qualify an environment.
    Replay {
        #[arg(long)]
        input: PathBuf,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Matrix {
    schema_version: u32,
    obsr_revision: String,
    upgraded_from: String,
    builds: Vec<BuildCell>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BuildCell {
    format: String,
    version: String,
    arch: String,
    backend: String,
    mode: String,
    wave: String,
    cache: String,
}

impl BuildCell {
    fn id(&self) -> String {
        self.parts().join("--")
    }

    fn parts(&self) -> [&str; 7] {
        [
            &self.format,
            &self.version,
            &self.arch,
            &self.backend,
            &self.mode,
            &self.wave,
            &self.cache,
        ]
    }
}

impl Matrix {
    fn validate(&self) -> Result<()> {
        ensure!(self.schema_version == 1, "unsupported check matrix schema");
        for revision in [&self.obsr_revision, &self.upgraded_from] {
            ensure!(
                revision.len() == 40
                    && revision.bytes().all(|c| c.is_ascii_hexdigit())
                    && revision.bytes().any(|c| c != b'0'),
                "matrix revisions must be full Git commit IDs"
            );
        }
        ensure!(
            !self.obsr_revision.eq_ignore_ascii_case(&self.upgraded_from),
            "mixed-version exercise requires distinct releases"
        );

        let mut seen = BTreeSet::new();
        let mut ordinary = BTreeSet::new();
        let mut yocto = BTreeMap::<_, BTreeSet<_>>::new();
        for cell in &self.builds {
            let parts = cell.parts();
            let [format, version, arch, backend, mode, wave, cache] = parts;
            ensure!(
                parts.into_iter().all(|part| {
                    !part.is_empty()
                        && part.len() <= 32
                        && !part.starts_with(['-', '.'])
                        && !part.ends_with('-')
                        && !part.contains("--")
                        && part
                            .bytes()
                            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
                }),
                "invalid path component in build cell {:?}",
                parts
            );
            ensure!(seen.insert(parts), "duplicate cell {}", cell.id());
            if format == "yocto" {
                ensure!(
                    RELEASES.contains(&version)
                        && mode == "server"
                        && WAVES.contains(&wave)
                        && CACHES.contains(&cache),
                    "invalid Yocto cell {}",
                    cell.id()
                );
                yocto
                    .entry((arch, backend))
                    .or_default()
                    .insert((version, wave, cache));
            } else {
                ensure!(
                    ORDINARY.contains(&format)
                        && version != "none"
                        && ["local", "server"].contains(&mode)
                        && (wave, cache) == ("none", "none"),
                    "invalid ordinary cell {}",
                    cell.id()
                );
                ordinary.insert((format, mode));
            }
        }
        for format in ORDINARY {
            for mode in ["local", "server"] {
                ensure!(
                    ordinary.contains(&(format, mode)),
                    "UNVERIFIED: no {mode} {format} cell"
                );
            }
        }
        ensure!(!yocto.is_empty(), "UNVERIFIED: no Yocto cells");
        for ((arch, backend), coverage) in yocto {
            for version in RELEASES {
                for wave in WAVES {
                    for cache in CACHES {
                        ensure!(
                            coverage.contains(&(version, wave, cache)),
                            "UNVERIFIED: Yocto {version}/{arch}/{backend}/{wave}/{cache}"
                        );
                    }
                }
            }
        }
        Ok(())
    }
}

fn evidence_file(root: &Path, relative: &str) -> Result<File> {
    let path = Path::new(relative);
    ensure!(
        !relative.is_empty() && path.components().all(|p| matches!(p, Component::Normal(_))),
        "invalid evidence path: {relative:?}"
    );
    let mut full = root.to_path_buf();
    let mut parts = path.components().peekable();
    while let Some(part) = parts.next() {
        full.push(part);
        let kind = fs::symlink_metadata(&full)
            .with_context(|| format!("required evidence {relative}"))?
            .file_type();
        ensure!(
            if parts.peek().is_some() {
                kind.is_dir()
            } else {
                kind.is_file()
            },
            "expected regular evidence path without symlinks: {relative}"
        );
    }
    File::open(&full).with_context(|| format!("open evidence {relative}"))
}

fn read_json<T: DeserializeOwned>(root: &Path, relative: &str) -> Result<T> {
    let file = evidence_file(root, relative)?;
    let mut bytes = Vec::new();
    file.take(MAX_JSON_BYTES + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= MAX_JSON_BYTES,
        "evidence {relative} exceeds {MAX_JSON_BYTES} bytes"
    );
    serde_json::from_slice(&bytes).with_context(|| format!("decode evidence {relative}"))
}

type Verify = fn(&Path, &Matrix) -> Result<()>;
const SLICES: [(&str, Verify); 3] = [
    ("contract", contract::verify),
    ("schedule", schedule::verify),
    ("builds", builds::verify),
];

pub(super) async fn execute(command: Command, root: &Path) -> Result<ExitCode> {
    let (archive, live) = match command {
        Command::Replay { input } => (input.canonicalize().context("open replay directory")?, None),
        Command::Live { out, lab, timeout } => {
            let lab = lab.canonicalize().context("open isolated lab directory")?;
            let matrix: Matrix = read_json(&lab, "matrix.json")?;
            matrix.validate()?;
            for (name, executable) in [
                ("browser-config.json", false),
                ("schedule-lab", true),
                ("builds-lab", true),
            ] {
                let path = lab.join(name);
                ensure!(
                    path.is_file(),
                    "UNVERIFIED: missing lab input {}",
                    path.display()
                );
                #[cfg(unix)]
                if executable {
                    use std::os::unix::fs::PermissionsExt as _;
                    ensure!(
                        path.metadata()?.permissions().mode() & 0o111 != 0,
                        "UNVERIFIED: lab adapter is not executable: {}",
                        path.display()
                    );
                }
                #[cfg(not(unix))]
                let _ = executable;
            }
            let fixtures = root.canonicalize()?.join("e2e/check");
            for (name, _) in SLICES {
                let driver = fixtures.join(format!("{name}-run.py"));
                ensure!(driver.is_file(), "missing QA workflow {}", driver.display());
            }
            let mut dir = fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt as _;
                dir.mode(0o700);
            }
            dir.create(&out)
                .context("create fresh check evidence directory")?;
            let archive = out.canonicalize()?;
            fs::copy(lab.join("matrix.json"), archive.join("matrix.json"))?;
            (archive, Some((lab, fixtures, timeout)))
        }
    };
    let matrix: Matrix = read_json(&archive, "matrix.json")?;
    matrix.validate()?;
    println!(
        "RFC-0009: {} (upgrade from {}), {} build cells",
        matrix.obsr_revision,
        matrix.upgraded_from,
        matrix.builds.len()
    );
    let mut success = true;
    for (name, verify) in SLICES {
        if let Some((lab, fixtures, timeout)) = &live {
            let diagnostics = tempfile::Builder::new()
                .prefix(&format!("check-{name}-"))
                .tempdir_in(lab)?;
            let log = File::create(diagnostics.path().join("driver.log"))?;
            let result = tokio::process::Command::new("timeout")
                .arg("--kill-after=10s")
                .arg(timeout.to_string())
                .arg("python3")
                .arg(fixtures.join(format!("{name}-run.py")))
                .arg(&archive)
                .current_dir(lab)
                .env("OBSR_QA_CHECK_LAB", lab)
                .env("OBSR_QA_CHECK_MATRIX", archive.join("matrix.json"))
                .env("OBSR_QA_CHECK_FIXTURES", fixtures)
                .stdin(Stdio::null())
                .stdout(Stdio::from(log.try_clone()?))
                .stderr(Stdio::from(log))
                .status()
                .await;
            match result {
                Ok(status) if status.success() => (),
                Ok(status) => {
                    eprintln!(
                        "{name}: UNVERIFIED (workflow exited with {status}); private log: {}",
                        diagnostics.keep().join("driver.log").display()
                    );
                    success = false;
                    continue;
                }
                Err(error) => {
                    eprintln!("{name}: UNVERIFIED (cannot launch workflow: {error})");
                    success = false;
                    continue;
                }
            }
        }
        match verify(&archive, &matrix) {
            Ok(()) => println!(
                "{name}: {} evidence verified",
                if live.is_some() { "live" } else { "archived" }
            ),
            Err(error) => {
                eprintln!("{name}: NOT ACCEPTED: {error:#}");
                success = false;
            }
        }
    }
    if live.is_none() {
        println!("Replay checks archived observations only; no live qualification performed.");
    }
    Ok(if success {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}
