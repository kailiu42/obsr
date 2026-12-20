//! Read a copied Arch `:full.solv` snapshot and print its packages as JSON.

use std::{
    env,
    error::Error,
    fs,
    io::{self, BufWriter, Write},
    path::Path,
    process::ExitCode,
};

use obsr_solv::{BinaryInfo, DistType, Pool};
use serde::Serialize;

#[derive(Serialize)]
struct Package {
    name: String,
    evr: String,
    arch: String,
    requires: Vec<String>,
}

impl From<BinaryInfo> for Package {
    fn from(info: BinaryInfo) -> Self {
        let BinaryInfo {
            name,
            epoch,
            version,
            release,
            arch,
            requires,
            ..
        } = info;

        // Keep the stored EVR spelling, including an explicit zero epoch.
        let mut evr = if let Some(mut epoch) = epoch {
            epoch.push(':');
            epoch.push_str(&version);
            epoch
        } else {
            version
        };
        if let Some(release) = release {
            evr.push('-');
            evr.push_str(&release);
        }
        Self {
            name,
            evr,
            arch,
            requires,
        }
    }
}

fn write_snapshot(path: &Path, out: &mut impl Write) -> Result<(), Box<dyn Error>> {
    let mut pool = Pool::new();
    pool.set_disttype(DistType::Arch);
    let repo = {
        let bytes = fs::read(path).map_err(|err| format!("reading {}: {err}", path.display()))?;
        pool.repo_from_solv("snapshot", &bytes)
            .map_err(|err| format!("decoding {}: {err}", path.display()))?
    };

    // Only start writing once the entire repository has been loaded successfully.
    out.write_all(b"[")?;
    for (index, id) in pool.packages(repo).enumerate() {
        if index != 0 {
            out.write_all(b",")?;
        }
        let package = pool.pkg(id).expect("package enumerated from this pool");
        serde_json::to_writer(&mut *out, &Package::from(package.data()))?;
    }
    out.write_all(b"]\n")?;
    out.flush()?;
    Ok(())
}

fn main() -> ExitCode {
    let mut args = env::args_os().skip(1);
    let Some(path) = args.next().filter(|_| args.next().is_none()) else {
        eprintln!("usage: arch-solv <copied :full.solv>");
        return ExitCode::FAILURE;
    };
    let mut out = BufWriter::new(io::stdout().lock());
    if let Err(err) = write_snapshot(Path::new(&path), &mut out) {
        eprintln!("arch-solv: {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    use serde_json::{Value, json};

    struct SnapshotDir(PathBuf);

    impl SnapshotDir {
        fn new(test: &str) -> Self {
            let path =
                env::temp_dir().join(format!("obsr-arch-solv-{}-{test}", std::process::id()));
            fs::create_dir(&path).expect("create private snapshot directory");
            Self(path)
        }
    }

    impl Drop for SnapshotDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn copied_arch_snapshot_keeps_evr_and_dependency_order() {
        let dir = SnapshotDir::new("roundtrip");
        let path = dir.0.join("copied.solv");
        let mut writer = Pool::new();
        writer.set_disttype(DistType::Arch);
        let repo = writer
            .repo_from_data(
                "fixture",
                &[
                    BinaryInfo {
                        name: "tool".into(),
                        epoch: Some("0".into()),
                        version: "1.2".into(),
                        release: Some("3".into()),
                        arch: "x86_64".into(),
                        // SOLV encodes the relation after plain dependency IDs.
                        requires: vec!["z-runtime".into(), "a-runtime >= 2".into()],
                        ..BinaryInfo::default()
                    },
                    BinaryInfo {
                        name: "runtime".into(),
                        epoch: Some("7".into()),
                        version: "2".into(),
                        arch: "aarch64".into(),
                        ..BinaryInfo::default()
                    },
                    BinaryInfo {
                        name: "data".into(),
                        version: "4".into(),
                        arch: "any".into(),
                        ..BinaryInfo::default()
                    },
                ],
            )
            .expect("add Arch packages");
        let mut snapshot = Vec::new();
        writer
            .write_solv(repo, &mut snapshot)
            .expect("serialize Arch snapshot");
        fs::write(&path, &snapshot).expect("write copied snapshot");

        let mut out = Vec::new();
        write_snapshot(&path, &mut out).expect("decode Arch snapshot");
        let packages: Value = serde_json::from_slice(&out).expect("read package JSON");
        assert_eq!(
            packages,
            json!([
                {"name": "tool", "evr": "0:1.2-3", "arch": "x86_64",
                 "requires": ["z-runtime", "a-runtime >= 2"]},
                {"name": "runtime", "evr": "7:2", "arch": "aarch64", "requires": []},
                {"name": "data", "evr": "4", "arch": "any", "requires": []},
            ])
        );
        assert_eq!(fs::read(&path).expect("reread snapshot"), snapshot);
    }

    #[test]
    fn truncated_snapshot_produces_no_json() {
        let dir = SnapshotDir::new("truncated");
        let path = dir.0.join(":full.solv");
        fs::write(&path, b"SOLV").expect("write truncated snapshot");

        let mut out = Vec::new();
        let err = write_snapshot(&path, &mut out).expect_err("reject truncated snapshot");
        assert!(err.to_string().starts_with("decoding "));
        assert!(
            out.is_empty(),
            "a failed decode must not start a JSON array"
        );
    }
}
