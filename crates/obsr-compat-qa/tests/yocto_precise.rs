use std::{collections::BTreeMap, env};

use anyhow::{Context, Result, ensure};

#[path = "yocto_precise/oracle.rs"]
mod oracle;
#[path = "yocto_precise/regression.rs"]
mod regression;

const MATRIX: [(&str, &str, &str); 6] = [
    ("e2", "kirkstone", "kvm"),
    ("e2", "kirkstone", "podman"),
    ("e2", "scarthgap", "kvm"),
    ("e2", "scarthgap", "podman"),
    ("e3", "scarthgap", "kvm"),
    ("e4", "scarthgap", "kvm"),
];

fn distribution(times: &mut [u64]) -> String {
    times.sort_unstable();
    let half = times.len() / 2;
    let median = u64::midpoint(times[(times.len() - 1) / 2], times[half]);
    format!(
        "samples_ms={times:?} median_ms={median} max_ms={}",
        times[times.len() - 1]
    )
}

#[test]
#[ignore = "requires real OBSR Yocto captures from the nightly runner"]
fn check_captures() -> Result<()> {
    let paths = env::var_os("OBSR_QA_YOCTO_CAPTURES")
        .context("set OBSR_QA_YOCTO_CAPTURES to the nightly evidence directory")?;
    let mut roots = Vec::new();
    for path in env::split_paths(&paths) {
        ensure!(path.is_dir(), "capture path is not a directory");
        let root = path.canonicalize().context("resolve capture directory")?;
        ensure!(!roots.contains(&root), "duplicate capture directory");
        roots.push(root);
    }

    let mut timings = BTreeMap::<_, Vec<(u64, u64)>>::new();
    let mut failed = 0;
    for (index, root) in roots.iter().enumerate() {
        for (scenario, release, backend) in MATRIX {
            let cell = format!("{scenario}-{release}-{backend}");
            match oracle::verify(
                &root.join(format!("{cell}.json")),
                scenario,
                release,
                backend,
            ) {
                Ok(samples) => {
                    for sample in samples {
                        timings
                            .entry((
                                scenario,
                                release,
                                backend,
                                sample.mode,
                                sample.cpus,
                                sample.memory_bytes,
                            ))
                            .or_default()
                            .push((sample.wall_ms, sample.executor_ms));
                    }
                }
                Err(error) => {
                    eprintln!("capture {} {cell}: {error:#}", index + 1);
                    failed += 1;
                }
            }
        }
    }
    let total = roots.len() * MATRIX.len();
    ensure!(failed == 0, "{failed} of {total} Yocto matrix cells failed");
    for ((scenario, release, backend, mode, cpus, memory), times) in timings {
        let (mut wall, mut executor): (Vec<_>, Vec<_>) = times.into_iter().unzip();
        println!(
            "{scenario}/{release}/{backend}/{mode} cpus={cpus} memory_bytes={memory}: \
             wall {}; executor-through-image {}",
            distribution(&mut wall),
            distribution(&mut executor),
        );
    }
    Ok(())
}
