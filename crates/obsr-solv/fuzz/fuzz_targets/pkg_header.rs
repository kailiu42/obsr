#![no_main]

use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use obsr_solv::{BinRef, DistType, Pool};

static DIR: LazyLock<PathBuf> = LazyLock::new(|| {
    let parent = std::env::temp_dir();
    let pid = std::process::id();
    for n in 0.. {
        let dir = parent.join(format!("obsr-fuzz-header-{pid}-{n}"));
        match std::fs::create_dir(&dir) {
            Ok(()) => return dir,
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(err) => panic!("create header fixture directory: {err}"),
        }
    }
    unreachable!("unbounded directory candidates");
});

fuzz_target!(|data: &[u8]| {
    let Some((&kind, data)) = data.split_first() else {
        return;
    };
    let (name, dist) = match kind % 4 {
        0 => ("sample.rpm", DistType::Rpm),
        1 => ("sample.deb", DistType::Deb),
        2 => ("sample.pkg.tar.zst", DistType::Arch),
        _ => ("sample.apk", DistType::Apk),
    };
    let path = DIR.join(name);
    std::fs::write(&path, data).expect("write input header");
    let mut pool = Pool::new();
    pool.set_disttype(dist);
    let result = pool.repo_from_bins(
        "input",
        &DIR,
        &[BinRef {
            path: Path::new(name),
            id: name,
        }],
    );
    std::fs::remove_file(path).expect("remove input header");
    if let Ok(repo) = result {
        for pkg in pool.packages(repo).filter_map(|id| pool.pkg(id)) {
            let _ = pkg.data();
        }
    }
});
