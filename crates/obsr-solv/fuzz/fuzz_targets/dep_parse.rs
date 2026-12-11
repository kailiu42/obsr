#![no_main]

use libfuzzer_sys::fuzz_target;
use obsr_solv::expander::{ExpandRequest, Expander, ExpanderConfig};
use obsr_solv::{BinaryInfo, DistType, Pool, RepoOrder};

fuzz_target!(|data: &[u8]| {
    let Some((&kind, data)) = data.split_first() else {
        return;
    };
    let Ok(input) = std::str::from_utf8(data) else {
        return;
    };
    let dist = match kind % 4 {
        0 => DistType::Rpm,
        1 => DistType::Deb,
        2 => DistType::Arch,
        _ => DistType::Apk,
    };
    let mut pool = Pool::new();
    pool.set_disttype(dist);
    pool.repo_from_data(
        "test",
        &[BinaryInfo {
            name: "package".into(),
            arch: "noarch".into(),
            version: "2".into(),
            ..BinaryInfo::default()
        }],
    )
    .expect("load a fixed package");
    pool.create_whatprovides(RepoOrder::Ordered)
        .expect("index a fixed package");
    let _ = pool.whatprovides(input);
    let expander = Expander::new(&mut pool, &ExpanderConfig::default());
    let _ = expander.expand(&mut pool, &ExpandRequest::from_args([input]));
});
