#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use obsr_solv::expander::{ExpandRequest, Expander, ExpanderConfig};
use obsr_solv::{BinaryInfo, Pool, RepoOrder};

#[derive(Arbitrary, Debug)]
struct Input {
    packages: Vec<(u8, Vec<u8>)>,
    requests: Vec<u8>,
}

fn name(value: u8) -> String {
    format!("pkg-{}", value % 16)
}

fuzz_target!(|input: Input| {
    let packages: Vec<_> = input
        .packages
        .iter()
        .take(16)
        .map(|(index, deps)| BinaryInfo {
            name: name(*index),
            arch: "noarch".into(),
            version: "1".into(),
            requires: deps.iter().copied().take(8).map(name).collect(),
            ..BinaryInfo::default()
        })
        .collect();
    let mut pool = Pool::new();
    pool.repo_from_data("test", &packages)
        .expect("load bounded synthetic packages");
    pool.create_whatprovides(RepoOrder::Ordered)
        .expect("index packages");
    let expander = Expander::new(&mut pool, &ExpanderConfig::default());
    let requests: Vec<_> = input.requests.into_iter().take(16).map(name).collect();
    let args: Vec<_> = requests.iter().map(String::as_str).collect();
    let request = ExpandRequest::from_args(&args);
    let _ = expander.expand(&mut pool, &request);
});
