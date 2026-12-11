#![no_main]

use libfuzzer_sys::fuzz_target;
use obsr_solv::meta::{GenMetaAlgo, MetaInput, add_meta, diffdepth_meta, gen_meta};

fuzz_target!(|data: &[u8]| {
    let lines: Vec<_> = data.split(|&b| b == b'\n').take(128).collect();
    let mut output = Vec::new();
    add_meta(&mut output, MetaInput::Lines(&lines), b"binary", None);
    let _ = diffdepth_meta(&lines, MetaInput::Text(data));
    let _ = gen_meta(&[b"binary"], &lines, GenMetaAlgo::Legacy);

    let well_formed: Vec<_> = lines
        .iter()
        .map(|part| {
            let mut line = b"0123456789abcdef0123456789abcdef  binary/".to_vec();
            line.extend_from_slice(part);
            line
        })
        .collect();
    let lines: Vec<_> = well_formed.iter().map(Vec::as_slice).collect();
    let _ = gen_meta(&[b"binary"], &lines, GenMetaAlgo::CycleAware);
});
