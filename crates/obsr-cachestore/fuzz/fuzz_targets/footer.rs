#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| obsr_cachestore::fuzz_footer(data));
