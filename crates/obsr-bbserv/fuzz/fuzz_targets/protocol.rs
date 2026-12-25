#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| obsr_bbserv::fuzz_protocol(input));
