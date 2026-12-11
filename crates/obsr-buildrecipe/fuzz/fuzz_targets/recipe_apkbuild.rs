#![no_main]

#[path = "../../tests/fuzz_inputs/mod.rs"]
mod fuzz_inputs;

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| fuzz_inputs::run("recipe_apkbuild", data));
