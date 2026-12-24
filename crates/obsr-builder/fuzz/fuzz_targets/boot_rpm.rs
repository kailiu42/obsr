// SPDX-License-Identifier: GPL-2.0-or-later
#![no_main]

use libfuzzer_sys::fuzz_target;
use obsr_builder::kvm::extract::fuzz_project_input;

fuzz_target!(|input: &[u8]| fuzz_project_input(input));
