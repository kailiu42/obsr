// SPDX-License-Identifier: GPL-2.0-or-later
#![no_main]

use libfuzzer_sys::fuzz_target;
use obsr_builder::{
    core::SessionState,
    driver::{read_frame, write_frame},
};

fuzz_target!(|data: &[u8]| {
    let mut input = data;
    let mut encoded = Vec::new();
    let mut output = Vec::new();
    for _ in 0..16 {
        let before = input.len();
        let Ok(frame) = read_frame(&mut input) else {
            break;
        };
        assert!(input.len() < before);
        output.clear();
        write_frame(&mut output, &mut encoded, &frame).expect("decoded frames can be re-encoded");
        let mut wire = output.as_slice();
        assert_eq!(read_frame(&mut wire).expect("encoded frame decodes"), frame);
        assert!(wire.is_empty());
    }

    let mut session = SessionState::default();
    for &op in data.iter().take(128) {
        let terminal = session.outcome();
        match op % 4 {
            0 | 1 => {
                let _ = session.start([op / 4; 32]);
            }
            2 => {
                let _ = session.verified();
            }
            _ => assert_eq!(session.disconnect(), terminal.is_none()),
        }
        if terminal.is_some() {
            assert_eq!(session.outcome(), terminal);
        }
    }
});
