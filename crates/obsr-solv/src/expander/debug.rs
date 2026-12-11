use std::fmt::Arguments;
use std::io::{self, Write};

const BOTH: u8 = 1;
const STDOUT: u8 = 2;
const CAPTURE: u8 = 4;
// XS formats each message in a 1 KiB buffer including its terminating NUL.
const MAX_FRAGMENT: usize = 1023;

pub(super) struct Trace {
    flags: u8,
    bytes: Vec<u8>,
}

impl Trace {
    pub(super) fn new(flags: u8) -> Self {
        Self {
            flags,
            bytes: Vec::new(),
        }
    }

    pub(super) fn enabled(&self) -> bool {
        self.flags != 0
    }

    pub(super) fn write(&mut self, args: Arguments<'_>) {
        if self.flags & (BOTH | STDOUT | CAPTURE) == 0 {
            return;
        }
        let start = self.bytes.len();
        self.bytes
            .write_fmt(args)
            .expect("formatting into a byte vector cannot fail");
        self.bytes.truncate(start + MAX_FRAGMENT);
        if self.flags & (BOTH | STDOUT) != 0 {
            let fragment = &self.bytes[start..];
            let mut stdout = io::stdout().lock();
            let _ = stdout.write_all(fragment);
            if fragment.first() != Some(&b' ') || fragment.last() == Some(&b'\n') {
                let _ = stdout.flush();
            }
        }
        if self.flags & (BOTH | CAPTURE) == 0 {
            self.bytes.truncate(start);
        }
    }

    pub(super) fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }
}
