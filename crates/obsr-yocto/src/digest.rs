use std::io::{self, Write};

use obsr_model::types::Sha256;
use sha2::{Digest, Sha256 as Sha256Digest};

#[derive(Default)]
pub(crate) struct DigestWriter(Sha256Digest);

impl DigestWriter {
    pub(crate) fn finish(self) -> Sha256 {
        lower_hex(&self.0.finalize())
            .try_into()
            .expect("SHA-256 encoded as lowercase hex")
    }
}

impl Write for DigestWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.update(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(crate) fn lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut hex = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        hex.push(char::from(HEX[usize::from(byte >> 4)]));
        hex.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    hex
}
