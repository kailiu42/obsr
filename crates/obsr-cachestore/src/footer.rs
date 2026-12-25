use std::{io, os::unix::fs::FileExt, str};

use obsr_filestore::{ObjectReader, StoreError};
use obsr_storage_client::cache::{CacheClass, CacheKey};

const MAGIC: [u8; 8] = *b"OBSRCACH";
const VERSION: u8 = 1;
const FIXED_LEN: usize = 53;
const MAX_PATH_LEN: usize = 64 * 1024;

// The logical path comes immediately before the fixed footer, so both can be
// located using bounded positioned reads even when the body is very large.
#[derive(Debug, PartialEq, Eq)]
struct FixedFooter {
    size: u64,
    sha256: [u8; 32],
    path_len: usize,
}

pub(crate) struct Footer {
    pub(crate) size: u64,
    pub(crate) sha256: [u8; 32],
    pub(crate) path: String,
}

pub(crate) fn encode(size: u64, sha256: [u8; 32], path: &str) -> Result<Vec<u8>, StoreError> {
    if path.len() > MAX_PATH_LEN {
        return Err(StoreError::ObjectTooLarge);
    }
    let mut trailer = Vec::with_capacity(path.len() + FIXED_LEN);
    trailer.extend_from_slice(path.as_bytes());
    trailer.extend_from_slice(&MAGIC);
    trailer.push(VERSION);
    trailer.extend_from_slice(&size.to_le_bytes());
    trailer.extend_from_slice(&sha256);
    trailer.extend_from_slice(&(path.len() as u32).to_le_bytes());
    Ok(trailer)
}

fn decode_fixed(bytes: &[u8; FIXED_LEN], file_len: u64) -> Option<FixedFooter> {
    let (magic, rest) = bytes.split_at(8);
    let (&version, rest) = rest.split_first()?;
    let (size, rest) = rest.split_at(8);
    let (sha256, path_len) = rest.split_at(32);
    if magic != MAGIC || version != VERSION {
        return None;
    }
    let size = u64::from_le_bytes(size.try_into().ok()?);
    let path_len = u32::from_le_bytes(path_len.try_into().ok()?) as usize;
    if !(1..=MAX_PATH_LEN).contains(&path_len)
        || size.checked_add((path_len + FIXED_LEN) as u64)? != file_len
    {
        return None;
    }
    Some(FixedFooter {
        size,
        sha256: sha256.try_into().ok()?,
        path_len,
    })
}

pub(crate) fn read(reader: &ObjectReader) -> Result<Option<Footer>, StoreError> {
    let Some(offset) = reader.len().checked_sub(FIXED_LEN as u64) else {
        return Ok(None);
    };
    let file = reader.file();
    let mut bytes = [0; FIXED_LEN];
    match file.read_exact_at(&mut bytes, offset) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(error) => return Err(error.into()),
    }
    let Some(fixed) = decode_fixed(&bytes, reader.len()) else {
        return Ok(None);
    };
    let mut path = vec![0; fixed.path_len];
    match file.read_exact_at(&mut path, fixed.size) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(error) => return Err(error.into()),
    }
    Ok(String::from_utf8(path).ok().map(|path| Footer {
        size: fixed.size,
        sha256: fixed.sha256,
        path,
    }))
}

/// Exercises fixed-footer decoding and path validation with untrusted file bytes.
#[doc(hidden)]
pub fn fuzz_footer(file: &[u8]) {
    let Some((payload, fixed)) = file.split_last_chunk::<FIXED_LEN>() else {
        return;
    };
    if let Some(footer) = decode_fixed(fixed, file.len() as u64) {
        let (body, path) = payload.split_at(footer.size as usize);
        assert_eq!(path.len(), footer.path_len);
        if let Ok(path) = str::from_utf8(path)
            && let Ok(key) = CacheKey::new(1, CacheClass::Sstate, path)
        {
            assert_eq!(key.path().as_str(), path);
            assert_eq!(body.len() as u64, footer.size);
        }
    }
}

#[cfg(kani)]
#[kani::proof]
fn arbitrary_footer_accepts_only_bounded_exact_ranges() {
    let bytes: [u8; FIXED_LEN] = kani::any();
    let len: u64 = kani::any();
    if let Some(footer) = decode_fixed(&bytes, len) {
        assert!(footer.path_len > 0);
        assert!(footer.path_len <= MAX_PATH_LEN);
        assert_eq!(footer.size, len - FIXED_LEN as u64 - footer.path_len as u64);
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    proptest! {
        #[test]
        fn encoded_footer_matches_body_and_path(
            size in any::<u64>(),
            sha256 in any::<[u8; 32]>(),
            path in ".{1,100}",
        ) {
            let trailer = encode(size, sha256, &path)?;
            let (name, fixed) = trailer.split_last_chunk::<FIXED_LEN>().expect("fixed footer");
            prop_assert_eq!(name, path.as_bytes());
            let len = size.checked_add(trailer.len() as u64);
            prop_assert_eq!(decode_fixed(fixed, len.unwrap_or(u64::MAX)), len.map(|_| FixedFooter {
                size,
                sha256,
                path_len: path.len(),
            }));
        }
    }

    #[test]
    fn rejects_malformed_length_and_versions() -> Result<(), StoreError> {
        let trailer = encode(3, [0; 32], "foo")?;
        let (_, fixed) = trailer
            .split_last_chunk::<FIXED_LEN>()
            .expect("fixed footer");
        let mut fixed = *fixed;
        let len = 3 + trailer.len() as u64;
        assert!(decode_fixed(&fixed, len - 1).is_none());
        assert!(decode_fixed(&fixed, len + 1).is_none());
        fixed[8] = VERSION + 1;
        assert!(decode_fixed(&fixed, len).is_none());
        fixed[8] = VERSION;
        fixed[9..17].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(decode_fixed(&fixed, u64::MAX).is_none());
        fixed[9..17].copy_from_slice(&3_u64.to_le_bytes());
        let oversized = MAX_PATH_LEN as u32 + 1;
        fixed[FIXED_LEN - 4..].copy_from_slice(&oversized.to_le_bytes());
        assert!(decode_fixed(&fixed, 3 + FIXED_LEN as u64 + u64::from(oversized)).is_none());
        Ok(())
    }

    #[test]
    fn replay_footer_regressions() {
        fuzz_footer(include_bytes!("../fuzz/regressions/footer/truncated"));
        fuzz_footer(include_bytes!("../fuzz/regressions/footer/oversized-path"));
        fuzz_footer(include_bytes!("../fuzz/regressions/footer/valid-layout"));
    }
}
