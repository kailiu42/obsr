use sha2::{Digest as _, Sha256};
use tokio::io::{AsyncBufReadExt as _, AsyncRead, BufReader};

use crate::signing::steps::StepError;

const MAGIC: &[u8; 6] = b"070701";
const HEADER_LEN: usize = 110;
const TRAILER: &str = "TRAILER!!!";
const SUFFIX: &str = ".sig";
const MODE_REGULAR: u32 = 0o100000;
const MAX_MEMBERS: usize = 65_536;
const MAX_SIGNED_NAME_BYTES: usize = 4 * 1024;
const MAX_NAME_FIELD_BYTES: usize = MAX_SIGNED_NAME_BYTES - SUFFIX.len() + 1;
const MAX_NAME_BYTES: usize = 32 * 1024 * 1024;
const MAX_MEMBER_BYTES: u64 = 1 << 30;
const MAX_REQUEST_BYTES: u64 = 16 << 30;
const READ_CHUNK_BYTES: usize = 64 * 1024;

/// Shared budget for all successfully inspected requests in a signing batch.
#[derive(Debug, Default, Clone, Copy)]
pub(in crate::signing) struct Limits {
    members: usize,
    name_bytes: usize,
    request_bytes: u64,
}

impl Limits {
    fn charge_request(&mut self, size: u64) -> Result<(), StepError> {
        self.request_bytes = self
            .request_bytes
            .checked_add(size)
            .filter(|&total| total <= MAX_REQUEST_BYTES)
            .ok_or_else(|| invalid("request archive byte budget exceeded"))?;
        Ok(())
    }

    fn charge_member(&mut self, name: &str) -> Result<(), StepError> {
        self.members = self
            .members
            .checked_add(1)
            .filter(|&total| total <= MAX_MEMBERS)
            .ok_or_else(|| invalid("member count limit exceeded"))?;
        self.name_bytes = self
            .name_bytes
            .checked_add(name.len() + SUFFIX.len())
            .filter(|&total| total <= MAX_NAME_BYTES)
            .ok_or_else(|| invalid("member name byte budget exceeded"))?;
        Ok(())
    }
}

/// An archive member in input order, with its original name spelling.
#[derive(Debug)]
pub(in crate::signing) struct Member {
    /// Validated name, possibly starting with `./`.
    pub(in crate::signing) name: String,
    /// SHA-256 of the raw member body.
    pub(in crate::signing) digest: [u8; 32],
}

/// Inspect the entire sealed archive before any member becomes eligible for signing.
///
/// Returns `None` without charging the shared budget if the claim has stopped.
///
/// # Errors
///
/// Rejects invalid archives, seal mismatches, budget violations, and read failures.
pub(in crate::signing) async fn inspect<R: AsyncRead + Unpin>(
    reader: R,
    size: u64,
    expected: [u8; 32],
    limits: &mut Limits,
    stopped: impl Fn() -> bool,
) -> Result<Option<Vec<Member>>, StepError> {
    if stopped() {
        return Ok(None);
    }
    let mut next = *limits;
    next.charge_request(size)?;
    let archive = Sealed {
        reader: BufReader::with_capacity(READ_CHUNK_BYTES, reader),
        remaining: size,
        digest: Sha256::new(),
        stopped,
    };
    match archive.inspect(expected, &mut next).await {
        Ok(members) => {
            *limits = next;
            Ok(Some(members))
        }
        Err(InspectError::Stopped) => Ok(None),
        Err(InspectError::Step(error)) => Err(error),
    }
}

enum InspectError {
    Stopped,
    Step(StepError),
}

impl From<StepError> for InspectError {
    fn from(error: StepError) -> Self {
        Self::Step(error)
    }
}

struct Sealed<R, S> {
    reader: BufReader<R>,
    remaining: u64,
    digest: Sha256,
    stopped: S,
}

impl<R: AsyncRead + Unpin, S: Fn() -> bool> Sealed<R, S> {
    async fn inspect(
        mut self,
        expected: [u8; 32],
        limits: &mut Limits,
    ) -> Result<Vec<Member>, InspectError> {
        let mut members = Vec::new();
        let mut header = [0; HEADER_LEN];
        let mut name = [0; MAX_NAME_FIELD_BYTES];
        loop {
            self.read_exact(&mut header).await?;
            let [_, mode, _, _, links, _, size, _, _, _, _, name_len, check] =
                parse_header(&header)?;
            let name_len = name_len as usize;
            if !(2..=name.len()).contains(&name_len) || check != 0 {
                return Err(invalid("invalid name field length or checksum").into());
            }
            let name_field = &mut name[..name_len];
            self.read_exact(name_field).await?;
            let name = name_field
                .strip_suffix(b"\0")
                .and_then(|bytes| str::from_utf8(bytes).ok())
                .ok_or_else(|| invalid("expected a NUL-terminated UTF-8 name"))?;
            self.read_zeroes(padding((HEADER_LEN + name_len) as u64) as u64)
                .await?;
            if name == TRAILER {
                if size != 0 || members.is_empty() {
                    return Err(invalid("invalid trailer or empty archive").into());
                }
                break;
            }

            let size = u64::from(size);
            if mode & !0o7777 != MODE_REGULAR || links != 1 {
                return Err(invalid("expected a single-link regular file").into());
            }
            if size > MAX_MEMBER_BYTES {
                return Err(invalid("member size limit exceeded").into());
            }
            validate_name(name)?;
            limits.charge_member(name)?;
            let digest = self.read_body(size).await?;
            self.read_zeroes(padding(size) as u64).await?;
            members.push(Member {
                name: name.to_owned(),
                digest,
            });
        }

        validate_collisions(&members, &self.stopped)?;
        self.read_zeroes(self.remaining).await?;
        self.check_stopped()?;
        let trailing = self.reader.fill_buf().await.map_err(StepError::retry)?;
        if !trailing.is_empty() {
            return Err(invalid("bytes found beyond the sealed archive size").into());
        }
        self.check_stopped()?;
        if <[u8; 32]>::from(self.digest.finalize()) != expected {
            return Err(invalid("sealed archive SHA-256 mismatch").into());
        }
        Ok(members)
    }

    fn check_stopped(&self) -> Result<(), InspectError> {
        if (self.stopped)() {
            return Err(InspectError::Stopped);
        }
        Ok(())
    }

    async fn read_chunk(
        &mut self,
        max: u64,
        on_bytes: impl FnOnce(&[u8]) -> Result<(), StepError>,
    ) -> Result<usize, InspectError> {
        self.check_stopped()?;
        if max > self.remaining {
            return Err(invalid("truncated archive within sealed size").into());
        }
        let bytes = self.reader.fill_buf().await.map_err(StepError::retry)?;
        if bytes.is_empty() {
            return Err(invalid("unexpected end of sealed archive").into());
        }
        let len = (bytes.len() as u64).min(max) as usize;
        let bytes = &bytes[..len];
        on_bytes(bytes)?;
        self.digest.update(bytes);
        self.reader.consume(len);
        self.remaining -= len as u64;
        Ok(len)
    }

    async fn read_exact(&mut self, mut out: &mut [u8]) -> Result<(), InspectError> {
        while !out.is_empty() {
            let len = self
                .read_chunk(out.len() as u64, |bytes| {
                    out[..bytes.len()].copy_from_slice(bytes);
                    Ok(())
                })
                .await?;
            out = &mut out[len..];
        }
        Ok(())
    }

    async fn read_body(&mut self, mut size: u64) -> Result<[u8; 32], InspectError> {
        let mut digest = Sha256::new();
        while size != 0 {
            size -= self
                .read_chunk(size, |bytes| {
                    digest.update(bytes);
                    Ok(())
                })
                .await? as u64;
        }
        Ok(digest.finalize().into())
    }

    async fn read_zeroes(&mut self, mut size: u64) -> Result<(), InspectError> {
        while size != 0 {
            size -= self
                .read_chunk(size, |bytes| {
                    if bytes.iter().any(|&byte| byte != 0) {
                        return Err(invalid("nonzero archive padding"));
                    }
                    Ok(())
                })
                .await? as u64;
        }
        Ok(())
    }
}

fn invalid(reason: &str) -> StepError {
    StepError::permanent(format!("invalid pesign newc archive: {reason}"))
}

fn parse_header(header: &[u8; HEADER_LEN]) -> Result<[u32; 13], StepError> {
    if &header[..MAGIC.len()] != MAGIC {
        return Err(invalid("expected uncompressed 070701 magic"));
    }
    let mut fields = [0; 13];
    for (field, raw) in fields
        .iter_mut()
        .zip(header[MAGIC.len()..].as_chunks::<8>().0)
    {
        *field = raw
            .iter()
            .try_fold(0, |value, byte| {
                Some(value << 4 | char::from(*byte).to_digit(16)?)
            })
            .ok_or_else(|| invalid("invalid hexadecimal header field"))?;
    }
    Ok(fields)
}

fn canonical(name: &str) -> &str {
    name.strip_prefix("./").unwrap_or(name)
}

fn validate_name(name: &str) -> Result<(), StepError> {
    let name = canonical(name);
    if name == TRAILER
        || name.contains('\\')
        || name.chars().any(char::is_control)
        || name.split('/').any(|part| matches!(part, "" | "." | ".."))
    {
        return Err(invalid("unsafe member path"));
    }
    Ok(())
}

fn validate_collisions(
    members: &[Member],
    stopped: &impl Fn() -> bool,
) -> Result<(), InspectError> {
    let mut names: Vec<_> = members
        .iter()
        .map(|member| canonical(&member.name))
        .collect();
    names.sort_unstable();
    let mut prefix = [0; MAX_SIGNED_NAME_BYTES + 1];
    for (index, &name) in names.iter().enumerate() {
        if stopped() {
            return Err(InspectError::Stopped);
        }
        if names.get(index + 1) == Some(&name) {
            return Err(invalid("duplicate member path").into());
        }
        let end = name.len();
        prefix[..end].copy_from_slice(name.as_bytes());
        prefix[end] = b'/';
        if has_descendant(&names, &prefix[..=end]) {
            return Err(invalid("member path is also a directory").into());
        }
        let signed_end = end + SUFFIX.len();
        prefix[end..signed_end].copy_from_slice(SUFFIX.as_bytes());
        prefix[signed_end] = b'/';
        // Appending .sig changes only the basename, never its ancestor directories.
        if has_descendant(&names, &prefix[..=signed_end]) {
            return Err(invalid("signature path is also a directory").into());
        }
    }
    Ok(())
}

fn has_descendant(names: &[&str], prefix: &[u8]) -> bool {
    let index = names.partition_point(|name| name.as_bytes() < prefix);
    names
        .get(index)
        .is_some_and(|name| name.as_bytes().starts_with(prefix))
}

fn padding(size: u64) -> usize {
    (size.wrapping_neg() & 3) as usize
}

/// Append one signature record with the supplied distinct inode and no source metadata.
pub(in crate::signing) fn append(out: &mut Vec<u8>, member: &Member, signature: &[u8], inode: u32) {
    record(
        out,
        &member.name,
        SUFFIX,
        signature,
        inode,
        MODE_REGULAR | 0o644,
    );
}

/// Append the aligned `newc` trailer. No additional blocking padding is needed.
pub(in crate::signing) fn finish(out: &mut Vec<u8>) {
    record(out, TRAILER, "", b"", 0, 0);
}

fn record(out: &mut Vec<u8>, name: &str, suffix: &str, data: &[u8], inode: u32, mode: u32) {
    let name_len = name.len() + suffix.len() + 1;
    let size = u32::try_from(data.len()).expect("validated signature length fits newc header");
    let namesize = u32::try_from(name_len).expect("validated signature name fits newc header");
    let fields = [inode, mode, 0, 0, 1, 0, size, 0, 0, 0, 0, namesize, 0];
    let mut header = [b'0'; HEADER_LEN];
    header[..MAGIC.len()].copy_from_slice(MAGIC);
    for (raw, field) in header[MAGIC.len()..]
        .as_chunks_mut::<8>()
        .0
        .iter_mut()
        .zip(fields)
    {
        for (index, byte) in raw.iter_mut().rev().enumerate() {
            *byte = b"0123456789abcdef"[((field >> (index * 4)) & 15) as usize];
        }
    }
    out.extend_from_slice(&header);
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(suffix.as_bytes());
    out.extend_from_slice(&[0; 4][..1 + padding((HEADER_LEN + name_len) as u64)]);
    out.extend_from_slice(data);
    out.extend_from_slice(&[0; 3][..padding(u64::from(size))]);
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;

    fn archive(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        for (index, &(name, body)) in entries.iter().enumerate() {
            record(
                &mut out,
                name,
                "",
                body,
                index as u32 + 1,
                MODE_REGULAR | 0o644,
            );
        }
        finish(&mut out);
        out
    }

    async fn inspect_bytes(input: &[u8], limits: &mut Limits) -> Result<Vec<Member>, StepError> {
        inspect(
            input,
            input.len() as u64,
            Sha256::digest(input).into(),
            limits,
            || false,
        )
        .await
        .map(|members| members.expect("claim was not stopped"))
    }

    #[tokio::test]
    async fn accepts_empty_members_and_preserves_spelling_order_and_raw_digests() {
        let long = vec![b'A'; READ_CHUNK_BYTES + 9];
        let mut input = archive(&[("./dir/β", &long), ("a", b"")]);
        input.extend_from_slice(&[0; 23]);
        let found = inspect_bytes(&input, &mut Limits::default())
            .await
            .expect("valid request");
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].name, "./dir/β");
        assert_eq!(found[0].digest, <[u8; 32]>::from(Sha256::digest(&long)));
        assert_eq!(found[1].name, "a");
        assert_eq!(found[1].digest, <[u8; 32]>::from(Sha256::digest(b"")));

        let mut signature_archive = Vec::new();
        append(&mut signature_archive, &found[0], b"signature", 12);
        assert_eq!(
            &signature_archive[..HEADER_LEN],
            concat!(
                "070701", "0000000c", "000081a4", "00000000", "00000000", "00000001", "00000000",
                "00000009", "00000000", "00000000", "00000000", "00000000", "0000000d", "00000000",
            )
            .as_bytes(),
        );
        finish(&mut signature_archive);
        let signed = inspect_bytes(&signature_archive, &mut Limits::default())
            .await
            .expect("valid signature archive");
        assert_eq!(signed[0].name, "./dir/β.sig");
        assert_eq!(
            signed[0].digest,
            <[u8; 32]>::from(Sha256::digest(b"signature"))
        );
    }

    #[tokio::test]
    async fn rejects_ambiguous_paths_and_collisions_in_either_order() {
        for name in [
            "/a",
            "./../a",
            "././a",
            "a//b",
            "a/",
            "a\\b",
            "a\0b",
            "a\u{85}",
            "./TRAILER!!!",
        ] {
            let input = archive(&[(name, b"")]);
            assert!(
                inspect_bytes(&input, &mut Limits::default()).await.is_err(),
                "{name:?}"
            );
        }
        for (first, second) in [("x", "./x"), ("x", "./x/y"), ("x", "./x.sig/y")] {
            for names in [[first, second], [second, first]] {
                let input = archive(&[(names[0], b""), ("x-", b""), (names[1], b"")]);
                assert!(
                    inspect_bytes(&input, &mut Limits::default()).await.is_err(),
                    "{names:?}"
                );
            }
        }
    }

    #[tokio::test]
    async fn rejects_bad_framing_and_metadata_even_if_seal_matches() {
        // Both the name field with its header and the one-byte body need three pad bytes.
        let valid = archive(&[("ab", b"c")]);
        let trailer = HEADER_LEN + 10;
        for (offset, byte) in [
            (5, b'2'),                       // crc archive magic
            (6, b'+'),                       // nonhex inode
            (18, b'a'),                      // symlink type
            (6 + 4 * 8 + 7, b'2'),           // hard link
            (6 + 12 * 8 + 7, b'1'),          // unexpected checksum
            (HEADER_LEN, 0xff),              // invalid UTF-8
            (HEADER_LEN + 2, b'x'),          // missing name terminator
            (HEADER_LEN + 3, 1),             // name padding
            (HEADER_LEN + 7, 1),             // body padding
            (trailer + 6 + 6 * 8 + 7, b'1'), // trailer body size
        ] {
            let mut input = valid.clone();
            input[offset] = byte;
            assert!(
                inspect_bytes(&input, &mut Limits::default()).await.is_err(),
                "offset {offset}"
            );
        }
        for input in [
            &valid[..valid.len() - 1],
            &archive(&[]),
            &[valid.as_slice(), &[1]].concat(),
        ] {
            assert!(inspect_bytes(input, &mut Limits::default()).await.is_err());
        }
    }

    #[tokio::test]
    async fn checks_sealed_length_and_hash_and_stops_without_charging_budget() {
        let input = archive(&[("a", b"payload")]);
        let digest = Sha256::digest(&input).into();
        let size = input.len() as u64;
        let mut limits = Limits {
            members: MAX_MEMBERS - 1,
            ..Limits::default()
        };
        for (size, expected) in [(size - 1, digest), (size + 1, digest), (size, [0; 32])] {
            assert!(matches!(
                inspect(input.as_slice(), size, expected, &mut limits, || false).await,
                Err(StepError::Permanent(_))
            ));
        }
        let checks = Cell::new(0);
        assert!(
            inspect(input.as_slice(), size, digest, &mut limits, || {
                checks.set(checks.get() + 1);
                checks.get() > 4
            })
            .await
            .expect("cancellation is not an error")
            .is_none()
        );
        inspect_bytes(&input, &mut limits)
            .await
            .expect("last available member");
        assert!(inspect_bytes(&input, &mut limits).await.is_err());
    }

    #[tokio::test]
    async fn enforces_name_body_and_aggregate_byte_limits() {
        let name = "a".repeat(MAX_SIGNED_NAME_BYTES - SUFFIX.len());
        let input = archive(&[(&name, b"")]);
        for mut limits in [
            Limits {
                name_bytes: MAX_NAME_BYTES - MAX_SIGNED_NAME_BYTES,
                ..Limits::default()
            },
            Limits {
                request_bytes: MAX_REQUEST_BYTES - input.len() as u64,
                ..Limits::default()
            },
        ] {
            inspect_bytes(&input, &mut limits)
                .await
                .expect("exact limit");
            assert!(inspect_bytes(&input, &mut limits).await.is_err());
        }

        let mut input = archive(&[(&(name + "a"), b"")]);
        assert!(inspect_bytes(&input, &mut Limits::default()).await.is_err());
        input = archive(&[("a", b"")]);
        let size_offset = 6 + 6 * 8;
        input[size_offset..size_offset + 8].copy_from_slice(b"40000001");
        let error = inspect_bytes(&input, &mut Limits::default())
            .await
            .expect_err("oversized member");
        assert!(error.to_string().contains("member size limit"));
    }
}
