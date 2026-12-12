//! Streaming SVR4 newc reader for repository upload members.

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;

use axum::body::Bytes;
use axum::http::StatusCode;
use obsr_db::build::binaries::BinaryFile;
use obsr_filestore::{Volume, VolumePath};
use obsr_model::types::FileName;
use obsr_storage_client::server::response::ApiError;

use super::receive::{Input, MAX_BASENAME_BYTES, binary_stem, finish, storage_error, too_large};

const MAGIC: &[u8; 6] = b"070701";
const HEADER_BYTES: usize = 110;
const TRAILER: &str = "TRAILER!!!";
// newc permits additional NULs in the name field for data alignment.
const MAX_NAME_FIELD_BYTES: usize = 4096;
const MODE_TYPE: u32 = 0o170000;
const MODE_REGULAR: u32 = 0o100000;

pub(super) async fn stage(
    input: Input,
    volume: &Volume,
    dir: &VolumePath,
) -> Result<Vec<BinaryFile>, ApiError> {
    let mut archive = Archive(input);
    let mut files = BTreeMap::new();
    while let Some(Member { name, mut data }) = archive.next().await? {
        let entry = match files.entry(name) {
            Entry::Vacant(entry) => entry,
            Entry::Occupied(entry) => {
                return Err(invalid_archive(format!(
                    "duplicate member {}",
                    entry.key().as_str()
                )));
            }
        };
        let path = dir.join(entry.key().as_str()).map_err(storage_error)?;
        let mut writer = volume.writer().await.map_err(storage_error)?;
        while let Some(bytes) = data.chunk().await? {
            writer.write_bytes(bytes).await.map_err(storage_error)?;
        }
        entry.insert(finish(volume, writer, &path).await?);
    }
    Ok(files
        .into_iter()
        .map(|(name, object)| object.catalog(name))
        .collect())
}

struct Archive(Input);

impl Archive {
    async fn next(&mut self) -> Result<Option<Member<'_>>, ApiError> {
        let input = &mut self.0;
        let mut header = [0; HEADER_BYTES];
        read_exact(input, &mut header).await?;
        if !header.starts_with(MAGIC) {
            return Err(invalid_archive("expected newc magic 070701"));
        }
        let mut fields = [0; 13];
        for (field, bytes) in fields
            .iter_mut()
            .zip(header[MAGIC.len()..].as_chunks::<8>().0)
        {
            *field = bytes
                .iter()
                .try_fold(0, |value, &byte| {
                    Some((value << 4) | char::from(byte).to_digit(16)?)
                })
                .ok_or_else(|| invalid_archive("non-hexadecimal header field"))?;
        }
        let [_, mode, _, _, _, _, size, _, _, _, _, namesize, check] = fields;
        if check != 0 {
            return Err(invalid_archive("non-zero newc checksum field"));
        }
        let namesize = namesize as usize;
        if !(1..=MAX_NAME_FIELD_BYTES).contains(&namesize) {
            return Err(invalid_archive("invalid name field length"));
        }
        let mut name = [0; MAX_NAME_FIELD_BYTES];
        let name_field = &mut name[..namesize];
        read_exact(input, name_field).await?;
        let end = name_field
            .iter()
            .position(|&byte| byte == 0)
            .ok_or_else(|| invalid_archive("unterminated member name"))?;
        if name_field[end..].iter().any(|&byte| byte != 0) {
            return Err(illegal_file(&String::from_utf8_lossy(name_field)));
        }
        read_padding(input, HEADER_BYTES + namesize).await?;
        let name = std::str::from_utf8(&name_field[..end])
            .map_err(|_| illegal_file(&String::from_utf8_lossy(&name_field[..end])))?;
        if name == TRAILER {
            if size != 0 {
                return Err(invalid_archive("trailer has a data payload"));
            }
            // Block padding is commonly emitted after the trailer. Consume
            // it to observe stream errors and enforce the aggregate byte cap.
            while let Some(padding) = input.chunk(usize::MAX).await? {
                if padding.iter().any(|&byte| byte != 0) {
                    return Err(invalid_archive("unexpected data after trailer"));
                }
            }
            return Ok(None);
        }
        if mode & MODE_TYPE != MODE_REGULAR
            || name.len() > MAX_BASENAME_BYTES
            || (binary_stem(name).is_none() && !name.ends_with(".iso") && !name.ends_with(".meta"))
        {
            return Err(illegal_file(name));
        }
        let name: FileName = name.try_into().map_err(|_| illegal_file(name))?;
        if u64::from(size) > input.limit() {
            return Err(too_large());
        }
        let size = size as usize;
        Ok(Some(Member {
            name,
            data: MemberData {
                input,
                remaining: size,
                size,
            },
        }))
    }
}

struct Member<'archive> {
    name: FileName,
    data: MemberData<'archive>,
}

struct MemberData<'archive> {
    input: &'archive mut Input,
    remaining: usize,
    size: usize,
}

impl MemberData<'_> {
    async fn chunk(&mut self) -> Result<Option<Bytes>, ApiError> {
        if self.remaining == 0 {
            return Ok(None);
        }
        let bytes = self
            .input
            .chunk(self.remaining)
            .await?
            .ok_or_else(truncated)?;
        self.remaining -= bytes.len();
        if self.remaining == 0 {
            read_padding(self.input, self.size).await?;
        }
        Ok(Some(bytes))
    }
}

async fn read_exact(input: &mut Input, mut buf: &mut [u8]) -> Result<(), ApiError> {
    while !buf.is_empty() {
        let bytes = input.chunk(buf.len()).await?.ok_or_else(truncated)?;
        let (head, tail) = buf.split_at_mut(bytes.len());
        head.copy_from_slice(&bytes);
        buf = tail;
    }
    Ok(())
}

async fn read_padding(input: &mut Input, size: usize) -> Result<(), ApiError> {
    let mut padding = [0; 3];
    let count = (4 - size % 4) % 4;
    read_exact(input, &mut padding[..count]).await?;
    if padding[..count].iter().any(|&byte| byte != 0) {
        return Err(invalid_archive("non-zero alignment padding"));
    }
    Ok(())
}

fn truncated() -> ApiError {
    invalid_archive("truncated archive or missing trailer")
}

fn invalid_archive(detail: impl std::fmt::Display) -> ApiError {
    ApiError::new(
        StatusCode::BAD_REQUEST,
        "invalid_cpio",
        format!("invalid cpio archive: {detail}"),
    )
}

fn illegal_file(name: &str) -> ApiError {
    ApiError::new(
        StatusCode::BAD_REQUEST,
        "invalid_cpio",
        format!("illegal file in cpio archive: {name}"),
    )
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;
    use std::fmt::Write as _;

    use axum::body::Body;
    use axum::response::IntoResponse as _;
    use futures_util::stream;
    use obsr_filestore::{VolumeIdentity, VolumeOptions};
    use proptest::prelude::*;

    use super::*;

    fn write_entry(archive: &mut Vec<u8>, name: &str, mode: u32, data: &[u8]) {
        let mut header = String::from("070701");
        for field in [
            0,
            mode,
            0,
            0,
            1,
            0,
            u32::try_from(data.len()).expect("test payload fits a newc field"),
            0,
            0,
            0,
            0,
            u32::try_from(name.len() + 1).expect("test name fits a newc field"),
            0,
        ] {
            write!(header, "{field:08x}").expect("format a newc header field");
        }
        archive.extend_from_slice(header.as_bytes());
        archive.extend_from_slice(name.as_bytes());
        archive.push(0);
        archive.resize(archive.len().next_multiple_of(4), 0);
        archive.extend_from_slice(data);
        archive.resize(archive.len().next_multiple_of(4), 0);
    }

    fn archive(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut bytes = Vec::new();
        for &(name, data) in entries {
            write_entry(&mut bytes, name, MODE_REGULAR | 0o644, data);
        }
        write_entry(&mut bytes, "TRAILER!!!", 0, b"");
        bytes
    }

    fn fragmented(bytes: Vec<u8>, width: usize) -> Body {
        let bytes = Bytes::from(bytes);
        Body::from_stream(stream::iter((0..bytes.len()).step_by(width).map(
            move |start| {
                let end = (start + width).min(bytes.len());
                Ok::<_, Infallible>(bytes.slice(start..end))
            },
        )))
    }

    async fn decode(input: Input) -> Result<Vec<(String, Vec<u8>)>, ApiError> {
        let mut archive = Archive(input);
        let mut entries = Vec::new();
        while let Some(Member { name, mut data }) = archive.next().await? {
            let mut payload = Vec::new();
            while let Some(bytes) = data.chunk().await? {
                payload.extend_from_slice(&bytes);
            }
            entries.push((name.into(), payload));
        }
        Ok(entries)
    }

    #[tokio::test]
    async fn reads_multiple_aligned_members_across_frames() {
        let entries: &[(&str, &[u8])] = &[
            ("a.pkg.tar.zst", b"12345"),
            ("another.meta", b"\0\0"),
            ("media.iso", b""),
        ];
        let mut bytes = archive(entries);
        bytes.resize(bytes.len().next_multiple_of(512), 0);
        let cap = bytes.len() as u64;
        let decoded = decode(Input::new(fragmented(bytes, 7), cap))
            .await
            .expect("decode members crossing frames");
        let expected: Vec<_> = entries
            .iter()
            .map(|&(name, data)| (name.to_owned(), data.to_vec()))
            .collect();
        assert_eq!(decoded, expected);
    }

    #[tokio::test]
    async fn trailer_only_is_a_valid_empty_archive() {
        let decoded = decode(Input::new(fragmented(archive(&[]), 1), u64::MAX))
            .await
            .expect("decode a trailer only");
        assert!(decoded.is_empty());
    }

    #[tokio::test]
    async fn rejects_truncation_in_header_data_or_trailer() {
        let member = b"member bytes";
        let mut bytes = Vec::new();
        write_entry(&mut bytes, "a.rpm", MODE_REGULAR | 0o644, member);
        let member_len = bytes.len();
        write_entry(&mut bytes, "TRAILER!!!", 0, b"");
        for cut in [0, 109, member_len - 5, member_len, bytes.len() - 1] {
            let error = decode(Input::new(Body::from(bytes[..cut].to_vec()), u64::MAX))
                .await
                .expect_err("truncated input cannot complete an archive");
            assert_eq!(error.into_response().status(), StatusCode::BAD_REQUEST);
        }
    }

    #[tokio::test]
    async fn rejects_other_magic_and_content_after_trailer() {
        let mut wrong_magic = archive(&[]);
        wrong_magic[5] = b'2'; // SVR4 CRC, not newc.
        let mut extra = archive(&[]);
        extra.extend_from_slice(b"another archive or garbage");
        for bytes in [wrong_magic, extra] {
            let error = decode(Input::new(Body::from(bytes), u64::MAX))
                .await
                .expect_err("reject unsupported magic or trailing content");
            assert_eq!(error.into_response().status(), StatusCode::BAD_REQUEST);
        }
    }

    #[tokio::test]
    async fn rejects_unconfined_names_nonregular_members_and_unsupported_suffixes() {
        for (name, mode) in [
            ("sub/a.rpm", MODE_REGULAR),
            ("../a.rpm", MODE_REGULAR),
            ("..", MODE_REGULAR),
            (".", MODE_REGULAR),
            (".hidden.rpm", MODE_REGULAR),
            ("nested.cpio", MODE_REGULAR),
            ("directory.rpm", 0o040000),
            ("symlink.rpm", 0o120000),
        ] {
            let mut bytes = Vec::new();
            write_entry(&mut bytes, name, mode | 0o644, b"");
            write_entry(&mut bytes, "TRAILER!!!", 0, b"");
            let error = decode(Input::new(Body::from(bytes), u64::MAX))
                .await
                .expect_err("reject illegal archive member");
            assert_eq!(
                error.into_response().status(),
                StatusCode::BAD_REQUEST,
                "accepted {name:?} with mode {mode:o}"
            );
        }
    }

    #[tokio::test]
    async fn rejects_over_limit_members_and_archive_overhead() {
        let mut over_member = archive(&[("a.rpm", b"")]);
        over_member[54..62].copy_from_slice(b"00000400");
        let mut over_padding = archive(&[]);
        over_padding.resize(513, 0);
        for bytes in [over_member, over_padding] {
            let error = decode(Input::new(fragmented(bytes, 39), 512))
                .await
                .expect_err("enforce the archive byte limit");
            assert_eq!(
                error.into_response().status(),
                StatusCode::PAYLOAD_TOO_LARGE
            );
        }
    }

    #[tokio::test]
    async fn rejects_duplicate_members() -> anyhow::Result<()> {
        let root = tempfile::tempdir()?;
        let volume = Volume::open(
            root.path(),
            VolumeIdentity::new("repo", 1),
            VolumeOptions::default(),
        )
        .await?;
        let dir = "staged".parse()?;
        let bytes = archive(&[("duplicate.meta", b"first"), ("duplicate.meta", b"second")]);
        let error = stage(Input::new(Body::from(bytes), u64::MAX), &volume, &dir)
            .await
            .expect_err("reject a second member with the same name");
        assert_eq!(error.into_response().status(), StatusCode::BAD_REQUEST);
        Ok(())
    }

    proptest! {
        #[test]
        fn newc_round_trip(
            entries in prop::collection::btree_map(
                "[a-z0-9]{1,20}\\.(rpm|deb|pkg\\.tar\\.zst|apk|iso|meta)",
                prop::collection::vec(any::<u8>(), 0..128),
                0..12,
            ),
            width in 1..150_usize,
        ) {
            let members: Vec<_> = entries.iter().map(|(name, data)| (name.as_str(), data.as_slice())).collect();
            let bytes = archive(&members);
            let cap = bytes.len() as u64;
            let rt = tokio::runtime::Builder::new_current_thread().build().expect("create test runtime");
            let decoded = rt.block_on(decode(Input::new(fragmented(bytes, width), cap))).expect("round-trip newc");
            prop_assert_eq!(decoded, entries.into_iter().collect::<Vec<_>>());
        }
    }
}
