//! Streaming OBS newc archive encoding, including its extended size fields.

use std::fmt::Write as _;
use std::io;
use std::pin::Pin;
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use futures_util::{Stream, StreamExt as _, stream};
use obsr_filestore::{ObjectReader, ObjectStream};
use obsr_model::types::FileName;

const FIXED_HEADER_LEN: usize = 110;
const TRAILER: &[u8] = b"07070100000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000b00000000TRAILER!!!\0\0\0\0";
const ZEROES: &[u8] = &[0; 3];
const ERROR_CHUNK_SIZE: usize = 4 * 1024;

/// A member whose file has been pinned, or whose lookup/open failed.
pub(super) enum Entry {
    File {
        name: FileName,
        reader: ObjectReader,
    },
    Unavailable(String),
}

/// Encode entries in order, followed by `.errors` if needed and the OBS trailer.
pub(super) fn archive(
    entries: impl Stream<Item = io::Result<Entry>>,
) -> impl Stream<Item = io::Result<Bytes>> {
    let writer = Writer {
        entries: Box::pin(entries),
        part: Part::Entries,
        errors: String::new(),
        padding: 0,
    };
    stream::try_unfold(writer, |mut writer| async move {
        Ok(writer.next().await?.map(|bytes| (bytes, writer)))
    })
}

enum Part {
    Entries,
    File {
        stream: ObjectStream,
        remaining: u64,
    },
    Errors(Bytes),
    Trailer,
    Finished,
}

struct Writer<S> {
    entries: Pin<Box<S>>,
    part: Part,
    errors: String,
    padding: usize,
}

impl<S: Stream<Item = io::Result<Entry>>> Writer<S> {
    async fn next(&mut self) -> io::Result<Option<Bytes>> {
        loop {
            match &mut self.part {
                Part::Entries => {
                    if let Some(pad) = self.take_padding() {
                        return Ok(Some(pad));
                    }
                    match self.entries.next().await.transpose()? {
                        Some(Entry::File { name, reader }) => {
                            let len = reader.len();
                            let head = header(name.as_str(), len, mtime(reader.mtime()));
                            if len != 0 {
                                self.part = Part::File {
                                    stream: reader.range(0, len).await.map_err(io::Error::other)?,
                                    remaining: len,
                                };
                                self.padding = padding(len);
                            }
                            return Ok(Some(head));
                        }
                        Some(Entry::Unavailable(name)) => {
                            writeln!(self.errors, "{name}: not available")
                                .expect("formatting into a String cannot fail");
                        }
                        None if self.errors.is_empty() => self.part = Part::Trailer,
                        None => {
                            let errors = Bytes::from(std::mem::take(&mut self.errors));
                            let len = errors.len() as u64;
                            self.part = Part::Errors(errors);
                            self.padding = padding(len);
                            return Ok(Some(header(".errors", len, mtime(SystemTime::now()))));
                        }
                    }
                }
                Part::File { stream, remaining } => {
                    let chunk = stream.next().await.transpose()?.ok_or_else(|| {
                        io::Error::new(io::ErrorKind::UnexpectedEof, "cpio member was truncated")
                    })?;
                    // The reader is bounded by the declared member length.
                    *remaining -= chunk.len() as u64;
                    if *remaining == 0 {
                        self.part = Part::Entries;
                    }
                    return Ok(Some(chunk));
                }
                Part::Errors(errors) => {
                    let chunk = errors.split_to(errors.len().min(ERROR_CHUNK_SIZE));
                    if errors.is_empty() {
                        self.part = Part::Trailer;
                    }
                    return Ok(Some(chunk));
                }
                Part::Trailer => {
                    if let Some(pad) = self.take_padding() {
                        return Ok(Some(pad));
                    }
                    self.part = Part::Finished;
                    return Ok(Some(Bytes::from_static(TRAILER)));
                }
                Part::Finished => return Ok(None),
            }
        }
    }

    fn take_padding(&mut self) -> Option<Bytes> {
        let len = std::mem::take(&mut self.padding);
        (len != 0).then(|| Bytes::from_static(&ZEROES[..len]))
    }
}

fn header(name: &str, len: u64, mtime: u32) -> Bytes {
    // OBS stores large lengths in rdevmajor/rdevminor, even at the sentinel itself.
    let (size, high, low) = if len >= u64::from(u32::MAX) {
        (u32::MAX, (len >> 32) as u32, len as u32)
    } else {
        (len as u32, 0, 0)
    };
    let namesize = name.len() + 1;
    let unpadded = FIXED_HEADER_LEN + namesize;
    let pad = padding(unpadded as u64);
    let mut head = String::with_capacity(unpadded + pad);
    // Fixed fields: ino=0, mode=0100644, uid=gid=0, nlink=1, dev=0, check=0.
    write!(
        head,
        "07070100000000000081a4000000000000000000000001{mtime:08x}{size:08x}0000000000000000{high:08x}{low:08x}{namesize:08x}00000000{name}\0",
    )
    .expect("formatting into a String cannot fail");
    head.push_str(&"\0\0\0"[..pad]);
    Bytes::from(head)
}

fn padding(len: u64) -> usize {
    (len.wrapping_neg() & 3) as usize
}

fn mtime(time: SystemTime) -> u32 {
    match time.duration_since(UNIX_EPOCH) {
        Ok(duration) => duration.as_secs() as u32,
        Err(error) => {
            let duration = error.duration();
            // stat reports whole seconds rounded down, even before the epoch.
            (duration.as_secs() as u32)
                .wrapping_add(u32::from(duration.subsec_nanos() != 0))
                .wrapping_neg()
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use obsr_filestore::{Volume, VolumeIdentity, VolumeOptions, VolumePath};

    use super::*;

    #[test]
    fn newc_headers_match_upstream_makecpiohead() {
        // Generated by BSCpio::makecpiohead in upstream d0db5019b2.
        let cases: [(&str, u64, u32, &[u8], usize); 4] = [
            (
                "foo",
                3,
                0x12345678,
                b"07070100000000000081a40000000000000000000000011234567800000003000000000000000000000000000000000000000400000000foo\0\0\0",
                1,
            ),
            (
                "café",
                4,
                0,
                b"07070100000000000081a40000000000000000000000010000000000000004000000000000000000000000000000000000000600000000caf\xc3\xa9\0",
                0,
            ),
            (
                "x",
                0xffffffff,
                1,
                b"07070100000000000081a400000000000000000000000100000001ffffffff000000000000000000000000ffffffff0000000200000000x\0",
                1,
            ),
            (
                "xx",
                0x123456789,
                2,
                b"07070100000000000081a400000000000000000000000100000002ffffffff000000000000000000000001234567890000000300000000xx\0\0\0\0",
                3,
            ),
        ];
        for (name, len, mtime, expected, pad) in cases {
            assert_eq!(header(name, len, mtime).as_ref(), expected, "{name}");
            assert_eq!(padding(len), pad, "{name}");
        }
    }

    #[tokio::test]
    async fn errors_end_the_archive_before_the_fixed_unpadded_trailer() -> io::Result<()> {
        let entries = stream::iter([
            Ok(Entry::Unavailable("missing".to_owned())),
            Ok(Entry::Unavailable("absent".to_owned())),
        ]);
        let mut archive = std::pin::pin!(archive(entries));
        let mut bytes = Vec::new();
        while let Some(chunk) = archive.next().await.transpose()? {
            bytes.extend_from_slice(&chunk);
        }
        assert_eq!(&bytes[54..62], b"0000002d");
        assert_eq!(&bytes[110..120], b".errors\0\0\0");
        assert_eq!(
            &bytes[120..],
            b"missing: not available\nabsent: not available\n\0\0\0\
              07070100000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000b00000000TRAILER!!!\0\0\0\0"
        );
        Ok(())
    }

    #[tokio::test]
    async fn truncation_after_the_member_header_aborts_the_archive() -> anyhow::Result<()> {
        let root = tempfile::tempdir()?;
        let volume = Volume::open(
            root.path(),
            VolumeIdentity::new("repo", "cpio-test"),
            VolumeOptions::default(),
        )
        .await?;
        let path: VolumePath = "example".parse()?;
        let file = root.path().join("example");
        fs::write(&file, b"example")?;
        let reader = volume.open_object(&path).await?;
        let entries = stream::iter([Ok(Entry::File {
            name: "example".parse()?,
            reader,
        })]);
        let mut archive = std::pin::pin!(archive(entries));
        let header = archive.next().await.transpose()?.expect("member header");
        assert_eq!(&header[54..62], b"00000007");
        fs::OpenOptions::new().write(true).open(file)?.set_len(1)?;
        let data = archive.next().await.transpose()?.expect("partial data");
        assert_eq!(&data[..], b"e");
        let error = archive
            .next()
            .await
            .expect("stream reports truncation")
            .expect_err("member did not reach its declared length");
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
        assert!(archive.next().await.is_none());
        Ok(())
    }
}
