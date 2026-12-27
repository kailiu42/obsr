//! Merge shard OBS newc archives without buffering binary payloads.

use std::fmt::Write as _;
use std::io;
use std::pin::Pin;

use bytes::Bytes;
use futures_util::{Stream, StreamExt as _, stream};
use obsr_backend::DownloadBody;

const HEADER_LEN: usize = 110;
const MAX_NAME_FIELD_LEN: usize = 4096;
const ERROR_CHUNK_LEN: usize = 4096;
const ZEROES: &[u8] = &[0; 3];
pub(super) const TRAILER: &[u8] = b"07070100000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000b00000000TRAILER!!!\0\0\0\0";

/// Stream the members in batch order, followed by their combined `.errors` and one trailer.
pub(super) fn merge(
    batches: impl Stream<Item = io::Result<DownloadBody>> + Send + 'static,
) -> DownloadBody {
    Box::pin(stream::try_unfold(
        Merger {
            batches: Box::pin(batches),
            shard: None,
            errors: Vec::new(),
            tail: None,
        },
        |mut merger| async move { Ok(merger.next().await?.map(|chunk| (chunk, merger))) },
    ))
}

/// Encode unavailable selectors in the same format as a shard's `.errors` member.
pub(super) fn unavailable(names: &[impl std::fmt::Display]) -> DownloadBody {
    let mut errors = String::new();
    for name in names {
        writeln!(errors, "{name}: not available").expect("formatting into a String cannot fail");
    }
    Box::pin(stream::iter(Tail::new(Bytes::from(errors)).map(Ok)))
}

/// Encode a pinned member without buffering its payload.
pub(super) fn member(name: &str, size: u64, mtime: u32, body: DownloadBody) -> DownloadBody {
    let header = member_header(name, size, mtime);
    let pad = Bytes::from_static(&ZEROES[..padding(size)]);
    let padding = (!pad.is_empty()).then_some(Ok(pad));
    Box::pin(
        stream::iter([Ok(header)])
            .chain(body)
            .chain(stream::iter(padding)),
    )
}

fn member_header(name: &str, len: u64, mtime: u32) -> Bytes {
    let (size, high, low) = if len >= u64::from(u32::MAX) {
        (u32::MAX, (len >> 32) as u32, len as u32)
    } else {
        (len as u32, 0, 0)
    };
    let name_len = name.len() + 1;
    let pad = padding((HEADER_LEN + name_len) as u64);
    let zeros = "\0\0\0";
    Bytes::from(format!(
        "07070100000000000081a4000000000000000000000001{mtime:08x}{size:08x}0000000000000000{high:08x}{low:08x}{name_len:08x}00000000{name}\0{}",
        &zeros[..pad]
    ))
}

struct Merger<S> {
    batches: Pin<Box<S>>,
    shard: Option<Shard>,
    // Only error text is accumulated: newc needs its combined length before the payload.
    errors: Vec<u8>,
    tail: Option<Tail>,
}

impl<S: Stream<Item = io::Result<DownloadBody>>> Merger<S> {
    async fn next(&mut self) -> io::Result<Option<Bytes>> {
        loop {
            if let Some(tail) = &mut self.tail {
                return Ok(tail.next());
            }
            if let Some(shard) = &mut self.shard {
                if let Some(chunk) = shard.next(&mut self.errors).await? {
                    return Ok(Some(chunk));
                }
                self.shard = None;
            }
            match self.batches.next().await.transpose()? {
                Some(body) => self.shard = Some(Shard::new(body)),
                None => self.tail = Some(Tail::new(Bytes::from(std::mem::take(&mut self.errors)))),
            }
        }
    }
}

struct Shard {
    body: DownloadBody,
    pending: Bytes,
    remaining: u64,
    pad: usize,
}

impl Shard {
    fn new(body: DownloadBody) -> Self {
        Self {
            body,
            pending: Bytes::new(),
            remaining: 0,
            pad: 0,
        }
    }

    async fn next(&mut self, errors: &mut Vec<u8>) -> io::Result<Option<Bytes>> {
        if self.remaining != 0 {
            let chunk = self.take(self.remaining).await?;
            self.remaining -= chunk.len() as u64;
            return Ok(Some(chunk));
        }
        if self.pad != 0 {
            let chunk = self.take(self.pad as u64).await?;
            check_padding(&chunk)?;
            self.pad -= chunk.len();
            return Ok(Some(chunk));
        }

        loop {
            let mut fixed = [0; HEADER_LEN];
            self.fill(&mut fixed).await?;
            if !fixed.starts_with(b"070701") {
                return Err(invalid("invalid shard newc magic"));
            }
            let size = member_size(&fixed)?;
            let name_len = hex(&fixed[94..102])? as usize;
            if !(1..=MAX_NAME_FIELD_LEN).contains(&name_len) {
                return Err(invalid("invalid shard newc name length"));
            }
            let head_len = (HEADER_LEN + name_len).next_multiple_of(4);
            let mut head = Vec::with_capacity(head_len);
            head.extend_from_slice(&fixed);
            head.resize(head_len, 0);
            self.fill(&mut head[HEADER_LEN..]).await?;
            let end = head[HEADER_LEN..HEADER_LEN + name_len]
                .iter()
                .position(|&byte| byte == 0)
                .filter(|&len| len != 0)
                .ok_or_else(|| invalid("invalid shard newc name"))?
                + HEADER_LEN;
            check_padding(&head[end..])?;

            match &head[HEADER_LEN..end] {
                b"TRAILER!!!" => {
                    if size != 0 {
                        return Err(invalid("shard newc trailer has a payload"));
                    }
                    // Consume optional block padding and observe any body error at EOF.
                    check_padding(&self.pending)?;
                    while let Some(chunk) = self.body.next().await.transpose()? {
                        check_padding(&chunk)?;
                    }
                    return Ok(None);
                }
                b".errors" => {
                    let mut remaining = size;
                    while remaining != 0 {
                        let chunk = self.take(remaining).await?;
                        remaining -= chunk.len() as u64;
                        errors.extend_from_slice(&chunk);
                    }
                    let mut pad = [0; 3];
                    self.fill(&mut pad[..padding(size)]).await?;
                    check_padding(&pad)?;
                }
                _ => {
                    self.remaining = size;
                    self.pad = padding(size);
                    return Ok(Some(Bytes::from(head)));
                }
            }
        }
    }

    async fn take(&mut self, max: u64) -> io::Result<Bytes> {
        while self.pending.is_empty() {
            self.pending = self.body.next().await.transpose()?.ok_or_else(|| {
                io::Error::new(io::ErrorKind::UnexpectedEof, "truncated shard newc archive")
            })?;
        }
        let len = max.min(self.pending.len() as u64) as usize;
        Ok(self.pending.split_to(len))
    }

    async fn fill(&mut self, mut buf: &mut [u8]) -> io::Result<()> {
        while !buf.is_empty() {
            let chunk = self.take(buf.len() as u64).await?;
            let (head, rest) = buf.split_at_mut(chunk.len());
            head.copy_from_slice(&chunk);
            buf = rest;
        }
        Ok(())
    }
}

fn member_size(header: &[u8; HEADER_LEN]) -> io::Result<u64> {
    let size = hex(&header[54..62])?;
    if size == u32::MAX {
        // OBS uses rdevmajor and rdevminor for the high and low size words.
        let high = u64::from(hex(&header[78..86])?);
        let low = u64::from(hex(&header[86..94])?);
        Ok((high << 32) | low)
    } else {
        Ok(u64::from(size))
    }
}

fn hex(field: &[u8]) -> io::Result<u32> {
    field
        .iter()
        .try_fold(0, |value, &byte| {
            Some((value << 4) | char::from(byte).to_digit(16)?)
        })
        .ok_or_else(|| invalid("invalid shard newc hex field"))
}

fn check_padding(bytes: &[u8]) -> io::Result<()> {
    if bytes.iter().any(|&byte| byte != 0) {
        return Err(invalid("invalid shard newc padding"));
    }
    Ok(())
}

fn invalid(detail: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, detail)
}

fn padding(size: u64) -> usize {
    (size.wrapping_neg() & 3) as usize
}

struct Tail([Bytes; 4]);

impl Tail {
    fn new(errors: Bytes) -> Self {
        let len = errors.len() as u64;
        let header = if errors.is_empty() {
            Bytes::new()
        } else {
            member_header(".errors", len, 0)
        };
        Self([
            header,
            errors,
            Bytes::from_static(&ZEROES[..padding(len)]),
            Bytes::from_static(TRAILER),
        ])
    }
}

impl Iterator for Tail {
    type Item = Bytes;

    fn next(&mut self) -> Option<Self::Item> {
        let bytes = self.0.iter_mut().find(|bytes| !bytes.is_empty())?;
        Some(bytes.split_to(bytes.len().min(ERROR_CHUNK_LEN)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn member(archive: &mut Vec<u8>, name: &str, data: &[u8]) {
        let size = data.len();
        let namesize = name.len() + 1;
        archive.extend_from_slice(
            format!(
                "07070100000000000081a400000000000000000000000100000000{size:08x}00000000000000000000000000000000{namesize:08x}00000000{name}\0"
            )
            .as_bytes(),
        );
        archive.resize(archive.len().next_multiple_of(4), 0);
        archive.extend_from_slice(data);
        archive.resize(archive.len().next_multiple_of(4), 0);
    }

    fn chunked(bytes: Vec<u8>, width: usize) -> DownloadBody {
        let bytes = Bytes::from(bytes);
        let offsets = (0..bytes.len()).step_by(width);
        Box::pin(stream::iter(offsets.map(move |start| {
            Ok(bytes.slice(start..(start + width).min(bytes.len())))
        })))
    }

    async fn collect(mut body: DownloadBody) -> io::Result<Vec<u8>> {
        let mut bytes = Vec::new();
        while let Some(chunk) = body.next().await.transpose()? {
            bytes.extend_from_slice(&chunk);
        }
        Ok(bytes)
    }

    #[tokio::test]
    async fn merges_chunked_members_and_errors_before_one_trailer() -> io::Result<()> {
        let mut first = Vec::new();
        member(&mut first, "first.rpm", b"\0rpm!");
        member(
            &mut first,
            ".errors",
            b"gone: not available\nother: not available\n",
        );
        first.extend_from_slice(TRAILER);
        first.extend_from_slice(&[0; 5]);

        let mut last = Vec::new();
        member(&mut last, "last.rpm", b"\xff\0");
        member(&mut last, ".errors", b"missing: not available\n");
        last.extend_from_slice(TRAILER);

        let batches = stream::iter([
            Ok(chunked(first, 7)),
            Ok(unavailable(&["changed".to_owned()])),
            Ok(chunked(last, 1)),
        ]);
        let mut expected = Vec::new();
        member(&mut expected, "first.rpm", b"\0rpm!");
        member(&mut expected, "last.rpm", b"\xff\0");
        member(
            &mut expected,
            ".errors",
            b"gone: not available\nother: not available\nchanged: not available\nmissing: not available\n",
        );
        expected.extend_from_slice(TRAILER);
        assert_eq!(collect(merge(batches)).await?, expected);
        Ok(())
    }

    #[tokio::test]
    async fn streams_extended_member_header_and_payload_without_waiting_for_the_rest()
    -> io::Result<()> {
        // A newc member with zero low size word, above the 32-bit size boundary.
        let head = Bytes::from_static(
            b"07070100000000000081a400000000000000000000000100000000\
              ffffffff000000000000000000000001000000000000000200000000x\0",
        );
        let fixed = (&head[..HEADER_LEN]).try_into().expect("fixed newc header");
        assert_eq!(member_size(fixed)?, 1 << 32);
        let payload = Bytes::from_static(b"\0abc");
        let shard: DownloadBody = Box::pin(stream::iter([Ok(head.clone()), Ok(payload.clone())]));
        let mut merged = merge(stream::iter([Ok(shard)]));
        assert_eq!(merged.next().await.transpose()?, Some(head));
        assert_eq!(merged.next().await.transpose()?, Some(payload));
        assert_eq!(
            merged
                .next()
                .await
                .expect("truncated body must yield a stream error")
                .expect_err("truncated member must not produce another chunk")
                .kind(),
            io::ErrorKind::UnexpectedEof
        );
        Ok(())
    }
}
