use serde_json::Value;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt};

use crate::{Error, Limits};

const CHUNK_HEADER: &[u8] = b"{\"chunk-stream\":null}\n";

/// Reuses line and message buffers. A line is consumed or rejected before the
/// next one is fetched, and chunks cannot nest.
pub(crate) struct Framing {
    limits: Limits,
    line: Vec<u8>,
    message: Vec<u8>,
}

impl Framing {
    pub(crate) fn new(limits: Limits) -> Self {
        Self {
            limits,
            line: Vec::new(),
            message: Vec::new(),
        }
    }

    pub(crate) async fn line(
        &mut self,
        input: &mut (impl AsyncBufRead + Unpin),
    ) -> Result<Option<&[u8]>, Error> {
        read_line(input, &mut self.line, self.limits.max_line_bytes.get()).await
    }

    pub(crate) async fn json(
        &mut self,
        input: &mut (impl AsyncBufRead + Unpin),
    ) -> Result<Option<Value>, Error> {
        let Some(line) = read_line(
            input,
            &mut self.line,
            self.limits
                .max_line_bytes
                .get()
                .min(self.limits.max_message_bytes.get()),
        )
        .await?
        else {
            return Ok(None);
        };
        let value = parse(line)?;
        if !chunk_header(&value) {
            return Ok(Some(value));
        }
        self.message.clear();
        let mut chunks = 0;
        loop {
            let chunk = read_line(input, &mut self.line, self.limits.max_line_bytes.get())
                .await?
                .ok_or(Error::Protocol("unfinished chunk stream"))?;
            if chunk.is_empty() {
                let value = parse(&self.message)?;
                return if chunk_header(&value) {
                    Err(Error::Protocol("nested chunk stream"))
                } else {
                    Ok(Some(value))
                };
            }
            chunks = bounded_sum(chunks, 1, self.limits.max_chunks.get())?;
            append(
                &mut self.message,
                chunk,
                self.limits.max_message_bytes.get(),
            )?;
        }
    }

    pub(crate) async fn write_json(
        &mut self,
        output: &mut (impl AsyncWrite + Unpin),
        value: &Value,
    ) -> Result<(), Error> {
        let reply = value.to_string();
        let limit = self.limits.max_line_bytes.get();
        if reply.len() > self.limits.max_message_bytes.get() {
            return Err(Error::MessageLimit);
        }
        if reply.len() <= limit {
            return self.write_line(output, reply.as_bytes()).await;
        }
        // Validate before sending the header, including UTF-8 boundaries and
        // the chunk count. Each data line must decode independently.
        let mut tail = reply.as_str();
        let mut chunks = 0;
        while !tail.is_empty() {
            chunks = bounded_sum(chunks, 1, self.limits.max_chunks.get())?;
            tail = &tail[chunk_end(tail, limit)?..];
        }
        if CHUNK_HEADER.len() - 1 > limit {
            return Err(Error::MessageLimit);
        }
        output.write_all(CHUNK_HEADER).await?;
        tail = reply.as_str();
        while !tail.is_empty() {
            let end = chunk_end(tail, limit)?;
            output.write_all(&tail.as_bytes()[..end]).await?;
            output.write_all(b"\n").await?;
            tail = &tail[end..];
        }
        self.write_line(output, b"").await
    }

    pub(crate) async fn write_line(
        &self,
        output: &mut (impl AsyncWrite + Unpin),
        content: &[u8],
    ) -> Result<(), Error> {
        if content.len() > self.limits.max_line_bytes.get() {
            return Err(Error::MessageLimit);
        }
        output.write_all(content).await?;
        output.write_all(b"\n").await?;
        output.flush().await?;
        Ok(())
    }
}

async fn read_line<'a>(
    input: &mut (impl AsyncBufRead + Unpin),
    line: &'a mut Vec<u8>,
    limit: usize,
) -> Result<Option<&'a [u8]>, Error> {
    line.clear();
    loop {
        let buffer = input.fill_buf().await?;
        if buffer.is_empty() {
            return if line.is_empty() {
                Ok(None)
            } else {
                Err(Error::Protocol("unterminated line"))
            };
        }
        let newline = buffer.iter().position(|&b| b == b'\n');
        let end = newline.unwrap_or(buffer.len());
        append(line, &buffer[..end], limit)?;
        input.consume(end + usize::from(newline.is_some()));
        if newline.is_some() {
            return Ok(Some(line));
        }
    }
}

fn parse(line: &[u8]) -> Result<Value, Error> {
    serde_json::from_slice(line).map_err(|_| Error::Protocol("invalid JSON"))
}

fn chunk_header(value: &Value) -> bool {
    value
        .as_object()
        .is_some_and(|map| map.len() == 1 && map.contains_key("chunk-stream"))
}

fn chunk_end(text: &str, limit: usize) -> Result<usize, Error> {
    let end = text.floor_char_boundary(limit);
    if end == 0 {
        Err(Error::MessageLimit)
    } else {
        Ok(end)
    }
}

fn append(dst: &mut Vec<u8>, bytes: &[u8], limit: usize) -> Result<(), Error> {
    bounded_sum(dst.len(), bytes.len(), limit)?;
    dst.extend_from_slice(bytes);
    Ok(())
}

fn bounded_sum(current: usize, added: usize, limit: usize) -> Result<usize, Error> {
    current
        .checked_add(added)
        .filter(|&total| total <= limit)
        .ok_or(Error::MessageLimit)
}

#[cfg(kani)]
#[kani::proof]
fn length_guard() {
    let current: usize = kani::any();
    let added: usize = kani::any();
    let limit: usize = kani::any();
    let exact = current as u128 + added as u128;
    match bounded_sum(current, added, limit) {
        Ok(total) => {
            assert_eq!(total as u128, exact);
            assert!(total <= limit);
        }
        Err(_) => {
            assert!(exact > limit as u128);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroUsize;
    use std::task::{Context, Poll, Waker};

    use proptest::prelude::*;
    use serde_json::json;

    use super::*;

    proptest! {
        // Serialization may split in the middle of JSON syntax but never in
        // the middle of a UTF-8 codepoint or at a false chunk terminator.
        #[test]
        fn json_round_trips_across_wire_boundaries(
            chars in proptest::collection::vec(any::<char>(), 0..160),
            width in 22_usize..80,
        ) {
            let value = json!({"value": chars.into_iter().collect::<String>()});
            let limits = Limits {
                max_line_bytes: NonZeroUsize::new(width).expect("positive width"),
                ..Limits::default()
            };
            let mut framing = Framing::new(limits);
            let mut encoded = Vec::new();
            {
                let mut send = std::pin::pin!(framing.write_json(&mut encoded, &value));
                prop_assert!(matches!(send.as_mut().poll(&mut Context::from_waker(Waker::noop())), Poll::Ready(Ok(()))));
            }
            for line in encoded.split(|byte| *byte == b'\n') {
                prop_assert!(line.len() <= width);
                prop_assert!(std::str::from_utf8(line).is_ok());
            }
            let mut bytes = encoded.as_slice();
            {
                let mut receive = std::pin::pin!(framing.json(&mut bytes));
                match receive.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
                    Poll::Ready(Ok(Some(decoded))) => prop_assert_eq!(decoded, value),
                    _ => prop_assert!(false, "expected a complete JSON reply"),
                }
            }
            prop_assert!(bytes.is_empty());
        }
    }
}
