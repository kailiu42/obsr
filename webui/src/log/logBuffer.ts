import type { Schema } from "../api/client";

const maxLines = 100_000;
const maxBytes = 16 * 1024 * 1024;
const pageSize = 256;

export type LogBuffer = {
  attempt: Schema["BuildLog"]["attempt"];
  offset: number;
  truncated: boolean;
  firstLine: number;
  count: number;
  bytes: number;
  // Share full pages across appends rather than copying 100k lines per event.
  // Keep line endings until display, including a possible trailing half of CRLF.
  pages: readonly (readonly string[])[];
};

export function restartLog(attempt: LogBuffer["attempt"]): LogBuffer {
  return {
    attempt,
    offset: 0,
    truncated: false,
    firstLine: 0,
    count: 0,
    bytes: 0,
    pages: [],
  };
}

function byteLength(text: string) {
  // Count UTF-8 bytes without allocating an encoded copy of the log.
  let bytes = 0;
  for (const char of text) {
    const code = char.codePointAt(0)!;
    bytes += code < 0x80 ? 1 : code < 0x800 ? 2 : code < 0x10000 ? 3 : 4;
  }
  return bytes;
}

function rawLine(pages: LogBuffer["pages"], index: number) {
  // Only the first (trimmed) and last (open) pages can be short.
  const first = pages[0]!;
  if (index < first.length) return first[index]!;
  const rest = index - first.length;
  return pages[1 + Math.floor(rest / pageSize)]![rest % pageSize]!;
}

export function logLine(buffer: LogBuffer, index: number) {
  return rawLine(buffer.pages, index).replace(/\r?\n$|\r$/, "");
}

export function appendChunk(
  previous: LogBuffer,
  { attempt, offset, text }: Schema["LogChunk"],
  end: number,
): LogBuffer {
  const buffer = previous.attempt === attempt ? previous : restartLog(attempt);
  return appendBytes(buffer, offset, end, text);
}

function appendBytes(
  buffer: LogBuffer,
  offset: number,
  end: number,
  text: string,
): LogBuffer {
  if (end <= buffer.offset) return buffer;

  const gap = offset - buffer.offset;
  if (gap < 0) {
    // A resumed stream can replay a chunk overlapping the current tail.
    const bytes = new TextEncoder().encode(text);
    text = new TextDecoder("utf-8", { ignoreBOM: true }).decode(
      bytes.subarray(-gap),
    );
  }
  let bytes = buffer.bytes + byteLength(text);
  let count = buffer.count;
  const pages = buffer.pages.slice(0, -1);
  let tail = buffer.pages.at(-1)?.slice() ?? [];
  const last = tail.at(-1);
  if (gap > 0) {
    const marker = `${last && !last.endsWith("\n") ? "\n" : ""}[… ${gap} bytes missing …]\n`;
    text = marker + text;
    bytes += byteLength(marker);
  }
  if (last && !last.endsWith("\n")) {
    text = tail.pop() + text;
    count--;
  }
  for (let start = 0; start < text.length;) {
    const newline = text.indexOf("\n", start);
    const stop = newline === -1 ? text.length : newline + 1;
    if (tail.length === pageSize) {
      pages.push(tail);
      tail = [];
    }
    tail.push(text.slice(start, stop));
    count++;
    start = stop;
  }
  if (tail.length) pages.push(tail);

  let drop = 0;
  while (count - drop > maxLines || bytes > maxBytes) {
    bytes -= byteLength(rawLine(pages, drop++));
  }
  if (drop) {
    let remaining = drop;
    let page = 0;
    while (remaining && remaining >= pages[page]!.length) {
      remaining -= pages[page++]!.length;
    }
    pages.splice(0, page);
    if (remaining) pages[0] = pages[0]!.slice(remaining);
  }
  return {
    attempt: buffer.attempt,
    offset: end,
    truncated: buffer.truncated || drop > 0,
    firstLine: buffer.firstLine + drop,
    count: count - drop,
    bytes,
    pages,
  };
}

export function appendSnapshot(
  previous: LogBuffer,
  log: Schema["BuildLog"],
  requestedOffset = previous.offset,
) {
  // The server rewinds to zero if the cursor is beyond the current log.
  // An archive has no active attempt but continues the live bytes otherwise.
  let buffer =
    log.start_offset < requestedOffset ||
    (log.state === "live" && previous.attempt !== log.attempt)
      ? restartLog(log.attempt)
      : previous;
  if (buffer.attempt !== log.attempt)
    buffer = { ...buffer, attempt: log.attempt };
  if (log.truncated_before && buffer.offset === 0)
    buffer = { ...buffer, truncated: true, offset: log.start_offset };
  return appendBytes(buffer, log.start_offset, log.end_offset, log.text);
}
