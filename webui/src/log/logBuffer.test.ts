import { expect, test } from "vitest";
import { liveLog } from "../test/fixtures/logs";
import {
  appendChunk,
  appendSnapshot,
  logLine,
  restartLog,
  type LogBuffer,
} from "./logBuffer";

function append(buffer: LogBuffer, text: string, offset = buffer.offset) {
  return appendChunk(
    buffer,
    { attempt: buffer.attempt!, offset, text },
    offset + new TextEncoder().encode(text).length,
  );
}

function lines(buffer: LogBuffer) {
  return Array.from({ length: buffer.count }, (_, index) =>
    logLine(buffer, index),
  );
}

test("joins partial lines and split CRLF without dropping empty lines or counting UTF-16 units", () => {
  const start = append(restartLog(1), "hé");
  const partial = append(start, "llo\r");
  const complete = append(partial, "\n\n世\nlast");
  expect(lines(start)).toEqual(["hé"]);
  expect(lines(partial)).toEqual(["héllo"]);
  expect(lines(complete)).toEqual(["héllo", "", "世", "last"]);
  expect(complete.offset).toBe(17);
});

test("separates a gap from both partial lines, then ignores replayed bytes", () => {
  const start = append(restartLog(1), "old");
  const gap = append(start, "new", 16);
  expect(lines(gap)).toEqual(["old", "[… 13 bytes missing …]", "new"]);
  expect(lines(append(gap, "new", 16))).toEqual(lines(gap));
  expect(lines(append(gap, "new data\n", 16))).toEqual([
    "old",
    "[… 13 bytes missing …]",
    "new data",
  ]);
});

test("resumes at the server's snapshot byte offset even with lossy UTF-8 decoding", () => {
  const tail = appendSnapshot(restartLog(liveLog.attempt), {
    ...liveLog,
    text: "\uFFFD",
    end_offset: liveLog.start_offset + 1,
  });
  expect(lines(append(tail, "ok\n", liveLog.start_offset + 1))).toEqual([
    "\uFFFDok",
  ]);
  expect(tail.truncated).toBe(true);
});

test("a restart or a new polling attempt clears old output and truncation", () => {
  const previous = appendSnapshot(restartLog(liveLog.attempt), liveLog);
  const restarted = restartLog(2);
  expect(lines(restarted)).toEqual([]);
  const polled = appendSnapshot(previous, {
    ...liveLog,
    attempt: 2,
    text: "new\n",
    start_offset: 0,
    end_offset: 4,
    truncated_before: false,
  });
  expect(polled).toEqual(append(restarted, "new\n"));
});

test("appends archive pages without losing live scrollback or marking it truncated", () => {
  const previous = append(restartLog(1), "live\n");
  const archived = appendSnapshot(previous, {
    ...liveLog,
    attempt: null,
    state: "archived",
    start_offset: previous.offset,
    end_offset: previous.offset + 7,
    text: "archive",
  });
  expect(lines(archived)).toEqual(["live", "archive"]);
  expect(archived.truncated).toBe(false);
});

test("replaces scrollback when an archive read rewinds to the beginning", () => {
  const previous = append(restartLog(1), "a longer live log\n");
  const archived = appendSnapshot(previous, {
    ...liveLog,
    attempt: null,
    state: "archived",
    start_offset: 0,
    end_offset: 8,
    text: "archive\n",
    truncated_before: false,
  });
  expect(lines(archived)).toEqual(["archive"]);
  expect(archived.offset).toBe(8);
});

test("evicts the oldest lines across multiple page boundaries, preserving stable line numbers", () => {
  const full = append(
    restartLog(1),
    "first\n" + "middle\n".repeat(99_998) + "last",
  );
  const advanced = append(full, " line\n" + "next\n".repeat(301));
  expect(advanced.count).toBe(100_000);
  expect(advanced.firstLine).toBe(301);
  expect(advanced.truncated).toBe(true);
  expect(logLine(advanced, 0)).toBe("middle");
  expect(logLine(advanced, 99_698)).toBe("last line");
  expect(logLine(advanced, 99_999)).toBe("next");
  expect(logLine(full, 0)).toBe("first");
  expect(full.truncated).toBe(false);
});

test("applies the 16 MiB limit to UTF-8 bytes rather than characters", () => {
  const full = append(restartLog(1), "x\n" + "é".repeat(8 * 1024 * 1024 - 1));
  expect(full.truncated).toBe(false);
  const trimmed = append(full, "y\n");
  expect(trimmed.truncated).toBe(true);
  expect(trimmed.count).toBe(1);
  expect(trimmed.bytes).toBe(16 * 1024 * 1024);
  expect(lines(append(trimmed, "next"))).toEqual(["next"]);
});
