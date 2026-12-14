import { expect, test, vi } from "vitest";
import { liveLog } from "../test/fixtures/logs";
import {
  appendChunk,
  appendSnapshot,
  logLine,
  restartLog,
  type LogBuffer,
} from "./logBuffer";
import * as highlight from "./logHighlight";

function bytes(text: string) {
  return new TextEncoder().encode(text).length;
}

function append(buffer: LogBuffer, text: string, offset = buffer.offset) {
  return appendChunk(
    buffer,
    { attempt: buffer.attempt!, offset, text },
    offset + bytes(text),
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
  const previous = append(restartLog(liveLog.attempt), "error: old\nFAILED");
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
  expect(polled.generation).not.toBe(previous.generation);
  expect(polled.errorLines).toEqual([]);
  expect(polled.tailError).toBeNull();
});

test("appends archive pages without losing live scrollback or marking it truncated", () => {
  const previous = append(restartLog(1), "error: live\nBad exit");
  const archived = appendSnapshot(previous, {
    ...liveLog,
    attempt: null,
    state: "archived",
    start_offset: previous.offset,
    end_offset: previous.offset + 8,
    text: " status\n",
  });
  expect(lines(archived)).toEqual(["error: live", "Bad exit status"]);
  expect(archived.truncated).toBe(false);
  expect(archived.generation).toBe(previous.generation);
  expect(archived.errorLines).toEqual([0, 1]);
});

test("replaces scrollback when an archive read rewinds to the beginning", () => {
  const previous = append(restartLog(1), "error: a longer live log\nFAILED");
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
  expect(archived.generation).not.toBe(previous.generation);
  expect(archived.errorLines).toEqual([]);
  expect(archived.tailError).toBeNull();
});

test("evicts the oldest lines across multiple page boundaries, preserving stable line numbers", () => {
  const full = append(
    restartLog(1),
    "error: first\n" + "middle\n".repeat(99_998) + "last",
  );
  const advanced = append(full, " line\n" + "next\n".repeat(301));
  expect(advanced.count).toBe(100_000);
  expect(advanced.firstLine).toBe(301);
  expect(advanced.truncated).toBe(true);
  expect(logLine(advanced, 0)).toBe("middle");
  expect(logLine(advanced, 99_698)).toBe("last line");
  expect(logLine(advanced, 99_999)).toBe("next");
  expect(advanced.errorLines).toEqual([]);
  expect(full.errorLines).toEqual([0]);
  expect(logLine(full, 0)).toBe("error: first");
  expect(full.truncated).toBe(false);
});

test("applies the 16 MiB limit to UTF-8 bytes rather than characters", () => {
  const full = append(
    restartLog(1),
    "FAILED\nerror: " + "é".repeat(8 * 1024 * 1024 - 8),
  );
  expect(full.truncated).toBe(false);
  expect(full.tailError).toBe(1);
  const trimmed = append(full, "12345678\n");
  expect(trimmed.truncated).toBe(true);
  expect(trimmed.count).toBe(1);
  expect(trimmed.bytes).toBe(16 * 1024 * 1024);
  expect(trimmed.errorLines).toEqual([1]);
  const next = append(trimmed, "next");
  expect(lines(next)).toEqual(["next"]);
  expect(next.errorLines).toEqual([]);
});

test("reconciles errors across chunks, CRLF, SGR, replay and gaps", () => {
  const prefix = "[    2s] fatal \x1b[3";
  const suffix = "1mer\x1b[0mror: failed\r";
  const first = append(restartLog(1), prefix);
  expect(first.tailError).toBeNull();
  const second = append(first, suffix);
  expect(second.errorLines).toEqual([]);
  expect(second.tailError).toBe(0);

  const replay = append(second, suffix + "\nBad exit", bytes(prefix));
  expect(replay.errorLines).toEqual([0]);
  expect(replay.tailError).toBeNull();
  expect(logLine(replay, 0)).toBe(prefix + suffix.slice(0, -1));
  expect(append(replay, suffix + "\nBad exit", bytes(prefix))).toBe(replay);

  const gap = append(replay, " status\nFAILED", replay.offset + 25);
  expect(gap.errorLines).toEqual([0]);
  expect(gap.tailError).toBe(4);
  const complete = append(gap, "\r\n");
  expect(complete.errorLines).toEqual([0, 4]);
  expect(complete.tailError).toBeNull();
});

test("retains the last 500 complete errors even when a tentative error retracts", () => {
  const full = append(restartLog(1), "error: failed\n".repeat(501) + "FAILED");
  expect(full.errorLines).toEqual(Array.from({ length: 500 }, (_, i) => i + 1));
  expect(full.tailError).toBe(501);
  const retracted = append(full, "_ARG\n");
  expect(retracted.tailError).toBeNull();
  expect(retracted.errorLines).toEqual(full.errorLines);
  const next = append(retracted, "error: next\n");
  expect(next.errorLines).toEqual([...full.errorLines.slice(1), 502]);
});

test("classifies only the open tail and new lines when appending at capacity", () => {
  const full = append(restartLog(1), "build output\n".repeat(99_999) + "fa");
  const classify = vi.spyOn(highlight, "isLogError");
  try {
    const next = append(full, "tal error: late\nok\nFAILED");
    expect(next.errorLines).toEqual([99_999]);
    expect(next.tailError).toBe(100_001);
    expect(classify).toHaveBeenCalledTimes(3);
  } finally {
    classify.mockRestore();
  }
});
