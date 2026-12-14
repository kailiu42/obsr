import { expect, test } from "vitest";
import { highlightLogLine, isLogError } from "./logHighlight";

test.each([
  ["Executing(%prep): /bin/sh -e", "phase"],
  ["%build", "phase"],
  ["%install: packaging", "phase"],
  ["Processing files: hello", "processing"],
  ["Wrote: /rpms/hello.rpm", "artifact"],
  ["+ echo 'fatal error: from shell'", "command"],
  ["src/a.c:4: Warning: unused", "warning"],
  ["warning: the compiler printed 'error:'", "warning"],
  ["RPM build errors:", "error"],
  ["  Bad exit status from /tmp/rpm", "error"],
  ["Error building package", "error"],
  ["ld: error: undefined symbol", "error"],
  ["src/a.c:4: fatal error: missing header", "error"],
  ["FAILED: obj/a.o", "error"],
])("colors the timestamp separately from %s", (message, tone) => {
  const elapsed = "[    7.5s]";
  const line = `${elapsed} ${message}`;
  expect(highlightLogLine(line)).toEqual([
    expect.objectContaining({ text: elapsed, tone: "timestamp" }),
    expect.objectContaining({ text: ` ${message}`, tone }),
  ]);
  expect(isLogError(line)).toBe(tone === "error");
});

test.each([
  "Compiling error_handler.c",
  "terror: ordinary matching text",
  "FAILED_TARGET compiled",
  "%preparation",
  "total warnings: 0",
])("keeps lookalike %s plain", (line) => {
  expect(highlightLogLine(line)).toBe(line);
  expect(isLogError(line)).toBe(false);
});

test("maps allowlisted SGR attributes and honors individual and full resets", () => {
  expect(
    highlightLogLine(
      "\x1b[1;91m<em>red</em>\x1b[22m red\x1b[39m normal\x1b[32m green\x1b[m done",
    ),
  ).toEqual([
    { text: "<em>red</em>", tone: "ansi-red", bold: true },
    { text: " red", tone: "ansi-red", bold: false },
    { text: " normal", tone: undefined, bold: false },
    { text: " green", tone: "ansi-green", bold: false },
    { text: " done", tone: undefined, bold: false },
  ]);
  expect(isLogError("\x1b[31mFAI\x1b[0mLED")).toBe(true);
});

test("ignores unsupported SGR payloads and preserves other escape sequences literally", () => {
  expect(
    highlightLogLine(
      "\x1b[38;5;31mindexed \x1b[48;2;31;1;32mbackground \x1b[38:2::1:2:3mRGB",
    ),
  ).toBe("indexed background RGB");
  const literal = "\x1b[2J<em>text</em>\x1b[31";
  expect(highlightLogLine(literal)).toBe(literal);
});

test("uses the UTF-8 byte threshold without losing long diagnostic text", () => {
  const prefix = "error: ";
  const boundary = prefix + "💥".repeat(1022) + "a";
  expect(highlightLogLine(boundary)).toEqual([
    expect.objectContaining({ text: boundary, tone: "error" }),
  ]);
  expect(highlightLogLine(boundary + "a")).toBe(boundary + "a");
  expect(isLogError(boundary + "a")).toBe(true);
});
