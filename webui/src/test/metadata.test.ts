import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { readBuildMetadata } from "../../build/metadata";

const manifest = `
[package]
version = "9.9.9"

[workspace.package] # Version inherited by workspace crates
version = '1.2.3-rc.1+build' # Cargo release
`;
const override = "012345abcdef";
let root: string;

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), "obsr-webui-metadata-"));
  writeFileSync(join(root, "Cargo.toml"), manifest);
});

afterEach(() => {
  vi.unstubAllEnvs();
  rmSync(root, { recursive: true, force: true });
});

function git(...args: string[]): string {
  return execFileSync("git", args, { cwd: root, encoding: "utf8" }).trim();
}

function commitFixture(): string {
  git("init", "--quiet", "--template=");
  git(
    "-c",
    "user.name=OBSR Test",
    "-c",
    "user.email=test@example.invalid",
    "-c",
    "commit.gpgsign=false",
    "commit",
    "--allow-empty",
    "--quiet",
    "-m",
    "fixture",
  );
  return git("rev-parse", "HEAD");
}

test("uses the workspace package version and explicit commit without Git", () => {
  vi.stubEnv("PATH", root);
  expect(readBuildMetadata(root, override)).toEqual({
    version: "1.2.3-rc.1+build",
    commit: override,
  });
});

test.each([
  "",
  "012345ABCDEf",
  "012345abcde",
  "012345abcdef0",
  "012345abcdeg",
  "012345abcdeｆ",
  "012345abcdef\n",
  "012345abcdef\r\n",
  " 012345abcdef",
])("rejects invalid explicit commit %j", (value) => {
  expect(() => readBuildMetadata(root, value)).toThrow(
    "OBSR_GIT_COMMIT must be exactly 12 lowercase ASCII hex digits",
  );
});

test.each([
  '[package]\nversion = "9.9.9"\n',
  '[workspace.package]\n[package]\nversion = "9.9.9"\n',
  "[workspace.package]\nversion = 123\n",
  '[workspace.package]\nversion = "unknown"\n',
])(
  "rejects a missing or malformed workspace package version: %j",
  (contents) => {
    writeFileSync(join(root, "Cargo.toml"), contents);
    expect(() => readBuildMetadata(root, override)).toThrow(
      "Could not parse [workspace.package] version",
    );
  },
);

test("requires an explicit commit when Git is unavailable", () => {
  vi.stubEnv("PATH", root);
  expect(() => readBuildMetadata(root, undefined)).toThrow(
    "set OBSR_GIT_COMMIT",
  );
});

test("requires an explicit commit in a source archive", () => {
  expect(() => readBuildMetadata(root, undefined)).toThrow(
    "set OBSR_GIT_COMMIT",
  );
});

test("uses exactly the first 12 characters of full Git HEAD in the workspace", () => {
  const head = commitFixture();
  expect(readBuildMetadata(root, undefined).commit).toBe(head.slice(0, 12));
  expect(readBuildMetadata(root, override).commit).toBe(override);
});

test("does not use the HEAD of an enclosing Git checkout", () => {
  commitFixture();
  const archive = join(root, "archive");
  mkdirSync(archive);
  writeFileSync(join(archive, "Cargo.toml"), manifest);
  expect(() => readBuildMetadata(archive, undefined)).toThrow(
    "set OBSR_GIT_COMMIT",
  );
});
