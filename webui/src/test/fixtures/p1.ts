import type { Schema } from "../../api/draft";

export const project = {
  name: "Factory",
  title: "Factory distribution",
  description: "Development packages",
  locked: false,
  repositories: [
    {
      name: "standard",
      archs: ["x86_64", "aarch64"],
      paths: [{ project: "Base", repository: "standard" }],
    },
  ],
  permissions: { edit_meta: true, edit_prjconf: true },
} satisfies Schema["Project"];
export const projects = {
  items: [{ name: project.name, title: project.title }],
  next_cursor: null,
} satisfies Schema["ProjectList"];
const current = {
  rev: "2",
  vrev: "1",
  srcmd5: "1234567890abcdef1234567890abcdef",
  version: "1.0",
  time: "2026-12-11T10:00:00Z",
  user: "alice",
  comment: "Update hello",
} satisfies Schema["Revision"];
export const pkg = {
  name: "hello",
  title: "Hello world",
  description: "A greeting",
  current,
  permissions: { edit_meta: true },
} satisfies Schema["Package"];
export const packages = {
  items: [{ name: pkg.name, title: pkg.title }],
} satisfies Schema["PackageList"];
export const revisions = {
  items: [
    current,
    {
      ...current,
      rev: "1",
      comment: "Initial package",
      time: "2026-12-10T10:00:00Z",
    },
  ],
  next_before: null,
} satisfies Schema["Revisions"];
export const files = {
  rev: current.rev,
  srcmd5: current.srcmd5,
  files: [
    {
      name: "hello.spec",
      size: 1024,
      mtime: current.time,
      md5: current.srcmd5,
    },
  ],
} satisfies Schema["Files"];
const targets = ["standard", "testing"].flatMap((repository) =>
  ["x86_64", "aarch64"].map((arch) => ({
    repository,
    arch,
    state: "building",
  })),
);
export const matrix = {
  cursor: "snapshot-1",
  targets,
  rows: Array.from(
    { length: 5000 },
    (_, i): Schema["Results"]["rows"][number] => ({
      package: i === 0 ? "hello" : `pkg-${i}`,
      codes: [
        i === 0 ? "building" : "succeeded",
        "succeeded",
        "succeeded",
        "succeeded",
      ],
    }),
  ),
} satisfies Schema["Results"];
export const summary = {
  cursor: matrix.cursor,
  targets: targets.map((target, i) => ({
    ...target,
    counts: { building: i === 0 ? 1 : 0, succeeded: i === 0 ? 4999 : 5000 },
  })),
  rows: [],
} satisfies Schema["Results"];
export const log = {
  state: "archived",
  attempt: "1",
  start_offset: 0,
  end_offset: 6,
  text: "Done.\n",
  truncated_before: false,
  job: { code: "succeeded", details: "" },
} satisfies Schema["Log"];
export const meta = {
  content: '<project name="Factory"/>',
} satisfies Schema["Document"];
