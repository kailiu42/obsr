import type { Schema } from "../../api/client";

export const project = {
  name: "Factory",
  title: "Factory distribution",
  description: "Development packages",
  locked: false,
  url: null,
  repositories: [
    {
      name: "standard",
      archs: ["x86_64", "aarch64"],
      paths: [{ project: "Base", repository: "standard" }],
    },
  ],
  meta_etag: '"v1"',
  permissions: {
    edit_meta: true,
    edit_prjconf: true,
    create_subproject: true,
    create_package: true,
    rebuild: true,
  },
} satisfies Schema["ProjectDetail"];
export const flagBaseline = {
  version: "baseline-v1",
  targets: project.repositories.flatMap(({ name, archs }) =>
    archs.map((arch): Schema["ProjectFlagTarget"] => ({
      repository: name,
      arch,
      build: {
        state: "enable",
        source: "project",
        repository: null,
        arch: null,
      },
      publish: {
        state: "enable",
        source: "default",
        repository: null,
        arch: null,
      },
      check: {
        state: "enable",
        source: "default",
        repository: null,
        arch: null,
      },
      useforbuild: {
        state: "enable",
        source: "default",
        repository: null,
        arch: null,
      },
      debuginfo: {
        state: arch === "x86_64" ? "enable" : null,
        source: arch === "x86_64" ? "config" : "unavailable",
        repository: null,
        arch: null,
      },
    })),
  ),
} satisfies Schema["ProjectFlagBaseline"];
export const projects = {
  items: [{ name: project.name, title: project.title }],
  next_cursor: null,
} satisfies Schema["ProjectPage"];
const current = {
  rev: 2,
  vrev: "1",
  srcmd5: "1234567890abcdef1234567890abcdef",
  version: "1.0",
  time: Date.parse("2026-12-11T10:00:00Z") / 1000,
  user: "alice",
  comment: "Update hello",
} satisfies Schema["Revision"];
export const pkg = {
  name: "hello",
  title: "Hello world",
  description: "A greeting",
  current,
  url: null,
  linkinfo: null,
  permissions: {
    edit_meta: true,
    source_access: true,
    edit_sources: true,
    rebuild: true,
  },
} satisfies Schema["PackageDetail"];
export const packages = {
  items: [{ name: pkg.name, title: pkg.title }],
} satisfies Schema["PackageList"];

export function packageList(
  params: URLSearchParams,
  items: Schema["SourceSummary"][] = packages.items,
): Schema["PackageList"] {
  if (!params.has("limit")) return { items };

  const q = params.get("q")?.trim().toLowerCase();
  const matching = q
    ? items.filter(
        ({ name, title }) =>
          name.toLowerCase().includes(q) || title?.toLowerCase().includes(q),
      )
    : items;
  const start = Number(params.get("offset") ?? 0);
  return {
    items: matching.slice(start, start + Number(params.get("limit"))),
    total: matching.length,
    project_total: items.length,
  };
}
export const revisions = {
  items: [
    current,
    {
      ...current,
      rev: 1,
      comment: "Initial package",
      time: Date.parse("2026-12-10T10:00:00Z") / 1000,
    },
  ],
  next_before: null,
} satisfies Schema["RevisionPage"];
export const idleServices: Schema["SourceServiceStatus"] = {
  revision: current.rev,
  runId: null,
  mark: null,
  state: "idle",
  steps: [],
  error: null,
  canRun: false,
  canMerge: false,
};
export const files = {
  rev: String(current.rev),
  vrev: current.vrev,
  srcmd5: current.srcmd5,
  files: [
    {
      name: "hello.spec",
      size: 1024,
      mtime: current.time,
      md5: current.srcmd5,
    },
  ],
} satisfies Schema["SourceFiles"];
const targets = ["standard", "testing"].flatMap((repository) =>
  ["x86_64", "aarch64"].map((arch) => ({
    repository,
    arch,
    state: "building" as const,
    dirty: false,
    details: null,
  })),
);
export const matrix = {
  cursor: "snapshot-1",
  targets,
  rows: Array.from({ length: 5000 }, (_, i): Schema["ResultRow"] => ({
    details: {},
    package: i === 0 ? "hello" : `pkg-${i}`,
    codes: [
      i === 0 ? "building" : "succeeded",
      "succeeded",
      "succeeded",
      "succeeded",
    ],
  })),
} satisfies Schema["ResultMatrix"];
export const summary = {
  cursor: matrix.cursor,
  targets: targets.map((target, i) => ({
    ...target,
    counts: { building: i === 0 ? 1 : 0, succeeded: i === 0 ? 4999 : 5000 },
  })),
} satisfies Schema["ResultSummary"];
export const log = {
  state: "archived",
  attempt: null,
  start_offset: 0,
  end_offset: 6,
  text: "Done.\n",
  truncated_before: false,
  job: { code: "succeeded", details: null, worker: null, started_at: null },
} satisfies Schema["BuildLog"];
export function projectMeta(
  {
    name,
    repositories,
  }: Pick<Schema["ProjectDetail"], "name" | "repositories">,
  kind?: "maintenance_release",
): Schema["MetaDocument"] {
  const repos = repositories
    .map(
      ({ name, archs }) =>
        `<repository name="${name}">${archs.map((arch) => `<arch>${arch}</arch>`).join("")}</repository>`,
    )
    .join("");
  return {
    content: `<project name="${name}"${kind ? ` kind="${kind}"` : ""}>${repos}</project>`,
  };
}

export const meta = projectMeta(project);
