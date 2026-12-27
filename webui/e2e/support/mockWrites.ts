import { createHash } from "node:crypto";
import type { Route } from "@playwright/test";
import type { Schema } from "../../src/api/client";
import { authenticated } from "../../src/test/fixtures";
import {
  packageList,
  pkg as factoryPackage,
  project as factory,
  projectMeta,
  projects,
  revisions as factoryRevisions,
} from "../../src/test/fixtures/p1";

interface FileEntry {
  bytes: Buffer;
  file: Schema["SourceFile"];
}

interface Snapshot {
  revision: Schema["Revision"];
  tree: Map<string, FileEntry>;
}

interface PackageState {
  detail: Schema["PackageDetail"];
  blobs: Map<string, Buffer>;
  history: Snapshot[];
}

interface ProjectState {
  detail: Schema["ProjectDetail"];
  packages: Map<string, PackageState>;
  metadataVersion: number;
  resultVersion: number;
  scheduled: Set<string>;
  builds: Map<string, BuildState>;
}

type BuildTarget = Pick<Schema["TargetEvent"], "repository" | "arch">;
type BuildAction = "abortbuild" | "restartbuild" | "wipebinaries";
type BuildCode = NonNullable<Schema["ResultRow"]["codes"][number]>;

interface BuildState {
  packageName: string;
  target: BuildTarget;
  code: BuildCode;
  binaries: Schema["BuildBinary"][];
}

function isBuildAction(value: string | undefined): value is BuildAction {
  return (
    value === "abortbuild" ||
    value === "restartbuild" ||
    value === "wipebinaries"
  );
}

const architectures: Schema["Architecture"][] = [
  { name: "x86_64", available: true },
  { name: "aarch64", available: true },
];

function problem(route: Route, status: number, code: string) {
  return route.fulfill({
    status,
    contentType: "application/problem+json",
    json: { type: "about:blank", title: code, status, code },
  });
}

function fileEntry(name: string, bytes: Buffer, mtime: number): FileEntry {
  return {
    bytes,
    file: {
      name,
      md5: createHash("md5").update(bytes).digest("hex"),
      size: bytes.length,
      mtime,
    },
  };
}

function projectState(detail: Schema["ProjectDetail"]): ProjectState {
  return {
    detail: { ...detail, meta_etag: '"v1"' },
    packages: new Map(),
    metadataVersion: 1,
    resultVersion: 0,
    scheduled: new Set(),
    builds: new Map(),
  };
}

function repositoryUpdate(
  state: ProjectState,
  repositories: Schema["ProjectRepository"][],
) {
  state.detail.repositories = repositories;
  state.detail.meta_etag = `"v${++state.metadataVersion}"`;
  state.resultVersion++;
  state.scheduled.clear();
  state.builds.clear();
}

function resultKey(pkg: string, { repository, arch }: BuildTarget) {
  return JSON.stringify([pkg, repository, arch]);
}

function results(state: ProjectState, search: URLSearchParams) {
  const targets = state.detail.repositories.flatMap(({ name, archs }) =>
    archs.map(
      (arch) =>
        ({
          repository: name,
          arch,
          state: "published",
          details: null,
          dirty: false,
        }) satisfies Schema["TargetEvent"],
    ),
  );
  const selected = search.get("package");
  const rows: Schema["ResultRow"][] = [];
  const names = new Set([
    ...state.packages.keys(),
    ...[...state.builds.values()].map(({ packageName }) => packageName),
  ]);
  for (const name of names) {
    if (selected && name !== selected) continue;
    rows.push({
      package: name,
      codes: targets.map((target) =>
        state.scheduled.has(resultKey(name, target))
          ? "scheduled"
          : (state.builds.get(resultKey(name, target))?.code ?? "succeeded"),
      ),
      details: {},
    });
  }
  const cursor = `mock-${state.resultVersion}`;
  if (search.get("view") !== "summary") {
    return { cursor, targets, rows } satisfies Schema["ResultMatrix"];
  }
  return {
    cursor,
    targets: targets.map((target, column) => {
      const counts: Record<string, number> = {};
      for (const row of rows) {
        const code = row.codes[column];
        if (code) counts[code] = (counts[code] ?? 0) + 1;
      }
      return { ...target, counts };
    }),
  } satisfies Schema["ResultSummary"];
}

export function mockWrites() {
  // Only projects participating in write tests need an in-memory tree. The
  // browse, result virtualization and log tests keep their existing fixtures.
  const states = new Map<string, ProjectState>();
  let allowProjectCreation = true;
  let buildControlFailure: number | undefined;
  const buildRequests: {
    project: string;
    packageName: string;
    action: BuildAction;
    body: Schema["PackageBuildControlRequest"];
    csrf: string | undefined;
  }[] = [];

  function requireProject(name: string) {
    const state = states.get(name);
    if (!state) throw new Error(`Mock project ${name} was not seeded`);
    return state;
  }

  return {
    buildRequests,
    seedFactory(editable = true) {
      const state = projectState({
        ...factory,
        permissions: editable
          ? factory.permissions
          : { edit_meta: false, edit_prjconf: false },
      });
      const history = factoryRevisions.items.map((revision) => ({
        revision,
        tree: new Map([
          [
            "hello.spec",
            fileEntry(
              "hello.spec",
              Buffer.from("Name: hello\n"),
              revision.time,
            ),
          ],
        ]),
      }));
      state.packages.set(factoryPackage.name, {
        detail: {
          ...factoryPackage,
          permissions: editable
            ? factoryPackage.permissions
            : { edit_meta: false, source_access: true },
        },
        history,
        blobs: new Map(),
      });
      states.set(factory.name, state);
    },
    seedBuild(
      project: string,
      packageName: string,
      target: BuildTarget,
      code: BuildCode,
      binaries: Schema["BuildBinary"][] = [],
    ) {
      const state = requireProject(project);
      state.builds.set(resultKey(packageName, target), {
        packageName,
        target,
        code,
        binaries,
      });
      state.resultVersion++;
    },
    failBuildControl(status: number) {
      buildControlFailure = status;
    },
    revokeBuildPermission(project: string, packageName: string) {
      const pkg = requireProject(project).packages.get(packageName);
      if (!pkg) throw new Error(`Mock package ${packageName} was not seeded`);
      pkg.detail.permissions = { ...pkg.detail.permissions, rebuild: false };
    },
    denyProjectCreation() {
      allowProjectCreation = false;
    },
    replaceRepositories(
      name: string,
      repositories: Schema["ProjectRepository"][],
    ) {
      repositoryUpdate(requireProject(name), repositories);
    },
    handle(route: Route, parts: string[], search: URLSearchParams) {
      const request = route.request();
      const method = request.method();
      const [projectName, resource, packageName, source, filename] = parts;
      const state = projectName ? states.get(projectName) : undefined;

      if (!parts.length) {
        if (method === "GET") {
          const q = search.get("q")?.toLowerCase() ?? "";
          const items = [
            ...projects.items.filter((item) => !states.has(item.name)),
            ...[...states.values()].map(({ detail: { name, title } }) => ({
              name,
              title,
            })),
          ].filter(({ name }) => name.toLowerCase().includes(q));
          return route.fulfill({ json: { ...projects, items } });
        }
        if (method === "POST") {
          if (!allowProjectCreation)
            return problem(route, 403, "create_project_no_permission");
          const body = request.postDataJSON() as Schema["CreateProject"];
          if (states.has(body.name) || body.name === factory.name)
            return problem(route, 409, "project_exists");
          const created = projectState({
            ...body,
            url: body.url ?? null,
            locked: false,
            permissions: factory.permissions,
          });
          states.set(body.name, created);
          return route.fulfill({ status: 201, json: created.detail });
        }
      }

      if (!state) return undefined;
      if (parts.length === 1 && method === "GET")
        return route.fulfill({ json: state.detail });

      if (parts.length === 2) {
        if (method === "GET" && (resource === "flags" || resource === "meta"))
          return route.fulfill({
            json:
              resource === "flags" ? { flags: [] } : projectMeta(state.detail),
            headers: { ETag: state.detail.meta_etag! },
          });

        if (resource === "repositories" && method === "PUT") {
          const etag = request.headers()["if-match"];
          if (!etag) return problem(route, 428, "precondition_required");
          if (etag !== state.detail.meta_etag)
            return problem(route, 412, "precondition_failed");
          const body = request.postDataJSON() as Schema["ReplaceRepositories"];
          repositoryUpdate(state, body.repositories);
          return route.fulfill({ json: state.detail });
        }

        if (resource === "results" && method === "GET")
          return route.fulfill({ json: results(state, search) });

        if (resource === "rebuild" && method === "POST") {
          const body = request.postDataJSON() as Schema["RebuildRequest"];
          const names = body.packages?.length
            ? body.packages
            : [...state.packages.keys()];
          if (names.some((name) => !state.packages.has(name)))
            return problem(route, 404, "unknown_package");
          const repos = state.detail.repositories.filter(
            ({ name }) => !body.repository || body.repository === name,
          );
          if (body.repository && !repos.length)
            return problem(route, 404, "unknown_repository");
          const selectedArch = body.arch;
          if (
            selectedArch &&
            !repos.some(({ archs }) => archs.includes(selectedArch))
          )
            return problem(route, 400, "unknown_arch");
          for (const { name: repository, archs } of repos) {
            for (const arch of archs) {
              if (selectedArch && arch !== selectedArch) continue;
              for (const name of names) {
                state.scheduled.add(resultKey(name, { repository, arch }));
              }
            }
          }
          state.resultVersion++;
          return route.fulfill({ status: 202 });
        }

        if (resource === "packages") {
          if (method === "GET") {
            const items = [...state.packages.values()].map(
              ({ detail: { name, title } }) => ({ name, title }),
            );
            return route.fulfill({ json: packageList(search, items) });
          }
          if (method === "POST") {
            const body = request.postDataJSON() as Schema["CreatePackage"];
            if (state.packages.has(body.name))
              return problem(route, 409, "package_exists");
            const detail: Schema["PackageDetail"] = {
              ...body,
              url: body.url ?? null,
              current: null,
              linkinfo: null,
              permissions: factoryPackage.permissions,
            };
            state.packages.set(body.name, {
              detail,
              blobs: new Map(),
              history: [],
            });
            state.resultVersion++;
            return route.fulfill({ status: 201, json: detail });
          }
        }
      }

      if (resource !== "packages" || !packageName) return undefined;
      if (parts.length === 4 && method === "POST" && isBuildAction(source)) {
        const body =
          request.postDataJSON() as Schema["PackageBuildControlRequest"];
        const csrf = request.headers()["x-csrf-token"];
        buildRequests.push({
          project: projectName!,
          packageName,
          action: source,
          body,
          csrf,
        });
        if (csrf !== authenticated.csrf_token)
          return problem(route, 403, "invalid_csrf_token");
        if (buildControlFailure !== undefined)
          return problem(route, buildControlFailure, "build_control_failed");
        const matches = [...state.builds.values()].filter(
          (build) =>
            build.packageName === packageName &&
            (!body.repository || body.repository === build.target.repository) &&
            (!body.arch || body.arch === build.target.arch),
        );
        if (!matches.length) return problem(route, 404, "unknown_package");
        for (const build of matches) {
          if (source === "wipebinaries") build.binaries = [];
          else if (build.code === "building")
            build.code = source === "abortbuild" ? "failed" : "scheduled";
        }
        state.resultVersion++;
        return route.fulfill({ status: 202 });
      }

      if (source === "repositories" && parts.length === 7 && method === "GET") {
        const [, , , , repository, arch, name] = parts;
        if (repository && arch && name === "binaries") {
          const build = state.builds.get(
            resultKey(packageName, { repository, arch }),
          );
          if (build) return route.fulfill({ json: build.binaries });
        }
      }

      const pkg = state.packages.get(packageName);
      if (!pkg) return problem(route, 404, "unknown_package");
      if (parts.length === 3 && method === "GET")
        return route.fulfill({ json: pkg.detail });

      const head = pkg.history[0];
      if (source === "revisions" && method === "GET") {
        const before = Number(search.get("before") ?? Infinity);
        const limit = Number(search.get("limit") ?? 50);
        const matches = pkg.history.filter(
          ({ revision }) => revision.rev < before,
        );
        const items = matches.slice(0, limit).map(({ revision }) => revision);
        const next_before =
          matches.length > limit ? (items.at(-1)?.rev ?? null) : null;
        return route.fulfill({ json: { items, next_before } });
      }

      if (source === "files" && method === "GET") {
        const selector = search.get("rev");
        const snapshot =
          !selector || selector === "latest"
            ? head
            : pkg.history.find(
                ({ revision }) => String(revision.rev) === selector,
              );
        if (filename) {
          const entry = snapshot?.tree.get(filename);
          return entry
            ? route.fulfill({
                body: entry.bytes,
                contentType: "application/octet-stream",
                headers: {
                  etag: `"${entry.file.md5}"`,
                  "x-content-type-options": "nosniff",
                  "content-security-policy": "sandbox",
                },
              })
            : problem(route, 404, "unknown_file");
        }
        return route.fulfill({
          json: {
            rev: snapshot ? String(snapshot.revision.rev) : null,
            srcmd5:
              snapshot?.revision.srcmd5 ?? createHash("md5").digest("hex"),
            vrev: snapshot?.revision.vrev ?? null,
            files: snapshot
              ? [...snapshot.tree.values()].map(({ file }) => file)
              : [],
          } satisfies Schema["SourceFiles"],
        });
      }

      if (source === "blobs" && filename && method === "PUT") {
        const bytes = request.postDataBuffer() ?? Buffer.alloc(0);
        if (request.headers()["content-type"] !== "application/octet-stream")
          return problem(route, 415, "unsupported_media_type");
        const md5 = createHash("md5").update(bytes).digest("hex");
        pkg.blobs.set(md5, bytes);
        return route.fulfill({
          json: {
            md5,
            sha256: createHash("sha256").update(bytes).digest("hex"),
            size: bytes.length,
          } satisfies Schema["SourceBlob"],
        });
      }

      if (source === "commits" && method === "POST") {
        const body = request.postDataJSON() as Schema["SourceCommit"];
        const base = head?.revision.rev ?? 0;
        if (body.base_rev !== base)
          return problem(route, 409, "stale_revision");
        const tree = new Map(head?.tree);
        const rev = base + 1;
        const time = 1_800_000_000 + rev;
        for (const name of body.delete) {
          if (!tree.delete(name)) return problem(route, 400, "unknown_file");
        }
        for (const { name, md5 } of body.upsert) {
          const bytes = pkg.blobs.get(md5);
          if (!bytes) return problem(route, 400, "missing_file_content");
          tree.set(name, fileEntry(name, bytes, time));
        }
        const files = [...tree.values()].map(({ file }) => file);
        const revision: Schema["Revision"] = {
          rev,
          time,
          comment: body.comment ?? null,
          user: authenticated.user.login,
          srcmd5: createHash("md5").update(JSON.stringify(files)).digest("hex"),
          vrev: null,
          version: null,
        };
        pkg.history.unshift({ revision, tree });
        pkg.detail.current = revision;
        return route.fulfill({
          json: { revision, files } satisfies Schema["CommittedSources"],
        });
      }
      return undefined;
    },
  };
}

export function mockArchitectures(route: Route) {
  return route.fulfill({ json: architectures });
}
