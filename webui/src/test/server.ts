import { http, HttpResponse } from "msw";
import { setupServer } from "msw/node";
import type { Schema } from "../api/client";
import type { Problem } from "../api/problem";
import { anonymous, logout } from "./fixtures";
import {
  project,
  projects,
  packageList,
  pkg,
  files,
  revisions,
  idleServices,
  summary,
  matrix,
  meta,
  log,
} from "./fixtures/p1";

export function problemResponse(problem: Problem) {
  return HttpResponse.json(problem, {
    status: problem.status,
    headers: { "Content-Type": "application/problem+json" },
  });
}

const base = "/ui-api/v1/projects/:project";
const packagePath = `${base}/packages/:pkg`;
export const defaultSccPolicy = {
  revision: 0,
  effective_revision: 0,
  explicit: {},
  effective: {
    mode: "legacy",
    max_waves: 2,
    on_limit: "held",
    equivalence: "meta",
    scope: "internal",
    internal_edges: [],
    downstream_edges: [],
    required_local_producers: [],
  },
} satisfies Schema["SccPolicyDocument"];

export const server = setupServer(
  http.get("/ui-api/v1/architectures", () =>
    HttpResponse.json([
      { name: "x86_64", available: true },
      { name: "aarch64", available: true },
    ]),
  ),
  http.post("/ui-api/v1/projects", () =>
    HttpResponse.json(project, { status: 201 }),
  ),
  http.post(`${base}/packages`, () => HttpResponse.json(pkg, { status: 201 })),
  http.put(`${base}/repositories`, () => HttpResponse.json(project)),
  http.post(`${base}/rebuild`, () => new HttpResponse(null, { status: 202 })),
  http.get(
    `${packagePath}/files/:file`,
    () =>
      new HttpResponse("Name: hello\n", {
        headers: { "Content-Type": "application/octet-stream" },
      }),
  ),
  http.get("/ui-api/v1/projects", () => HttpResponse.json(projects)),
  http.get(base, () => HttpResponse.json(project)),
  http.get(`${base}/flags`, () =>
    HttpResponse.json({ flags: [] }, { headers: { ETag: project.meta_etag } }),
  ),
  http.get(`${base}/scc-policy`, ({ params }) =>
    HttpResponse.json(defaultSccPolicy, {
      headers: { ETag: `"scc-policy-${params.project}-0"` },
    }),
  ),
  http.get(`${base}/packages`, ({ request }) =>
    HttpResponse.json(packageList(new URL(request.url).searchParams)),
  ),
  http.get(`${base}/yocto`, () => HttpResponse.json({ role: null })),
  ...[`${base}/scmsync`, `${packagePath}/scmsync`].map((path) =>
    http.get(path, () =>
      HttpResponse.json({ source: null, can_edit: false, can_sync: false }),
    ),
  ),
  http.get(packagePath, () => HttpResponse.json(pkg)),
  http.get(`${packagePath}/files`, () => HttpResponse.json(files)),
  http.get(`${packagePath}/revisions`, () => HttpResponse.json(revisions)),
  http.get(`${packagePath}/services`, () => HttpResponse.json(idleServices)),
  http.get(
    `${packagePath}/services/events`,
    () => new HttpResponse(null, { status: 204 }),
  ),
  http.get(`${base}/results`, ({ request }) => {
    const params = new URL(request.url).searchParams;
    return HttpResponse.json(
      params.get("view") === "summary"
        ? summary
        : params.has("package")
          ? { ...matrix, rows: matrix.rows.slice(0, 1) }
          : matrix,
    );
  }),
  http.get(
    `${base}/results/events`,
    () =>
      new HttpResponse(": connected\n\n", {
        headers: { "Content-Type": "text/event-stream" },
      }),
  ),
  http.get(`${packagePath}/repositories/:repo/:arch/log`, () =>
    HttpResponse.json(log),
  ),
  ...[`${base}/meta`, `${base}/prjconf`, `${packagePath}/meta`].map((path) =>
    http.get(path, () =>
      HttpResponse.json(meta, { headers: { ETag: '"v1"' } }),
    ),
  ),
  http.get("/ui-api/v1/session", () => HttpResponse.json(anonymous)),
  http.post("/ui-api/v1/auth/logout", () => HttpResponse.json(logout)),
);
