import { http, HttpResponse } from "msw";
import { setupServer } from "msw/node";
import type { Problem } from "../api/problem";
import { anonymous, logout } from "./fixtures";
import {
  project,
  projects,
  packages,
  pkg,
  files,
  revisions,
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
export const server = setupServer(
  http.get("/ui-api/v1/projects", () => HttpResponse.json(projects)),
  http.get(base, () => HttpResponse.json(project)),
  http.get(`${base}/packages`, () => HttpResponse.json(packages)),
  http.get(packagePath, () => HttpResponse.json(pkg)),
  http.get(`${packagePath}/files`, () => HttpResponse.json(files)),
  http.get(`${packagePath}/revisions`, () => HttpResponse.json(revisions)),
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
