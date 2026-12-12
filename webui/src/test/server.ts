import { http, HttpResponse } from "msw";
import { setupServer } from "msw/node";
import type { Problem } from "../api/problem";
import { anonymous, logout } from "./fixtures";

export function problemResponse(problem: Problem) {
  return HttpResponse.json(problem, {
    status: problem.status,
    headers: { "Content-Type": "application/problem+json" },
  });
}

export const server = setupServer(
  http.get("/ui-api/v1/session", () => HttpResponse.json(anonymous)),
  http.post("/ui-api/v1/auth/logout", () => HttpResponse.json(logout)),
);
