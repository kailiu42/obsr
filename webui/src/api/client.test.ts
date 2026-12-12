import { http, HttpResponse } from "msw";
import { expect, it } from "vitest";
import { requireSession } from "../auth";
import { authenticated, csrfFailed, logout } from "../test/fixtures";
import { problemResponse, server } from "../test/server";
import { api, logoutPath, sessionPath } from "./client";

it("sends the cached CSRF token on writes but not on session reads", async () => {
  const readTokens: (string | null)[] = [];
  const writeTokens: (string | null)[] = [];
  server.use(
    http.get(sessionPath, ({ request }) => {
      readTokens.push(request.headers.get("X-CSRF-Token"));
      return HttpResponse.json(authenticated);
    }),
    http.post(logoutPath, ({ request }) => {
      writeTokens.push(request.headers.get("X-CSRF-Token"));
      return HttpResponse.json(logout);
    }),
  );

  await requireSession();
  await api.GET(sessionPath);
  await api.POST(logoutPath);

  expect(readTokens).toEqual([null, null]);
  expect(writeTokens).toEqual([authenticated.csrf_token]);
});

it("refreshes stale CSRF credentials and replays the rejected write once", async () => {
  const updatedToken = "alice-new-csrf-token";
  const writeTokens: (string | null)[] = [];
  server.use(
    http.get(sessionPath, () =>
      HttpResponse.json(
        writeTokens.length === 0
          ? authenticated
          : { ...authenticated, csrf_token: updatedToken },
      ),
    ),
    http.post(logoutPath, ({ request }) => {
      const token = request.headers.get("X-CSRF-Token");
      writeTokens.push(token);
      return token === updatedToken
        ? HttpResponse.json(logout)
        : problemResponse(csrfFailed);
    }),
  );

  const { data } = await api.POST(logoutPath);
  expect(data).toEqual(logout);
  expect(writeTokens).toEqual([authenticated.csrf_token, updatedToken]);
});

it("surfaces a second CSRF failure without another refresh or retry", async () => {
  let reads = 0;
  let writes = 0;
  server.use(
    http.get(sessionPath, () => {
      reads++;
      return HttpResponse.json(authenticated);
    }),
    http.post(logoutPath, () => {
      writes++;
      return problemResponse(csrfFailed);
    }),
  );

  await expect(api.POST(logoutPath)).rejects.toMatchObject({
    status: 403,
    code: "csrf_failed",
  });
  expect(reads).toBe(2);
  expect(writes).toBe(2);
});

it("does not replay a write if the refresh reveals another user's session", async () => {
  const writeTokens: (string | null)[] = [];
  server.use(
    http.get(sessionPath, () =>
      HttpResponse.json(
        writeTokens.length === 0
          ? authenticated
          : {
              ...authenticated,
              user: { ...authenticated.user, login: "bob" },
              csrf_token: "bob-csrf-token",
            },
      ),
    ),
    http.post(logoutPath, ({ request }) => {
      writeTokens.push(request.headers.get("X-CSRF-Token"));
      return problemResponse(csrfFailed);
    }),
  );

  await expect(api.POST(logoutPath)).rejects.toMatchObject({
    code: "csrf_failed",
  });
  expect(writeTokens).toEqual([authenticated.csrf_token]);
});

it("preserves BFF problem details and uses the actual HTTP status", async () => {
  server.use(
    http.get(
      sessionPath,
      () =>
        new HttpResponse(
          JSON.stringify({
            type: "https://example.test/problems/unavailable",
            title: "Identity provider unavailable",
            status: 500,
            code: "identity_provider_unavailable",
          }),
          {
            status: 503,
            headers: {
              "Content-Type": "application/problem+json; charset=utf-8",
            },
          },
        ),
    ),
  );

  await expect(api.GET(sessionPath)).rejects.toEqual(
    expect.objectContaining({
      name: "ProblemError",
      type: "https://example.test/problems/unavailable",
      message: "Identity provider unavailable",
      status: 503,
      code: "identity_provider_unavailable",
    }),
  );
});

it.each([
  ["text/html", "<h1>Bad gateway</h1>"],
  ["application/problem+json", "{ malformed JSON"],
])(
  "preserves HTTP status when %s does not contain a usable problem",
  async (mediaType, body) => {
    server.use(
      http.get(
        sessionPath,
        () =>
          new HttpResponse(body, {
            status: 502,
            headers: { "Content-Type": mediaType },
          }),
      ),
    );

    await expect(api.GET(sessionPath)).rejects.toMatchObject({
      name: "ProblemError",
      status: 502,
      code: "http_error",
    });
  },
);
