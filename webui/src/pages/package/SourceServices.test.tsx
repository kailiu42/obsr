import { QueryClientProvider } from "@tanstack/react-query";
import { act, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse } from "msw";
import { afterEach, expect, test, vi } from "vitest";
import { queryClient, sessionOptions, type Schema } from "../../api/client";
import { keys } from "../../api/keys";
import * as sse from "../../api/sse";
import { authenticated } from "../../test/fixtures";
import { files, idleServices, pkg } from "../../test/fixtures/p1";
import { problemResponse, server } from "../../test/server";
import { SourceServices } from "./SourceServices";

const project = "Factory";
const path = `/ui-api/v1/projects/${project}/packages/hello/services`;
const alice = authenticated.user.login;
const mark = "1234567890abcdef1234567890abcdef";
const snapshot = {
  ...idleServices,
  revision: 2,
  runId: 7,
  mark,
  state: "succeeded",
  steps: [
    { name: "verify_file", mode: null },
    { name: "recompress", mode: "serveronly" },
    { name: "verify_file", mode: null },
  ],
  canRun: true,
  canMerge: true,
} satisfies Schema["SourceServiceStatus"];

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

function start(packageName = "hello", login: string | null = alice) {
  const stop = vi.fn();
  const stream = vi.spyOn(sse, "subscribe").mockReturnValue(stop);
  queryClient.setQueryData(sessionOptions.queryKey, authenticated);
  const panel = (pkg: string, login: string | null) => (
    <QueryClientProvider client={queryClient}>
      <SourceServices
        key={JSON.stringify([project, pkg, login])}
        project={project}
        pkg={pkg}
        login={login}
      />
    </QueryClientProvider>
  );
  const { rerender } = render(panel(packageName, login));
  return {
    stop,
    handlers: () => stream.mock.lastCall![1],
    changePackage: (pkg: string) => rerender(panel(pkg, login)),
    changeLogin: (next: string) => rerender(panel(packageName, next)),
  };
}

function hint(
  handlers: Parameters<typeof sse.subscribe>[1],
  event = "invalidate",
) {
  // The app must ignore payloads, including apparent revisions.
  act(() => handlers.onEvent({ event, data: '{"revision":999}' }));
}

function problem(status: number, code: string) {
  return problemResponse({
    type: "about:blank",
    title: "Request rejected",
    status,
    code,
    detail: "Internal runner details must not be rendered",
  });
}

function deferred<T = void>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((done) => {
    resolve = done;
  });
  return { promise, resolve };
}

test("an empty 202 is not success; the new run's ordered plan and failure come from GET", async () => {
  let state: Schema["SourceServiceStatus"] = snapshot;
  const requests: [string | null, string][] = [];
  server.use(
    http.get(path, () => HttpResponse.json(state)),
    http.post(`${path}/runs`, async ({ request }) => {
      requests.push([
        request.headers.get("X-CSRF-Token"),
        await request.text(),
      ]);
      return new HttpResponse(null, { status: 202 });
    }),
  );
  const { handlers } = start();
  const run = await screen.findByRole("button", { name: "Run Services" });
  await userEvent.click(run);
  await waitFor(() => {
    expect(
      screen.queryByText("Succeeded", { exact: true }),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "Merge Results" }),
    ).not.toBeInTheDocument();
  });
  expect(requests).toEqual([[authenticated.csrf_token, ""]]);

  state = {
    ...snapshot,
    revision: 3,
    runId: 8,
    state: "queued",
    canMerge: false,
  };
  hint(handlers());
  expect(await screen.findByText("Queued", { exact: true })).toBeVisible();
  expect(screen.getAllByRole("listitem").map((li) => li.textContent)).toEqual([
    expect.stringMatching(/verify_file.*Default/i),
    expect.stringMatching(/recompress.*serveronly/i),
    expect.stringMatching(/verify_file.*Default/i),
  ]);
  state = { ...state, state: "running" };
  hint(handlers());
  expect(await screen.findByText("Running", { exact: true })).toBeVisible();
  state = {
    ...state,
    state: "failed",
    error: "source service verification failed",
  };
  hint(handlers());
  expect(await screen.findByText("Failed", { exact: true })).toBeVisible();
  expect(screen.getByText(/checksum/i)).toBeVisible();
  expect(
    screen.queryByRole("button", { name: "Merge Results" }),
  ).not.toBeInTheDocument();
});

test("reset and invalidation during a read trigger a single follow-up GET, not a stream restart", async () => {
  const initial = deferred();
  const response = deferred();
  let reads = 0;
  server.use(
    http.get(path, async () => {
      if (++reads === 1) {
        initial.resolve();
        await response.promise;
        return HttpResponse.json({
          ...snapshot,
          state: "queued",
          canMerge: false,
        });
      }
      return HttpResponse.json(snapshot);
    }),
  );
  const { handlers, stop } = start();
  await initial.promise;
  hint(handlers(), "reset");
  hint(handlers());
  response.resolve();
  expect(await screen.findByText("Succeeded", { exact: true })).toBeVisible();
  expect(reads).toBe(2);
  expect(stop).not.toHaveBeenCalled();
});

test("an active run recovers its terminal state even when no completion frame arrives", async () => {
  vi.useFakeTimers({ toFake: ["setInterval", "clearInterval"] });
  let state: Schema["SourceServiceStatus"] = {
    ...snapshot,
    state: "queued",
    canMerge: false,
  };
  server.use(http.get(path, () => HttpResponse.json(state)));
  start();
  expect(await screen.findByText("Queued", { exact: true })).toBeVisible();
  state = snapshot;
  await act(() => vi.advanceTimersByTimeAsync(15_000));
  expect(await screen.findByText("Succeeded", { exact: true })).toBeVisible();
  expect(screen.getByRole("button", { name: "Merge Results" })).toBeEnabled();
});

test("a successful run invalidates package views without expiring a pinned file list", async () => {
  let state: Schema["SourceServiceStatus"] = {
    ...snapshot,
    state: "running",
    canMerge: false,
  };
  const related = [
    keys.package(project, "hello"),
    keys.files(project, "hello", "latest"),
    keys.revisions(project, "hello"),
    [...keys.results(project), "matrix", "hello"],
  ];
  queryClient.setQueryData(related[0]!, pkg);
  for (const key of related.slice(1)) queryClient.setQueryData(key, files);
  const historical = keys.files(project, "hello", "1");
  queryClient.setQueryData(historical, files);
  server.use(http.get(path, () => HttpResponse.json(state)));
  const { handlers } = start();
  await screen.findByText("Running", { exact: true });
  state = snapshot;
  hint(handlers());
  await screen.findByText("Succeeded", { exact: true });
  for (const key of related)
    expect(queryClient.getQueryState(key)?.isInvalidated).toBe(true);
  expect(queryClient.getQueryState(historical)?.isInvalidated).toBe(false);
});

test("leaving a package cancels its read; late frames cannot affect the new package", async () => {
  const initial = deferred<AbortSignal>();
  const response = deferred();
  const next = {
    ...snapshot,
    revision: 9,
    runId: 19,
    steps: [{ name: "set_version", mode: null }],
  };
  let secondReads = 0;
  server.use(
    http.get(path, async ({ request }) => {
      initial.resolve(request.signal);
      await response.promise;
      return HttpResponse.json(snapshot);
    }),
    http.get(path.replace("/hello/", "/other/"), () => {
      secondReads++;
      return HttpResponse.json(next);
    }),
  );
  const { handlers, stop, changePackage } = start();
  const signal = await initial.promise;
  const late = handlers();
  changePackage("other");
  expect(await screen.findByText("set_version", { exact: true })).toBeVisible();
  await waitFor(() => expect(signal.aborted).toBe(true));
  response.resolve();
  hint(late);
  expect(stop).toHaveBeenCalledTimes(1);
  expect(secondReads).toBe(1);
  expect(screen.queryByText("verify_file")).not.toBeInTheDocument();
});

test("a new identity cannot see the previous identity's cached run while its own GET is pending", async () => {
  const next = deferred();
  let reads = 0;
  server.use(
    http.get(path, async () => {
      if (++reads === 1) return HttpResponse.json(snapshot);
      await next.promise;
      return HttpResponse.json({ ...idleServices, revision: 11 });
    }),
  );
  const { changeLogin } = start();
  expect(await screen.findByText("Succeeded", { exact: true })).toBeVisible();
  changeLogin("bob");
  expect(
    screen.queryByText("Succeeded", { exact: true }),
  ).not.toBeInTheDocument();
  expect(
    screen.queryByRole("button", { name: "Run Services" }),
  ).not.toBeInTheDocument();
  next.resolve();
  expect(await screen.findByText("Idle", { exact: true })).toBeVisible();
});

test("anonymous access never presents write controls", async () => {
  server.use(http.get(path, () => HttpResponse.json(snapshot)));
  start("hello", null);
  expect(await screen.findByText("Succeeded", { exact: true })).toBeVisible();
  expect(
    screen.queryByRole("button", { name: "Run Services" }),
  ).not.toBeInTheDocument();
  expect(
    screen.queryByRole("button", { name: "Merge Results" }),
  ).not.toBeInTheDocument();
});

test("manual refresh recovers a failed read without allowing a merge with no mark", async () => {
  let recover = false;
  server.use(
    http.get(path, () =>
      recover
        ? HttpResponse.json({ ...snapshot, mark: null })
        : problem(503, "unavailable"),
    ),
  );
  start();
  const refresh = await screen.findByRole("button", { name: "Refresh Status" });
  await waitFor(() => expect(refresh).toBeEnabled());
  expect(
    screen.queryByRole("button", { name: "Run Services" }),
  ).not.toBeInTheDocument();
  recover = true;
  await userEvent.click(refresh);
  expect(await screen.findByText("Succeeded", { exact: true })).toBeVisible();
  expect(screen.getByRole("button", { name: "Merge Results" })).toBeDisabled();
});

test("a capability change removes write controls but leaves the authorized snapshot", async () => {
  let writable = true;
  server.use(
    http.get(path, () =>
      HttpResponse.json({ ...snapshot, canRun: writable, canMerge: writable }),
    ),
  );
  const { handlers } = start();
  expect(
    await screen.findByRole("button", { name: "Merge Results" }),
  ).toBeEnabled();
  writable = false;
  hint(handlers());
  await waitFor(() =>
    expect(
      screen.queryByRole("button", { name: "Merge Results" }),
    ).not.toBeInTheDocument(),
  );
  expect(screen.getByText("Succeeded", { exact: true })).toBeVisible();
  expect(
    screen.queryByRole("button", { name: "Run Services" }),
  ).not.toBeInTheDocument();
});

test.each(["get", "stream"])(
  "%s access loss clears the run and stops further reads",
  async (from) => {
    let revoked = false;
    let reads = 0;
    server.use(
      http.get(path, () => {
        reads++;
        return revoked
          ? problem(403, "source_access_denied")
          : HttpResponse.json(snapshot);
      }),
    );
    const { handlers, stop } = start();
    await screen.findByText("Succeeded", { exact: true });
    const late = handlers();
    revoked = true;
    if (from === "get") hint(late);
    else act(() => late.onStop(404));
    expect(
      await screen.findByText("Source service access is no longer available."),
    ).toBeVisible();
    expect(screen.queryByText("verify_file")).not.toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "Merge Results" }),
    ).not.toBeInTheDocument();
    await waitFor(() => {
      expect(stop).toHaveBeenCalled();
      expect(
        queryClient.getQueryData(keys.services(project, "hello", alice)),
      ).toBeUndefined();
    });
    hint(late);
    expect(reads).toBe(from === "get" ? 2 : 1);
  },
);

test.each([
  ["source_service_stale", /changed/i],
  [
    "upload_pending",
    /commit or discard.*OBSR Rust CLI \(osc\).*Refresh Status.*trying again/i,
  ],
])(
  "a merge %s conflict uses the observed pair and does not replay",
  async (code, notice) => {
    let state: Schema["SourceServiceStatus"] = snapshot;
    const requests: unknown[] = [];
    server.use(
      http.get(path, () => HttpResponse.json(state)),
      http.post(`${path}/merge`, async ({ request }) => {
        requests.push([
          request.headers.get("X-CSRF-Token"),
          await request.json(),
        ]);
        state = { ...state, canMerge: false, canRun: false };
        return problem(409, code);
      }),
    );
    start();
    await userEvent.click(
      await screen.findByRole("button", { name: "Merge Results" }),
    );
    expect(await screen.findByText(notice)).toBeVisible();
    await waitFor(() =>
      expect(
        screen.queryByRole("button", { name: "Merge Results" }),
      ).not.toBeInTheDocument(),
    );
    expect(requests).toEqual([
      [authenticated.csrf_token, { expectedRev: 2, expectedMark: mark }],
    ]);
    expect(
      screen.queryByText(/Internal runner details/),
    ).not.toBeInTheDocument();
  },
);
