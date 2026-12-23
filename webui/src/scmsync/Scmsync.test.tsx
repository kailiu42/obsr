import { focusManager, QueryClientProvider } from "@tanstack/react-query";
import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse } from "msw";
import { afterEach, expect, test, vi } from "vitest";
import type { ReactNode } from "react";
import { queryClient, sessionPath, type Schema } from "../api/client";
import { keys } from "../api/keys";
import { projectScmsyncOptions } from "../api/queries/scmsync";
import { authenticated } from "../test/fixtures";
import { problemResponse, server } from "../test/server";
import { ScmsyncSettings } from "./ScmsyncSettings";
import { ScmsyncStatus } from "./ScmsyncStatus";

const project = "Regular";
const path = `/ui-api/v1/projects/${project}/scmsync`;
const gitSource = {
  url: "git@git.example.test:source.git?subdir=recipes#main",
  state: "idle",
  current_commit: null,
  checked_at: null,
  synced_at: null,
  last_error: null,
  sync_required_after_unlock: false,
} satisfies Schema["ScmsyncSource"];
const editable = {
  source: gitSource,
  can_edit: true,
  can_sync: true,
} satisfies Schema["ScmsyncStatus"];

function open(children: ReactNode) {
  render(
    <QueryClientProvider client={queryClient}>{children}</QueryClientProvider>,
  );
  return userEvent.setup();
}

afterEach(() => {
  focusManager.setFocused(undefined);
  vi.useRealTimers();
});

test("a regular project edits using can_edit and displays the server's saved state", async () => {
  const entered = "git@git.example.test:updated.git#stable";
  const returned = "https://git.example.test/updated.git#stable";
  const meta = keys.document(project, undefined, "meta");
  queryClient.setQueryData(meta, "old project metadata");
  const saved = vi.fn();
  server.use(
    http.get(sessionPath, () => HttpResponse.json(authenticated)),
    http.get(path, () =>
      HttpResponse.json({ source: null, can_edit: true, can_sync: false }),
    ),
    http.put(path, async ({ request }) => {
      saved(await request.json(), request.headers.get("X-CSRF-Token"));
      return HttpResponse.json({
        source: { ...gitSource, url: returned, state: "pending" },
        can_edit: true,
        can_sync: false,
      } satisfies Schema["ScmsyncStatus"]);
    }),
  );
  const user = open(<ScmsyncSettings project={project} layer={false} />);
  const url = await screen.findByRole("textbox", { name: /git url/i });
  expect(
    screen.queryByRole("button", { name: "Remove Git source" }),
  ).not.toBeInTheDocument();
  expect(
    screen.queryByRole("button", { name: "Sync now" }),
  ).not.toBeInTheDocument();
  await user.type(url, entered);
  await user.click(screen.getByRole("button", { name: "Save Git source" }));
  expect(await screen.findByText(returned)).toBeVisible();
  expect(await screen.findByText("Git source saved.")).toBeVisible();
  expect(url).toHaveValue(returned);
  expect(screen.getByText("Pending")).toBeVisible();
  expect(saved).toHaveBeenCalledExactlyOnceWith(
    { url: entered },
    authenticated.csrf_token,
  );
  expect(queryClient.getQueryState(meta)?.isInvalidated).toBe(true);
});

test.each([false, true])(
  "removal requires confirmation (Layer: %s)",
  async (layer) => {
    const writes = vi.fn();
    server.use(
      http.get(sessionPath, () => HttpResponse.json(authenticated)),
      http.get(path, () => HttpResponse.json(editable)),
      http.put(path, async ({ request }) => {
        writes(await request.json());
        return HttpResponse.json({
          ...editable,
          source: null,
          can_sync: false,
        });
      }),
    );
    const user = open(<ScmsyncSettings project={project} layer={layer} />);
    const name = "Remove Git source";
    const remove = await screen.findByRole("button", { name });
    await user.click(remove);
    let dialog = await screen.findByRole("alertdialog", { name: `${name}?` });
    expect(dialog).toHaveTextContent(
      layer
        ? "The last Layer snapshot stays available"
        : "Previously synchronized files are kept",
    );
    await user.click(within(dialog).getByRole("button", { name: "Cancel" }));
    expect(writes).not.toHaveBeenCalled();
    await waitFor(() => expect(screen.queryByRole("alertdialog")).toBeNull());

    await user.click(remove);
    dialog = await screen.findByRole("alertdialog", { name: `${name}?` });
    await user.click(within(dialog).getByRole("button", { name }));
    expect(await screen.findByText("Git source removed.")).toBeVisible();
    expect(screen.getByText("No Git source configured.")).toBeVisible();
    expect(screen.getByRole("textbox", { name: /git url/i })).toHaveValue("");
    expect(
      screen.queryByRole("button", { name: "Sync now" }),
    ).not.toBeInTheDocument();
    expect(writes).toHaveBeenCalledExactlyOnceWith({ url: null });
  },
);

test("read-only configuration can still request sync if can_sync is true", async () => {
  let state: Schema["ScmsyncSource"]["state"] = "failed";
  const diagnostic = "<img src=x onerror=alert(1)>";
  const hostileUrl = "<script>untrusted Git source</script>";
  const requested = vi.fn();
  server.use(
    http.get(sessionPath, () => HttpResponse.json(authenticated)),
    http.get(path, () =>
      HttpResponse.json({
        source: {
          ...gitSource,
          url: hostileUrl,
          state,
          last_error:
            state === "failed"
              ? { code: "checkout_failed", detail: diagnostic }
              : null,
          sync_required_after_unlock: state === "failed",
        },
        can_edit: false,
        can_sync: true,
      } satisfies Schema["ScmsyncStatus"]),
    ),
    http.post(`${path}/sync`, ({ request }) => {
      requested(request.headers.get("X-CSRF-Token"));
      state = "pending";
      return new HttpResponse(null, { status: 202 });
    }),
  );
  const user = open(<ScmsyncSettings project={project} layer={false} />);
  const sync = await screen.findByRole("button", { name: "Sync now" });
  expect(
    screen.queryByRole("textbox", { name: /git url/i }),
  ).not.toBeInTheDocument();
  expect(
    screen.queryByRole("button", { name: "Remove Git source" }),
  ).not.toBeInTheDocument();
  expect(screen.getByText(hostileUrl)).toBeVisible();
  const alert = screen.getByRole("alert");
  expect(alert).toHaveTextContent(diagnostic);
  expect(alert.querySelector("img")).toBeNull();
  expect(screen.getByText(/after unlocking the project/i)).toBeVisible();
  await user.click(sync);
  expect(await screen.findByText("Synchronization requested.")).toBeVisible();
  expect(screen.getByText("Pending")).toBeVisible();
  expect(sync).toBeDisabled();
  expect(requested).toHaveBeenCalledExactlyOnceWith(authenticated.csrf_token);
});

test("a rejected edit keeps the existing source and the draft and shows the error as text", async () => {
  const errorText = '<a href="javascript:alert(1)">Invalid reference</a>';
  server.use(
    http.get(sessionPath, () => HttpResponse.json(authenticated)),
    http.get(path, () => HttpResponse.json(editable)),
    http.put(path, () =>
      problemResponse({
        status: 400,
        title: "Invalid source",
        type: "about:blank",
        code: "invalid_git_url",
        detail: errorText,
      }),
    ),
  );
  const user = open(<ScmsyncSettings project={project} layer={false} />);
  const url = await screen.findByRole("textbox", { name: /git url/i });
  await user.clear(url);
  await user.type(url, "bad-url");
  await user.click(screen.getByRole("button", { name: "Save Git source" }));
  const alert = await screen.findByRole("alert");
  expect(alert).toHaveTextContent(errorText);
  expect(within(alert).queryByRole("link")).not.toBeInTheDocument();
  expect(url).toHaveValue("bad-url");
  expect(screen.getByText(gitSource.url)).toBeVisible();
});

test.each([401, 403])(
  "a %s while refreshing removes the cached source and controls",
  async (status) => {
    let response: number | undefined;
    server.use(
      http.get(path, () =>
        response
          ? problemResponse({
              status: response,
              title: "Source status unavailable",
              type: "about:blank",
              code: "source_status_unavailable",
            })
          : HttpResponse.json(editable),
      ),
    );
    open(<ScmsyncSettings project={project} layer={false} />);
    expect(await screen.findByText(gitSource.url)).toBeVisible();
    expect(screen.getByRole("button", { name: "Sync now" })).toBeEnabled();

    const { queryKey } = projectScmsyncOptions(project);
    response = status;
    await act(() => queryClient.invalidateQueries({ queryKey }));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Could not load source status",
    );
    expect(screen.queryByText(gitSource.url)).not.toBeInTheDocument();
    expect(screen.queryByRole("textbox")).not.toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "Sync now" }),
    ).not.toBeInTheDocument();

    response = 503;
    await act(() => queryClient.invalidateQueries({ queryKey }));
    expect(screen.queryByText(gitSource.url)).not.toBeInTheDocument();
    expect(queryClient.getQueryData(queryKey)).not.toHaveProperty("source");
  },
);

test("polls every three seconds for a minute, slows down, and stops on terminal status", async () => {
  vi.useFakeTimers({ toFake: ["setInterval", "clearInterval", "Date"] });
  focusManager.setFocused(true);
  let reads = 0;
  let terminal = false;
  server.use(
    http.get(path, () => {
      reads++;
      return HttpResponse.json({
        ...editable,
        source: {
          ...gitSource,
          state: terminal ? "idle" : reads % 2 ? "pending" : "running",
        },
      } satisfies Schema["ScmsyncStatus"]);
    }),
  );
  open(<ScmsyncStatus project={project} />);
  await screen.findByText("Pending");
  await act(() => vi.advanceTimersByTimeAsync(2_999));
  expect(reads).toBe(1);
  await act(() => vi.advanceTimersByTimeAsync(1));
  await screen.findByText("Running");
  for (let i = 1; i < 20; i++) {
    await act(() => vi.advanceTimersByTimeAsync(3_000));
    await screen.findByText(i % 2 === 0 ? "Running" : "Pending");
  }
  expect(reads).toBe(21);
  await act(() => vi.advanceTimersByTimeAsync(14_999));
  expect(reads).toBe(21);
  terminal = true;
  await act(() => vi.advanceTimersByTimeAsync(1));
  await screen.findByText("Idle");
  expect(reads).toBe(22);
  await act(() => vi.advanceTimersByTimeAsync(30_000));
  expect(reads).toBe(22);
});

test("background polling pauses and completion with the same commit refreshes affected data", async () => {
  vi.useFakeTimers({ toFake: ["setInterval", "clearInterval", "Date"] });
  focusManager.setFocused(true);
  let source: Schema["ScmsyncSource"] = {
    ...gitSource,
    current_commit: "a".repeat(40),
    state: "running",
  };
  let reads = 0;
  server.use(
    http.get(path, () => {
      reads++;
      return HttpResponse.json({ ...editable, source });
    }),
  );
  const related = [
    keys.projects("", false),
    keys.project(project),
    keys.packages(project),
    keys.package(project, "hello"),
    keys.files(project, "hello", "latest"),
    keys.fileContent(project, "hello", "a.file", 3),
    ["layer", project, "snapshots"],
  ];
  for (const key of [...related, keys.packages("Other")]) {
    queryClient.setQueryData(key, "cached");
  }

  open(<ScmsyncStatus project={project} />);
  await screen.findByText("Running");
  act(() => focusManager.setFocused(false));
  await act(() => vi.advanceTimersByTimeAsync(9_000));
  expect(reads).toBe(1);
  source = { ...source, state: "idle", synced_at: "2026-01-01T12:00:00Z" };
  act(() => focusManager.setFocused(true));
  await screen.findByText("Idle");
  for (const key of related)
    expect(queryClient.getQueryState(key)?.isInvalidated).toBe(true);
  expect(queryClient.getQueryState(keys.packages("Other"))?.isInvalidated).toBe(
    false,
  );
});
