import { focusManager, QueryClientProvider } from "@tanstack/react-query";
import {
  createMemoryHistory,
  createRootRoute,
  createRoute,
  createRouter,
  RouterProvider,
} from "@tanstack/react-router";
import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse } from "msw";
import { afterEach, expect, test, vi } from "vitest";
import { queryClient, sessionPath, type Schema } from "../api/client";
import { keys } from "../api/keys";
import {
  packageScmsyncOptions,
  projectScmsyncOptions,
} from "../api/queries/scmsync";
import { yoctoRoleOptions } from "../api/queries/yocto";
import { authenticated } from "../test/fixtures";
import { problemResponse, server } from "../test/server";
import { PackageScmsync } from "./PackageScmsync";

const project = "Factory";
const pkg = "hello";
const base = `/ui-api/v1/projects/${project}`;
const projectPath = `${base}/scmsync`;
const packagePath = `${base}/packages/${pkg}/scmsync`;
const heading = "Source synchronization";
const gitSource = {
  url: "git@git.example.test:hello.git#main",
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
const unconfigured = {
  source: null,
  can_edit: true,
  can_sync: false,
} satisfies Schema["ScmsyncStatus"];

type View = "meta" | "overview";

function open(view: View) {
  const panel = (view: View, name: string) => (
    <QueryClientProvider client={queryClient}>
      <PackageScmsync project={project} pkg={name} view={view} />
    </QueryClientProvider>
  );
  const { rerender } = render(panel(view, pkg));
  return {
    show: (nextView: View, name = pkg) => rerender(panel(nextView, name)),
  };
}

function openWithRouter(view: View) {
  const root = createRootRoute();
  const routeTree = root.addChildren([
    createRoute({
      getParentRoute: () => root,
      path: "/",
      component: () => (
        <PackageScmsync project={project} pkg={pkg} view={view} />
      ),
    }),
    createRoute({ getParentRoute: () => root, path: "/project/show/$project" }),
  ]);
  const router = createRouter({
    history: createMemoryHistory({ initialEntries: ["/"] }),
    routeTree,
  });
  render(
    <QueryClientProvider client={queryClient}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  );
}

function signIn() {
  server.use(http.get(sessionPath, () => HttpResponse.json(authenticated)));
}

function deferred<T = void>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((done) => {
    resolve = done;
  });
  return { promise, resolve };
}

function expectNoActions() {
  expect(screen.queryByRole("textbox", { name: /git url/i })).toBeNull();
  for (const name of ["Save Git source", "Remove Git source", "Sync now"]) {
    expect(screen.queryByRole("button", { name })).toBeNull();
  }
}

afterEach(() => {
  focusManager.setFocused(undefined);
  vi.useRealTimers();
});

test("Package Meta saves a direct Git source to the package, not the project", async () => {
  signIn();
  const user = userEvent.setup();
  const entered = "https://git.example.test/hello.git#stable";
  const saved = vi.fn();
  const packageMeta = keys.document(project, pkg, "meta");
  const projectMeta = keys.document(project, undefined, "meta");
  queryClient.setQueryData(packageMeta, "package XML");
  queryClient.setQueryData(projectMeta, "project XML");
  server.use(
    http.get(packagePath, () => HttpResponse.json(editable)),
    http.put(packagePath, async ({ request }) => {
      saved(await request.json(), request.headers.get("X-CSRF-Token"));
      return HttpResponse.json({
        ...editable,
        source: { ...gitSource, url: entered },
      });
    }),
  );

  open("meta");
  expect(await screen.findByText(gitSource.url)).toBeVisible();
  const url = screen.getByRole("textbox", { name: /git url/i });
  expect(url).toHaveValue(gitSource.url);
  expect(screen.queryByRole("button", { name: "Sync now" })).toBeNull();
  await user.clear(url);
  await user.type(url, entered);
  await user.click(screen.getByRole("button", { name: "Save Git source" }));
  expect(await screen.findByText(entered)).toBeVisible();
  expect(await screen.findByText("Git source saved.")).toBeVisible();
  expect(saved).toHaveBeenCalledExactlyOnceWith(
    { url: entered },
    authenticated.csrf_token,
  );
  expect(queryClient.getQueryState(packageMeta)?.isInvalidated).toBe(true);
  expect(queryClient.getQueryState(projectMeta)?.isInvalidated).toBe(false);
});

test.each([
  { role: null, view: "overview" },
  { role: "layer", view: "meta" },
  { role: "bitbake", view: "overview" },
] as const)(
  "$role project source takes precedence over cached direct source on $view",
  async ({ role, view }) => {
    signIn();
    const inheritedUrl = "https://git.example.test/factory.git#main";
    const projectRead = deferred();
    const ownership = deferred();
    queryClient.setQueryData(
      packageScmsyncOptions(project, pkg).queryKey,
      editable,
    );
    server.use(
      http.get(`${base}/yocto`, () => HttpResponse.json({ role })),
      http.get(projectPath, async () => {
        projectRead.resolve();
        await ownership.promise;
        return HttpResponse.json({
          ...editable,
          source: { ...gitSource, url: inheritedUrl },
        });
      }),
      http.get(packagePath, () => HttpResponse.json(editable)),
    );
    openWithRouter(view);
    try {
      await projectRead.promise;
      expect(screen.queryByText(gitSource.url)).toBeNull();
      expectNoActions();
    } finally {
      ownership.resolve();
    }
    expect(
      await screen.findByText("This package is synchronized from its project."),
    ).toBeVisible();
    const link = screen.getByRole("link", { name: "View project source" });
    expect(link).toHaveAttribute("href", `/project/show/${project}`);
    expect(screen.getByText(inheritedUrl)).toBeVisible();
    expect(screen.queryByText(gitSource.url)).toBeNull();
    expectNoActions();
  },
);

test("an unconfigured package can add a source in Meta but shows no card in Overview", async () => {
  signIn();
  server.use(http.get(packagePath, () => HttpResponse.json(unconfigured)));
  const { show } = open("meta");
  expect(await screen.findByText("No Git source configured.")).toBeVisible();
  expect(screen.getByRole("textbox", { name: /git url/i })).toHaveValue("");
  expect(screen.getByRole("button", { name: "Save Git source" })).toBeEnabled();
  expect(
    screen.queryByRole("button", { name: "Remove Git source" }),
  ).toBeNull();
  show("overview");
  expect(screen.queryByRole("heading", { name: heading })).toBeNull();
  expectNoActions();
});

test("failure to read project ownership does not expose the direct source", async () => {
  const directRead = vi.fn(() => HttpResponse.json(editable));
  server.use(
    http.get(projectPath, () => new HttpResponse(null, { status: 503 })),
    http.get(packagePath, directRead),
  );
  open("meta");
  expect(await screen.findByRole("alert")).toHaveTextContent(
    "Could not load source status",
  );
  expect(screen.queryByText("No Git source configured.")).toBeNull();
  expectNoActions();
  expect(directRead).not.toHaveBeenCalled();
});

test("a Composition package cannot expose cached direct source or inherit Git source", async () => {
  queryClient.setQueryData(yoctoRoleOptions(project).queryKey, {
    role: "composition",
  });
  queryClient.setQueryData(
    packageScmsyncOptions(project, pkg).queryKey,
    editable,
  );
  queryClient.setQueryData(projectScmsyncOptions(project).queryKey, {
    ...editable,
    source: { ...gitSource, url: "https://git.example.test/project.git" },
  });
  const { show } = open("meta");
  expect(screen.queryByRole("heading", { name: heading })).toBeNull();
  expectNoActions();
  show("overview");
  expect(screen.queryByRole("heading", { name: heading })).toBeNull();
});

test.each([false, true])(
  "read-only Git status offers no writes on either page (locked: %s)",
  async (locked) => {
    signIn();
    server.use(
      http.get(packagePath, () =>
        HttpResponse.json({
          source: {
            ...gitSource,
            sync_required_after_unlock: locked,
            last_error: locked
              ? { code: "package_locked", detail: "package is locked" }
              : null,
          },
          can_edit: false,
          can_sync: false,
        } satisfies Schema["ScmsyncStatus"]),
      ),
    );
    const { show } = open("meta");
    expect(await screen.findByText(gitSource.url)).toBeVisible();
    expectNoActions();
    show("overview");
    expect(screen.getByText(gitSource.url)).toBeVisible();
    expectNoActions();
    if (locked)
      expect(screen.getByText(/after unlocking the package/i)).toBeVisible();
  },
);

test("removal is confirmed before clearing the direct Git source", async () => {
  signIn();
  const user = userEvent.setup();
  const removed = vi.fn();
  let status: Schema["ScmsyncStatus"] = editable;
  server.use(
    http.get(packagePath, () => HttpResponse.json(status)),
    http.put(packagePath, async ({ request }) => {
      removed(await request.json(), request.headers.get("X-CSRF-Token"));
      status = unconfigured;
      return HttpResponse.json(status);
    }),
  );
  const { show } = open("meta");
  const name = "Remove Git source";
  const trigger = await screen.findByRole("button", { name });
  await user.click(trigger);
  let dialog = await screen.findByRole("alertdialog", { name: `${name}?` });
  expect(dialog).toHaveTextContent("Previously synchronized files are kept");
  await user.click(within(dialog).getByRole("button", { name: "Cancel" }));
  await waitFor(() => expect(screen.queryByRole("alertdialog")).toBeNull());
  expect(removed).not.toHaveBeenCalled();

  await user.click(trigger);
  dialog = await screen.findByRole("alertdialog", { name: `${name}?` });
  await user.click(within(dialog).getByRole("button", { name }));
  expect(await screen.findByText("No Git source configured.")).toBeVisible();
  expect(removed).toHaveBeenCalledExactlyOnceWith(
    { url: null },
    authenticated.csrf_token,
  );
  show("overview");
  expect(screen.queryByRole("heading", { name: heading })).toBeNull();
});

test("an empty 202 starts reading the package status and polling until completion", async () => {
  vi.useFakeTimers({ toFake: ["setInterval", "clearInterval", "Date"] });
  focusManager.setFocused(true);
  signIn();
  const user = userEvent.setup();
  const requested = vi.fn();
  const read = vi.fn();
  let source: Schema["ScmsyncSource"] = gitSource;
  server.use(
    http.get(packagePath, () => {
      read();
      return HttpResponse.json({ ...editable, source });
    }),
    http.post(`${packagePath}/sync`, ({ request }) => {
      requested(request.headers.get("X-CSRF-Token"));
      source = { ...gitSource, state: "pending" };
      return new HttpResponse(null, { status: 202 });
    }),
  );
  const files = keys.files(project, pkg, "latest");
  const otherFiles = keys.files(project, "other", "latest");
  queryClient.setQueryData(files, "old package file list");
  queryClient.setQueryData(otherFiles, "other package file list");
  open("overview");
  const sync = await screen.findByRole("button", { name: "Sync now" });
  expect(screen.queryByRole("textbox", { name: /git url/i })).toBeNull();
  await user.click(sync);
  expect(await screen.findByText("Pending")).toBeVisible();
  expect(sync).toBeDisabled();
  expect(requested).toHaveBeenCalledExactlyOnceWith(authenticated.csrf_token);

  source = { ...gitSource, state: "running" };
  await act(() => vi.advanceTimersByTimeAsync(3_000));
  expect(await screen.findByText("Running")).toBeVisible();
  expect(sync).toBeDisabled();
  const commit = "c".repeat(40);
  source = { ...gitSource, current_commit: commit };
  await act(() => vi.advanceTimersByTimeAsync(3_000));
  expect(await screen.findByText(commit)).toBeVisible();
  expect(sync).toBeEnabled();
  expect(queryClient.getQueryState(files)?.isInvalidated).toBe(true);
  expect(queryClient.getQueryState(otherFiles)?.isInvalidated).toBe(false);
  read.mockClear();
  await act(() => vi.advanceTimersByTimeAsync(9_000));
  expect(read).not.toHaveBeenCalled();
});

test("a late GET for the previous package cannot change the next package's controls", async () => {
  const started = deferred<AbortSignal>();
  const reply = deferred<Schema["ScmsyncStatus"]>();
  const otherUrl = "https://git.example.test/other.git";
  server.use(
    http.get(packagePath, async ({ request }) => {
      started.resolve(request.signal);
      return HttpResponse.json(await reply.promise);
    }),
    http.get(`${base}/packages/other/scmsync`, () =>
      HttpResponse.json({
        ...editable,
        can_edit: false,
        source: { ...gitSource, url: otherUrl },
      }),
    ),
  );
  const { show } = open("meta");
  try {
    const signal = await started.promise;
    show("meta", "other");
    expect(await screen.findByText(otherUrl)).toBeVisible();
    await waitFor(() => expect(signal.aborted).toBe(true));
  } finally {
    await act(async () => reply.resolve(editable));
  }
  expect(screen.getByText(otherUrl)).toBeVisible();
  expect(screen.queryByText(gitSource.url)).toBeNull();
  expectNoActions();
});

test.each([401, 403])(
  "a denied Sync now (%s) hides the source before rereads and ignores an older response",
  async (status) => {
    signIn();
    const user = userEvent.setup();
    const oldStarted = deferred<AbortSignal>();
    const oldReply = deferred();
    const freshReply = deferred();
    const projectReread = vi.fn();
    const packageReread = vi.fn();
    const denial = () =>
      problemResponse({
        type: "about:blank",
        status,
        code: "source_access_denied",
        title: "Source access denied",
      });
    let reads = 0;
    let denied = false;
    server.use(
      http.get(projectPath, async () => {
        if (denied) {
          projectReread();
          await freshReply.promise;
        }
        return HttpResponse.json({ ...unconfigured, can_edit: false });
      }),
      http.get(packagePath, async ({ request }) => {
        if (denied) {
          packageReread();
          await freshReply.promise;
          return denial();
        }
        if (++reads > 1) {
          oldStarted.resolve(request.signal);
          await oldReply.promise;
        }
        return HttpResponse.json(editable);
      }),
      http.post(`${packagePath}/sync`, () => {
        denied = true;
        return denial();
      }),
    );
    open("overview");
    try {
      const sync = await screen.findByRole("button", { name: "Sync now" });
      const { queryKey } = packageScmsyncOptions(project, pkg);
      act(() => {
        void queryClient.invalidateQueries({ queryKey, exact: true });
      });
      const signal = await oldStarted.promise;
      await user.click(sync);
      expect(
        await screen.findByText(/Could not load source status/),
      ).toBeVisible();
      expect(screen.queryByText(gitSource.url)).toBeNull();
      expectNoActions();
      await waitFor(() => {
        expect(signal.aborted).toBe(true);
        expect(projectReread).toHaveBeenCalled();
        expect(packageReread).toHaveBeenCalled();
      });

      await act(async () => oldReply.resolve());
      expect(screen.getByText(/Could not load source status/)).toBeVisible();
      expect(screen.queryByText(gitSource.url)).toBeNull();
      expectNoActions();
    } finally {
      oldReply.resolve();
      freshReply.resolve();
    }
  },
);

test("a Sync now rejected after project takeover switches to inherited status", async () => {
  signIn();
  const user = userEvent.setup();
  const inheritedUrl = "https://git.example.test/factory.git";
  let inherited = false;
  server.use(
    http.get(projectPath, () =>
      HttpResponse.json(
        inherited
          ? { ...editable, source: { ...gitSource, url: inheritedUrl } }
          : unconfigured,
      ),
    ),
    http.get(packagePath, () => HttpResponse.json(editable)),
    http.post(`${packagePath}/sync`, () => {
      inherited = true;
      return problemResponse({
        type: "about:blank",
        status: 400,
        code: "no_scm_source",
        title: "No synchronizable package source",
      });
    }),
  );
  openWithRouter("overview");
  await user.click(await screen.findByRole("button", { name: "Sync now" }));
  expect(await screen.findByText(inheritedUrl)).toBeVisible();
  expect(screen.queryByText(gitSource.url)).toBeNull();
  expectNoActions();
});

test("package status diagnostics and rejected edits render hostile text literally", async () => {
  signIn();
  const user = userEvent.setup();
  const diagnostic = "<img src=x onerror=alert(1)>";
  const invalid = '<a href="javascript:alert(1)">Invalid reference</a>';
  server.use(
    http.get(packagePath, () =>
      HttpResponse.json({
        ...editable,
        source: {
          ...gitSource,
          state: "failed",
          last_error: { code: "checkout_failed", detail: diagnostic },
        },
      } satisfies Schema["ScmsyncStatus"]),
    ),
    http.put(packagePath, () =>
      problemResponse({
        type: "about:blank",
        status: 400,
        code: "invalid_git_url",
        title: "Invalid source",
        detail: invalid,
      }),
    ),
  );
  open("meta");
  const failed = await screen.findByText(`checkout_failed: ${diagnostic}`);
  expect(failed).toHaveAttribute("role", "alert");
  expect(failed.querySelector("img")).toBeNull();

  const url = screen.getByRole("textbox", { name: /git url/i });
  await user.clear(url);
  await user.type(url, "bad-url");
  await user.click(screen.getByRole("button", { name: "Save Git source" }));
  const error = await screen.findByText(invalid);
  expect(error).toHaveAttribute("role", "alert");
  expect(within(error).queryByRole("link")).toBeNull();
  expect(url).toHaveValue("bad-url");
  expect(screen.getByText(gitSource.url)).toBeVisible();
});
