import { QueryClientProvider } from "@tanstack/react-query";
import { RouterProvider, createMemoryHistory } from "@tanstack/react-router";
import {
  act,
  fireEvent,
  render,
  renderHook,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse } from "msw";
import { afterEach, expect, test, vi } from "vitest";
import { queryClient, type Schema } from "../api/client";
import { useDeleteResource } from "../api/queries/delete";
import { resultsOptions } from "../api/queries/results";
import { writePageSize } from "../pagination/pageSizePreference";
import { createAppRouter } from "../router";
import { authenticated } from "../test/fixtures";
import {
  files,
  matrix,
  packageList,
  pkg,
  project,
  revisions,
} from "../test/fixtures/p1";
import { problemResponse, server } from "../test/server";

afterEach(() => writePageSize(50));

function browse(url: string, ...previous: string[]) {
  const history = createMemoryHistory({ initialEntries: [...previous, url] });
  const router = createAppRouter(history);
  render(
    <QueryClientProvider client={queryClient}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  );
  return history;
}

const projectPath = "/ui-api/v1/projects/Factory";
const packageListPath = `${projectPath}/packages`;
const overview = "/project/show/Factory";
const packagePath = `${projectPath}/packages/hello`;
const resultsPath = `${projectPath}/results`;
const singleTargetMatrix: Schema["ResultMatrix"] = {
  cursor: matrix.cursor,
  targets: matrix.targets.slice(0, 1),
  rows: [{ package: "hello", codes: ["building"], details: {} }],
};

async function packageTable() {
  return within(await screen.findByRole("table", { name: "Packages" }));
}

function packagePager() {
  return within(
    screen.getByRole("navigation", { name: "Packages pagination" }),
  );
}

const catalog = Array.from({ length: 76 }, (_, index) => ({
  name: `pkg-${String(index + 1).padStart(3, "0")}`,
  title: index === 75 ? "Hello world" : "",
}));

function mockPackageList(items: () => Schema["SourceSummary"][]) {
  const requests: Record<string, string>[] = [];
  server.use(
    http.get(packageListPath, ({ request }) => {
      const params = new URL(request.url).searchParams;
      requests.push(Object.fromEntries(params));
      return HttpResponse.json(packageList(params, items()));
    }),
  );
  return requests;
}

test("can show all projects when browser storage is blocked", async () => {
  server.use(
    http.get("/ui-api/v1/projects", ({ request }) => {
      const all = new URL(request.url).searchParams.get("all") === "true";
      return HttpResponse.json({
        items: [{ name: all ? "home:alice" : "Factory", title: "" }],
        next_cursor: null,
      } satisfies Schema["ProjectPage"]);
    }),
  );
  const storage = vi
    .spyOn(window, "localStorage", "get")
    .mockImplementation(() => {
      throw new DOMException("Storage is blocked", "SecurityError");
    });
  try {
    browse("/project");
    const toggle = await screen.findByRole("checkbox", {
      name: "Show all projects",
    });
    expect(toggle).not.toBeChecked();
    await screen.findByRole("link", { name: "Factory" });
    await userEvent.click(toggle);
    expect(toggle).toBeChecked();
    await screen.findByRole("link", { name: "home:alice" });
  } finally {
    storage.mockRestore();
  }
});

test("restores the explicit project visibility when navigating the same route's history", async () => {
  const history = browse("/project?all=0", "/project?all=1");
  const findToggle = () =>
    screen.getByRole("checkbox", { name: "Show all projects" });
  expect(
    await screen.findByRole("checkbox", { name: "Show all projects" }),
  ).not.toBeChecked();
  await act(async () => history.back());
  await waitFor(() => expect(findToggle()).toBeChecked());
  await act(async () => history.forward());
  await waitFor(() => expect(findToggle()).not.toBeChecked());
});

test("loads only the bounded page selected by a direct package link", async () => {
  const requests = mockPackageList(() => catalog);
  writePageSize(25);
  const history = browse(`${overview}?page=3&pageSize=100`, "/project");
  const table = await packageTable();
  expect(table.getByRole("link", { name: "pkg-051" })).toBeVisible();
  expect(table.queryByRole("link", { name: "pkg-001" })).toBeNull();
  expect(table.queryByRole("link", { name: "pkg-076" })).toBeNull();
  expect(screen.getByRole("table", { name: "Packages" })).toHaveAttribute(
    "aria-rowcount",
    "26",
  );
  expect(requests).toEqual([{ limit: "25", offset: "50" }]);
  expect(history.location.search).toBe("?page=3");
  await act(async () => history.back());
  expect(history.location.pathname).toBe("/project");
});

test("stars an accessible project without metadata or edit rights and records only successful visits", async () => {
  const favoritesKey = "obsr:project-shortcuts:anonymous:favorites";
  const recentKey = "obsr:project-shortcuts:anonymous:recent";
  window.localStorage.removeItem(favoritesKey);
  window.localStorage.removeItem(recentKey);
  server.use(
    http.get(projectPath, () =>
      HttpResponse.json({
        ...project,
        title: "",
        description: "",
        permissions: {
          edit_meta: false,
          edit_prjconf: false,
          create_subproject: false,
          create_package: false,
          rebuild: false,
        },
      }),
    ),
    http.get("/ui-api/v1/projects/Unavailable", () =>
      problemResponse({
        status: 403,
        title: "Unavailable",
        type: "about:blank",
        code: "unavailable",
      }),
    ),
  );
  try {
    const history = browse(overview);
    const user = userEvent.setup();
    const star = await screen.findByRole("button", {
      name: "Favorite project",
      pressed: false,
    });
    await waitFor(() => expect(star).toBeEnabled());
    const quickAccess = within(screen.getByRole("complementary"));
    const favorites = within(
      quickAccess.getByRole("region", { name: "Favorites" }),
    );
    const recent = within(quickAccess.getByRole("region", { name: "Recent" }));
    expect(
      quickAccess.queryByRole("link", { name: "Your Home Project" }),
    ).toBeNull();
    expect(await recent.findByRole("link", { name: "Factory" })).toBeVisible();

    await user.click(star);
    expect(star).toHaveAttribute("aria-pressed", "true");
    expect(favorites.getByRole("link", { name: "Factory" })).toBeVisible();
    await user.click(
      favorites.getByRole("button", { name: "Remove Factory from favorites" }),
    );
    expect(star).toHaveAttribute("aria-pressed", "false");
    expect(favorites.getByText("Star a project to add it here.")).toBeVisible();

    act(() => history.push("/project/show/Unavailable"));
    expect(
      await screen.findByRole("heading", { name: "Access denied" }),
    ).toBeVisible();
    expect(recent.getAllByRole("link").map((link) => link.textContent)).toEqual(
      ["Factory"],
    );
  } finally {
    window.localStorage.removeItem(favoritesKey);
    window.localStorage.removeItem(recentKey);
  }
});

test.each([
  ["-2", 50],
  ["100000000000001", 100],
] as const)(
  "uses a bounded first page for invalid or overflowing search %s",
  async (page, size) => {
    const requests = mockPackageList(() => catalog);
    writePageSize(size);
    browse(`${overview}?page=${page}`);
    expect(
      (await packageTable()).getByRole("link", { name: "pkg-001" }),
    ).toBeVisible();
    expect(requests).toEqual([{ limit: String(size), offset: "0" }]);
  },
);

test("resets to page one on a size change or title filter, including mixed case", async () => {
  const user = userEvent.setup();
  const requests = mockPackageList(() => catalog);
  const history = browse(`${overview}?page=2`);
  await screen.findByRole("heading", { name: project.title });
  expect(screen.getByText(project.description)).toBeVisible();
  await (await packageTable()).findByRole("link", { name: "pkg-051" });
  await user.selectOptions(packagePager().getByLabelText("Per page"), "25");
  await (await packageTable()).findByRole("link", { name: "pkg-001" });
  expect(new URLSearchParams(history.location.search).get("page")).toBeNull();
  expect(new URLSearchParams(history.location.search).has("pageSize")).toBe(
    false,
  );
  expect(requests.at(-1)).toEqual({ limit: "25", offset: "0" });

  const page = packagePager().getByRole("spinbutton", { name: "Page" });
  await user.clear(page);
  await user.type(page, "2{Enter}");
  await (await packageTable()).findByRole("link", { name: "pkg-026" });
  const filter = screen.getByRole("searchbox", { name: "Filter packages" });
  await user.type(filter, "  WoRlD  {Enter}");
  expect(await screen.findByText("1 of 76")).toBeVisible();
  expect(
    (await packageTable()).getByRole("link", { name: "pkg-076" }),
  ).toBeVisible();
  expect(requests.at(-1)).toEqual({ limit: "25", offset: "0", q: "WoRlD" });
  expect(new URLSearchParams(history.location.search).get("page")).toBeNull();
  await user.clear(filter);
  expect(await screen.findByText("76 of 76")).toBeVisible();
  expect(new URLSearchParams(history.location.search).get("q")).toBeNull();
});

test("reloads the first page after changing size without a URL change", async () => {
  const requests = mockPackageList(() => catalog);
  const history = browse(overview);
  await packageTable();
  const size = packagePager().getByLabelText("Per page");
  await userEvent.selectOptions(size, "25");
  await waitFor(() =>
    expect(screen.getByRole("table", { name: "Packages" })).toHaveAttribute(
      "aria-rowcount",
      "26",
    ),
  );
  expect(history.location.search).toBe("");
  expect(requests).toEqual([
    { limit: "50", offset: "0" },
    { limit: "25", offset: "0" },
  ]);
});

test("applies the pending filter at the new page size", async () => {
  const requests = mockPackageList(() => catalog);
  const history = browse(overview);
  const filter = await screen.findByRole("searchbox", {
    name: "Filter packages",
  });
  await act(async () => {
    fireEvent.change(filter, { target: { value: "world" } });
    fireEvent.change(packagePager().getByLabelText("Per page"), {
      target: { value: "25" },
    });
  });
  expect(await screen.findByText("1 of 76")).toBeVisible();
  expect(history.location.search).toBe("?q=world");
  expect(requests).toEqual([
    { limit: "50", offset: "0" },
    { limit: "25", offset: "0", q: "world" },
  ]);
});

test("shares the page size across Projects and Packages when storage writes fail", async () => {
  const requests = mockPackageList(() => catalog);
  const projectLimits: (string | null)[] = [];
  server.use(
    http.get("/ui-api/v1/projects", ({ request }) => {
      projectLimits.push(new URL(request.url).searchParams.get("limit"));
      return HttpResponse.json({
        items: [{ name: "Factory", title: "" }],
        next_cursor: null,
      });
    }),
  );
  const history = browse(overview);
  await packageTable();
  const storage = vi
    .spyOn(Storage.prototype, "setItem")
    .mockImplementation(() => {
      throw new DOMException("Storage is full", "QuotaExceededError");
    });
  try {
    await userEvent.selectOptions(
      packagePager().getByLabelText("Per page"),
      "25",
    );
    await waitFor(() =>
      expect(screen.getByRole("table", { name: "Packages" })).toHaveAttribute(
        "aria-rowcount",
        "26",
      ),
    );
    await userEvent.click(packagePager().getByRole("button", { name: "Next" }));
    await (await packageTable()).findByRole("link", { name: "pkg-026" });
    expect(requests).toEqual([
      { limit: "50", offset: "0" },
      { limit: "25", offset: "0" },
      { limit: "25", offset: "25" },
    ]);

    await act(async () => history.push("/project"));
    const projects = await screen.findByRole("navigation", {
      name: "Projects pagination",
    });
    expect(within(projects).getByLabelText("Per page")).toHaveValue("25");
    expect(projectLimits).toEqual(["25"]);
    await act(async () => history.back());
    await (await packageTable()).findByRole("link", { name: "pkg-026" });
    expect(packagePager().getByLabelText("Per page")).toHaveValue("25");
    expect(requests).toEqual([
      { limit: "50", offset: "0" },
      { limit: "25", offset: "0" },
      { limit: "25", offset: "25" },
    ]);
  } finally {
    storage.mockRestore();
  }
});

test.each([
  { items: [], message: "This project has no packages." },
  { items: catalog, message: "No matching packages." },
])(
  "distinguishes an empty project from no search matches: $message",
  async ({ items, message }) => {
    mockPackageList(() => items);
    browse(`${overview}?q=unmatched`);
    expect(await screen.findByText(message)).toBeVisible();
    expect(screen.queryByRole("table", { name: "Packages" })).toBeNull();
  },
);

test("keeps the newer search when an older package response arrives later", async () => {
  const user = userEvent.setup();
  let releaseOlder!: () => void;
  const older = new Promise<void>((resolve) => {
    releaseOlder = resolve;
  });
  const olderStarted = vi.fn();
  const olderFinished = vi.fn();
  server.use(
    http.get(packageListPath, async ({ request }) => {
      const params = new URL(request.url).searchParams;
      if (params.get("q") === "pkg-001") {
        olderStarted();
        await older;
        olderFinished();
      }
      return HttpResponse.json(packageList(params, catalog));
    }),
  );
  const history = browse(overview);
  try {
    const filter = await screen.findByRole("searchbox", {
      name: "Filter packages",
    });
    await user.type(filter, "pkg-001{Enter}");
    await waitFor(() => expect(olderStarted).toHaveBeenCalledOnce());
    // Start the newer navigation without waiting for the older route loader.
    await act(async () => history.push(`${overview}?q=pkg-076`));
    await screen.findByRole("link", { name: "pkg-076" });
    await act(async () => releaseOlder());
    await waitFor(() => expect(olderFinished).toHaveBeenCalledOnce());
    expect(
      screen.getByRole("searchbox", { name: "Filter packages" }),
    ).toHaveValue("pkg-076");
    const table = await packageTable();
    expect(table.getByRole("link", { name: "pkg-076" })).toBeVisible();
    expect(table.queryByRole("link", { name: "pkg-001" })).toBeNull();
  } finally {
    releaseOlder();
  }
});

test("replaces a now-empty last page after deletion and refetches the new last page", async () => {
  let items = catalog;
  const requests = mockPackageList(() => items);
  const deleteLast = vi.fn(() => {
    items = catalog.slice(0, -1);
    return new HttpResponse(null, { status: 204 });
  });
  server.use(
    http.get("/ui-api/v1/session", () => HttpResponse.json(authenticated)),
    http.delete(`${packageListPath}/pkg-076`, deleteLast),
  );
  writePageSize(25);
  const history = browse(`${overview}?page=4`, "/project");
  await (await packageTable()).findByRole("link", { name: "pkg-076" });
  expect(packagePager().getByRole("button", { name: "Next" })).toBeDisabled();

  const { result } = renderHook(() => useDeleteResource("Factory", "pkg-076"), {
    wrapper: ({ children }) => (
      <QueryClientProvider client={queryClient}>{children}</QueryClientProvider>
    ),
  });
  await act(async () => {
    await result.current.mutateAsync({});
  });
  await waitFor(() => {
    const table = within(screen.getByRole("table", { name: "Packages" }));
    expect(table.getByRole("link", { name: "pkg-051" })).toBeVisible();
    expect(
      table.queryByRole("link", { name: "pkg-076" }),
    ).not.toBeInTheDocument();
  });
  expect(deleteLast).toHaveBeenCalledOnce();
  expect(new URLSearchParams(history.location.search).get("page")).toBe("3");
  expect(requests).toEqual([
    { limit: "25", offset: "75" },
    { limit: "25", offset: "75" },
    { limit: "25", offset: "50" },
  ]);
  await act(async () => history.back());
  expect(history.location.pathname).toBe("/project");
});

test("links package statuses on a later page to their logs and leaves missing results unlinked", async () => {
  mockPackageList(() => [
    ...catalog.slice(0, 25),
    { name: "hello", title: "Hello world" },
    { name: "missing-cell", title: "" },
    { name: "missing-row", title: "" },
  ]);
  server.use(
    http.get(resultsPath, () =>
      HttpResponse.json({
        ...singleTargetMatrix,
        rows: [
          { package: "missing-cell", codes: [null], details: {} },
          ...singleTargetMatrix.rows,
        ],
      } satisfies Schema["ResultMatrix"]),
    ),
  );
  writePageSize(25);
  browse(`${overview}?page=2`);
  const table = await packageTable();
  const badge = await table.findByRole("link", {
    name: "building: hello standard x86_64 build log",
  });
  expect(badge).toHaveAttribute(
    "href",
    "/package/live_build_log/Factory/hello/standard/x86_64",
  );
  for (const name of ["missing-cell", "missing-row"]) {
    const row = within(table.getByRole("row", { name: `${name} No result` }));
    expect(row.getByRole("cell", { name: "No result" })).toBeVisible();
    expect(row.getAllByRole("link")).toEqual([row.getByRole("link", { name })]);
    expect(row.queryByRole("button")).toBeNull();
  }
  expect(
    table.queryByRole("button", { name: /build status details/i }),
  ).toBeNull();
});

test("shows the worst package result and opens diagnostics for its targets", async () => {
  const user = userEvent.setup();
  const first = "nothing provides pkgconfig(liburing) needed by hello";
  const second = "nothing provides pkgconfig(libseccomp) needed by hello";
  const details = `${first}, ${second}`;
  server.use(
    http.get(resultsPath, () =>
      HttpResponse.json({
        cursor: matrix.cursor,
        targets: [
          {
            ...matrix.targets[0]!,
            state: "broken",
            details: "Repository metadata is missing",
          },
          ...matrix.targets.slice(1, 3),
        ],
        rows: [
          {
            package: "hello",
            codes: ["building", "unresolvable", null],
            details: { "0": "Building hello.spec", "1": details },
          },
        ],
      } satisfies Schema["ResultMatrix"]),
    ),
  );
  browse("/project/show/Factory");
  const table = await packageTable();
  const badge = await table.findByRole("button", {
    name: "1 unresolvable / 3: hello build status details",
  });
  expect(badge).toHaveAttribute("aria-expanded", "false");
  await user.hover(badge);
  expect(await screen.findByRole("tooltip")).toHaveTextContent(
    `standard / aarch64: ${first}`,
  );
  await user.unhover(badge);
  await waitFor(() => expect(screen.queryByRole("tooltip")).toBeNull());
  act(() => table.getByRole("link", { name: "hello" }).focus());
  await user.tab();
  expect(badge).toHaveFocus();
  expect(await screen.findByRole("tooltip")).toHaveTextContent(second);
  await user.keyboard("{Enter}");
  const region = await screen.findByRole("region", {
    name: "Build status details",
  });
  const panel = within(region);
  expect(
    panel.getByRole("heading", { name: "Build status details" }),
  ).toHaveFocus();
  expect(badge).toHaveAttribute("aria-expanded", "true");
  expect(badge.getAttribute("aria-controls")).toBeTruthy();
  expect(region.id).toBe(badge.getAttribute("aria-controls"));
  const detailsRow = region.closest("tr");
  expect(detailsRow).toHaveClass("build-inline-details-row");
  expect(detailsRow?.previousElementSibling).toBe(badge.closest("tr"));
  expect(region.closest("td")).toHaveAttribute(
    "colspan",
    String(table.getAllByRole("columnheader").length),
  );
  expect(panel.queryByText("Building hello.spec", { exact: true })).toBeNull();
  expect(
    table.getByRole("link", {
      name: "building standard / x86_64: hello build log",
    }),
  ).toHaveAttribute(
    "href",
    "/package/live_build_log/Factory/hello/standard/x86_64",
  );
  expect(
    panel.getByRole("heading", { name: "Missing dependencies" }),
  ).toBeVisible();
  const items = panel.getAllByRole("listitem");
  expect(items).toHaveLength(2);
  expect(items[0]).toHaveTextContent("pkgconfig(liburing)");
  expect(items[1]).toHaveTextContent("pkgconfig(libseccomp)");
  const diagnostic = panel
    .getByRole("heading", { name: "standard / aarch64" })
    .closest("article")!;
  await user.click(
    within(diagnostic).getByRole("button", { name: "Copy original details" }),
  );
  expect(await navigator.clipboard.readText()).toBe(details);
  await user.keyboard("{Escape}");
  expect(badge).toHaveFocus();
  expect(badge).toHaveAttribute("aria-expanded", "false");
  expect(
    screen.queryByRole("region", { name: "Build status details" }),
  ).toBeNull();

  await user.keyboard(" ");
  expect(
    await screen.findByRole("region", { name: "Build status details" }),
  ).toBeVisible();
  const target = screen.getByRole("button", {
    name: /standard x86_64 target status details$/,
  });
  await user.click(target);
  expect(badge).toHaveAttribute("aria-expanded", "false");
  expect(target).toHaveAttribute("aria-expanded", "true");
  const targetPanel = screen.getByRole("region", {
    name: "Build status details",
  });
  expect(targetPanel.id).toBe(target.getAttribute("aria-controls"));
  expect(targetPanel.closest("dd")).toHaveClass("build-target-details");
  expect(targetPanel.closest(".build-target")).toBe(
    target.closest(".build-target"),
  );
  expect(
    within(targetPanel).getByText("Repository metadata is missing"),
  ).toBeVisible();
  await user.click(target);
  expect(target).toHaveAttribute("aria-expanded", "false");
  expect(target).toHaveFocus();
  expect(
    screen.queryByRole("region", { name: "Build status details" }),
  ).toBeNull();
  expect(
    table.getByRole("link", { name: "Monitor: hello build results" }),
  ).toHaveAttribute("href", "/project/monitor/Factory?package=hello");
});

test("does not add a package status column when the result matrix has no targets", async () => {
  server.use(
    http.get(resultsPath, () =>
      HttpResponse.json({
        cursor: matrix.cursor,
        targets: [],
        rows: [],
      } satisfies Schema["ResultMatrix"]),
    ),
  );
  browse("/project/show/Factory");
  expect(await screen.findByText("No build targets configured.")).toBeVisible();
  const table = await packageTable();
  expect(table.getByRole("link", { name: "hello" })).toBeVisible();
  expect(table.queryByRole("columnheader", { name: "Status" })).toBeNull();
});

test("a layer project hides cached build results without fetching or subscribing", async () => {
  queryClient.setQueryData(
    resultsOptions("Factory", undefined, "matrix").queryKey,
    {
      ...singleTargetMatrix,
      rowIndex: new Map([["hello", 0]]),
      targetCounts: [{ building: 1 }],
    },
  );
  const resultRequests = vi.fn(() => HttpResponse.json(singleTargetMatrix));
  const streamRequests = vi.fn(() => new HttpResponse(null, { status: 204 }));
  server.use(
    http.get(`${projectPath}/yocto`, () =>
      HttpResponse.json({ role: "layer" }),
    ),
    http.get(resultsPath, resultRequests),
    http.get(`${resultsPath}/events`, streamRequests),
  );
  browse("/project/show/Factory");
  const table = await packageTable();
  expect(table.getByRole("link", { name: "hello" })).toBeVisible();
  expect(table.queryByRole("columnheader", { name: "Status" })).toBeNull();
  expect(
    table.queryByRole("button", { name: /build status details/i }),
  ).toBeNull();
  expect(screen.queryByRole("heading", { name: "Build Results" })).toBeNull();
  expect(resultRequests).not.toHaveBeenCalled();
  expect(streamRequests).not.toHaveBeenCalled();
});

test("keeps packages filterable while build results are delayed or failed, then recovers on retry", async () => {
  const user = userEvent.setup();
  let finishFirstRequest!: () => void;
  const delayed = new Promise<void>((resolve) => {
    finishFirstRequest = resolve;
  });
  const requests: string[] = [];
  server.use(
    http.get(packageListPath, ({ request }) =>
      HttpResponse.json(
        packageList(new URL(request.url).searchParams, [
          { name: "hello", title: "Hello world" },
          { name: "tools", title: "Utilities" },
        ]),
      ),
    ),
    http.get(resultsPath, async ({ request }) => {
      requests.push(new URL(request.url).search);
      if (requests.length > 1) return HttpResponse.json(singleTargetMatrix);
      await delayed;
      return problemResponse({
        status: 503,
        title: "Unavailable",
        type: "about:blank",
        code: "unavailable",
      });
    }),
  );
  try {
    browse("/project/show/Factory");
    const filter = await screen.findByRole("searchbox", {
      name: "Filter packages",
    });
    await waitFor(() => expect(requests).toEqual(["?view=matrix"]));
    await user.type(filter, "world{Enter}");
    await screen.findByText("1 of 2");
    const table = await packageTable();
    expect(table.getByRole("link", { name: "hello" })).toBeVisible();
    expect(table.queryByRole("link", { name: "tools" })).toBeNull();
    expect(table.queryByRole("columnheader", { name: "Status" })).toBeNull();

    finishFirstRequest();
    expect(
      await screen.findByText(/could not (load|refresh) build results/i),
    ).toBeVisible();
    await user.clear(filter);
    await (await packageTable()).findByRole("link", { name: "tools" });
    await user.type(filter, "world{Enter}");
    await screen.findByText("1 of 2");
    await user.click(screen.getByRole("button", { name: /refresh|retry/i }));

    expect(
      await (
        await packageTable()
      ).findByRole("link", {
        name: "building: hello standard x86_64 build log",
      }),
    ).toBeVisible();
    expect(filter).toHaveValue("world");
    expect(
      (await packageTable()).queryByRole("link", { name: "tools" }),
    ).toBeNull();
    expect(requests).toEqual(["?view=matrix", "?view=matrix"]);
  } finally {
    finishFirstRequest();
  }
});

test("orders nonempty summaries per target and removes old targets on refresh", async () => {
  const rows = [
    { package: "z", codes: ["z-future", null], details: {} },
    { package: "a", codes: ["a-future", null], details: {} },
    { package: "failed", codes: ["failed", null], details: {} },
    { package: "scheduled", codes: ["scheduled", null], details: {} },
    { package: "building", codes: ["building", null], details: {} },
    { package: "dispatching", codes: ["dispatching", null], details: {} },
    ...Array.from({ length: 12 }, (_, index) => ({
      package: `passed-${index}`,
      codes: ["succeeded", null],
      details: {},
    })),
  ];
  let targets = matrix.targets.slice(0, 2);
  server.use(
    http.get(resultsPath, () =>
      HttpResponse.json({
        cursor: matrix.cursor,
        targets,
        rows: targets.length ? rows : [],
      }),
    ),
  );
  browse(overview);
  const links = await screen.findAllByRole("link", {
    name: /, standard \/ x86_64$/,
  });
  const expected = [
    ["Succeeded", "12", "succeeded"],
    ["Building", "1", "building"],
    ["Scheduled", "1", "scheduled"],
    ["Failed", "1", "failed"],
    ["Dispatching", "1", "dispatching"],
    ["a-future", "1", "a-future"],
    ["z-future", "1", "z-future"],
  ] as const;
  expect(links).toHaveLength(expected.length);
  for (const [index, [label, count, status]] of expected.entries()) {
    const link = links[index]!;
    expect(link).toHaveAccessibleName(`${label}: ${count}, standard / x86_64`);
    expect(within(link).getByText(label, { exact: true })).toBeVisible();
    expect(within(link).getByText(count, { exact: true })).toBeVisible();
    const url = new URL(link.getAttribute("href")!, "http://localhost");
    expect(url.pathname).toBe("/project/monitor/Factory");
    expect(Object.fromEntries(url.searchParams)).toEqual({
      repository: "standard",
      arch: "x86_64",
      status,
    });
  }
  expect(links.at(-1)).toHaveAccessibleDescription(
    "Unrecognized build status.",
  );
  expect(screen.getByText("No results", { exact: true })).toBeVisible();
  targets = [];
  await userEvent.click(screen.getByRole("button", { name: "Refresh" }));
  expect(await screen.findByText("No build targets configured.")).toBeVisible();
  expect(
    screen.queryByRole("link", { name: /, standard \/ x86_64$/ }),
  ).toBeNull();
});

test("updates package and project build results from one matrix and one live stream", async () => {
  const snapshots: string[] = [];
  const streams: string[] = [];
  let events!: ReadableStreamDefaultController<Uint8Array>;
  const stream = new ReadableStream<Uint8Array>({
    start(controller) {
      events = controller;
    },
  });
  server.use(
    http.get(resultsPath, ({ request }) => {
      snapshots.push(new URL(request.url).search);
      return HttpResponse.json({
        ...singleTargetMatrix,
        rows: [
          {
            package: "hello",
            codes: ["broken"],
            details: { "0": "Build description is missing" },
          },
        ],
      } satisfies Schema["ResultMatrix"]);
    }),
    http.get(`${resultsPath}/events`, ({ request }) => {
      streams.push(new URL(request.url).search);
      if (streams.length > 1) return new HttpResponse(null, { status: 204 });
      return new HttpResponse(stream, {
        headers: { "Content-Type": "text/event-stream" },
      });
    }),
  );
  try {
    browse("/project/show/Factory");
    const table = await packageTable();
    const initial = await table.findByRole("button", {
      name: "broken: hello standard x86_64 build status details",
    });
    expect(initial).toBeVisible();
    expect(
      screen.getByRole("link", { name: "Broken: 1, standard / x86_64" }),
    ).toBeVisible();
    await waitFor(() =>
      expect(streams).toEqual([`?since=${singleTargetMatrix.cursor}`]),
    );

    await userEvent.click(initial);
    const patch = {
      package: "hello",
      repository: "standard",
      arch: "x86_64",
      code: "succeeded",
      details: "Build completed with reproducibility warnings",
    } satisfies Schema["ResultEvent"];
    events.enqueue(
      new TextEncoder().encode(
        `id: live-1\nevent: result\ndata: ${JSON.stringify(patch)}\n\n`,
      ),
    );
    expect(
      await table.findByRole("button", {
        name: "succeeded: hello standard x86_64 build status details",
      }),
    ).toBeVisible();
    expect(
      await screen.findByText("Build completed with reproducibility warnings"),
    ).toBeVisible();
    events.enqueue(
      new TextEncoder().encode(
        `id: live-2\nevent: result\ndata: ${JSON.stringify({
          ...patch,
          details: "Build completed with a missing debuginfo package",
        })}\n\n`,
      ),
    );
    expect(
      await screen.findByText(
        "Build completed with a missing debuginfo package",
      ),
    ).toBeVisible();
    expect(
      screen.queryByText("Build completed with reproducibility warnings"),
    ).toBeNull();
    expect(
      screen.getByRole("link", { name: "Succeeded: 1, standard / x86_64" }),
    ).toBeVisible();
    expect(
      screen.queryByRole("link", { name: "Broken: 1, standard / x86_64" }),
    ).toBeNull();
    expect(snapshots).toEqual(["?view=matrix"]);
    expect(streams).toEqual([`?since=${singleTargetMatrix.cursor}`]);
    events.enqueue(
      new TextEncoder().encode(
        `id: live-3\nevent: result\ndata: ${JSON.stringify({
          ...patch,
          code: "building",
          details: "Building hello.spec",
        })}\n\n`,
      ),
    );
    const liveLog = await table.findByRole("link", {
      name: "building: hello standard x86_64 build log",
    });
    expect(liveLog).toHaveAttribute(
      "href",
      "/package/live_build_log/Factory/hello/standard/x86_64",
    );
    expect(
      screen.queryByRole("region", { name: "Build status details" }),
    ).toBeNull();
  } finally {
    events.close();
  }
});

test("shows package metadata, source details and a broken source link", async () => {
  server.use(
    http.get(packagePath, () =>
      HttpResponse.json({
        ...pkg,
        current: { ...pkg.current, time: 1_700_000_000 },
        linkinfo: {
          project: "Base",
          package: "hello",
          rev: null,
          error: "Missing target",
        },
      } satisfies Schema["PackageDetail"]),
    ),
    http.get(`${packagePath}/files`, () =>
      HttpResponse.json({
        ...files,
        files: files.files.map((file) => ({ ...file, mtime: 0 })),
      } satisfies Schema["SourceFiles"]),
    ),
  );
  browse("/package/show/Factory/hello");
  await screen.findByRole("heading", { name: pkg.title });
  expect(screen.getByText(pkg.description)).toBeVisible();
  const current = screen.getByText(/Current revision:/);
  expect(current).toHaveTextContent("Current revision: 2");
  expect(current.querySelector("time")).toHaveAttribute(
    "datetime",
    "2023-11-14T22:13:20.000Z",
  );
  expect(screen.getByRole("link", { name: "Base/hello" })).toHaveAttribute(
    "href",
    "/package/show/Base/hello",
  );
  expect(screen.getByText(/Missing target/)).toBeVisible();
  const table = screen.getByRole("table", {
    name: "Source files at revision 2",
  });
  expect(
    within(table).getByRole("rowheader", { name: "hello.spec" }),
  ).toBeVisible();
  expect(within(table).getByText(pkg.current.srcmd5)).toBeVisible();
  expect(table.querySelector("time")).toHaveAttribute(
    "datetime",
    "1970-01-01T00:00:00.000Z",
  );
});

test("links a file named new to its resolved historical revision, not the upload form", async () => {
  server.use(
    http.get("/ui-api/v1/session", () => HttpResponse.json(authenticated)),
    http.get(`${packagePath}/files`, () =>
      HttpResponse.json({
        ...files,
        files: files.files.map((file) => ({ ...file, name: "new" })),
      }),
    ),
  );
  browse(`/package/show/Factory/hello?rev=${files.srcmd5}`);
  expect(await screen.findByRole("link", { name: "new" })).toHaveAttribute(
    "href",
    "/projects/Factory/packages/hello/files/show/new?rev=2",
  );
  expect(screen.queryByRole("link", { name: "Add File" })).toBeNull();
  expect(screen.queryByRole("button", { name: /delete/i })).toBeNull();
});

test("service-generated files are readable but cannot be deleted", async () => {
  server.use(
    http.get("/ui-api/v1/session", () => HttpResponse.json(authenticated)),
    http.get(`${packagePath}/files`, () =>
      HttpResponse.json({
        ...files,
        files: files.files.map((file) => ({
          ...file,
          name: "_service:generated",
        })),
      }),
    ),
  );
  browse("/package/show/Factory/hello");
  await screen.findByRole("link", { name: "Add File" });
  expect(
    await screen.findByRole("link", { name: "_service:generated" }),
  ).toBeVisible();
  expect(screen.queryByRole("button", { name: /delete/i })).toBeNull();
});

test("shows source link errors without inventing a missing target", async () => {
  server.use(
    http.get(packagePath, () =>
      HttpResponse.json({
        ...pkg,
        linkinfo: { project: null, error: "Invalid _link" },
      } satisfies Schema["PackageDetail"]),
    ),
  );
  browse("/package/show/Factory/hello");
  const warning = await screen.findByText("Source link: Invalid _link");
  expect(warning).toBeVisible();
  expect(within(warning).queryByRole("link")).toBeNull();
});

test("an empty package does not depend on a files endpoint for the latest revision", async () => {
  server.use(
    http.get(packagePath, () =>
      HttpResponse.json({
        ...pkg,
        current: null,
      } satisfies Schema["PackageDetail"]),
    ),
    http.get(
      `${packagePath}/files`,
      () => new HttpResponse(null, { status: 404 }),
    ),
  );
  browse("/package/show/Factory/hello");
  expect(
    await screen.findByText("This package has no revisions."),
  ).toBeVisible();
});

test("reopens revision zero when the files response has no resolved revision", async () => {
  server.use(
    http.get(`${packagePath}/files`, ({ request }) =>
      new URL(request.url).searchParams.get("rev") === "0"
        ? HttpResponse.json({
            rev: null,
            vrev: null,
            srcmd5: "d41d8cd98f00b204e9800998ecf8427e",
            files: [],
          } satisfies Schema["SourceFiles"])
        : HttpResponse.json(files),
    ),
  );
  browse("/package/show/Factory/hello?rev=0");
  expect(await screen.findByText("No files in this revision.")).toBeVisible();
  expect(screen.getByText(/Showing revision 0/)).toBeVisible();
});

test.each([
  "/package/show/Factory/hello?rev=1",
  "/package/revisions/Factory/hello",
  "/package/revisions/Factory/hello?rev=1",
  "/package/revisions/Factory/hello?rev=1&mode=linkdiff",
])("shows restricted source without requesting it at %s", async (url) => {
  let sourceReads = 0;
  const denied = () => {
    sourceReads++;
    return problemResponse({
      status: 403,
      title: "Source access denied",
      type: "about:blank",
      code: "source_access_no_permission",
    });
  };
  server.use(
    http.get(packagePath, () =>
      HttpResponse.json({
        ...pkg,
        current: null,
        linkinfo: null,
        permissions: { ...pkg.permissions, source_access: false },
      } satisfies Schema["PackageDetail"]),
    ),
    http.get(`${packagePath}/files`, denied),
    http.get(`${packagePath}/revisions`, denied),
    http.get(`${packagePath}/diff`, denied),
    http.get(`${packagePath}/linkdiff`, denied),
  );
  browse(url);
  expect(
    await screen.findByText("Access to this package's source is restricted."),
  ).toBeVisible();
  expect(screen.queryByText("This package has no revisions.")).toBeNull();
  expect(sourceReads).toBe(0);
});

test("loads older revisions with the numeric before cursor, preserving newest first", async () => {
  const user = userEvent.setup();
  server.use(
    http.get(`${packagePath}/revisions`, ({ request }) => {
      const older = new URL(request.url).searchParams.get("before") === "2";
      return HttpResponse.json({
        items: older
          ? revisions.items.slice(1)
          : [{ ...pkg.current, time: -1 }],
        next_before: older ? null : 2,
      } satisfies Schema["RevisionPage"]);
    }),
  );
  browse("/package/revisions/Factory/hello");
  await screen.findByText("Update hello");
  const newest = screen.getByRole("link", { name: "Revision 2" });
  expect(newest).toHaveAttribute("href", "/package/show/Factory/hello?rev=2");
  expect(
    screen.getByRole("link", { name: "Compare revision 2" }),
  ).toHaveAttribute("href", "/package/revisions/Factory/hello?rev=2");
  expect(newest.closest("li")?.querySelector("time")).toHaveAttribute(
    "datetime",
    "1969-12-31T23:59:59.000Z",
  );
  expect(screen.queryByText("Initial package")).toBeNull();
  await user.click(screen.getByRole("button", { name: "Next" }));
  await screen.findByText("Initial package");
  expect(
    screen.getByRole("link", { name: "Compare revision 1" }),
  ).toHaveAttribute("href", "/package/revisions/Factory/hello?rev=1");
  expect(
    screen
      .getAllByRole("link", { name: /^Revision \d+$/ })
      .map((link) => link.textContent),
  ).toEqual(["Revision 1"]);
  expect(screen.getByRole("button", { name: "Next" })).toBeDisabled();
  await user.click(screen.getByRole("button", { name: "Previous" }));
  expect(await screen.findByRole("link", { name: "Revision 2" })).toBeVisible();
});

test.each([
  {
    status: 403,
    heading: "Access denied",
    path: projectPath,
    url: "/project/show/Factory",
  },
  {
    status: 404,
    heading: "Page Not Found",
    path: packagePath,
    url: "/package/show/Factory/hello",
  },
])(
  "shows $heading for a $status while browsing",
  async ({ status, heading, path, url }) => {
    server.use(
      http.get(path, () =>
        problemResponse({
          status,
          title: "Unavailable",
          type: "about:blank",
          code: "unavailable",
        }),
      ),
    );
    browse(url);
    expect(await screen.findByRole("heading", { name: heading })).toBeVisible();
  },
);
