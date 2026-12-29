import type { Locator } from "@playwright/test";
import type { Schema } from "../src/api/client";
import { files, packageList, project } from "../src/test/fixtures/p1";
import { checkA11y, expect, test } from "./support/mockApi";
import { expectStableColumns } from "./support/visual";

async function scrollBrowseTable(
  table: Locator,
  row: Locator,
  edge: "start" | "end",
) {
  await expect(async () => {
    await table.evaluate((node, edge) => {
      const { top, bottom } = node.getBoundingClientRect();
      window.scrollBy(
        0,
        edge === "start" ? top - 80 : bottom - window.innerHeight + 40,
      );
    }, edge);
    await expect(row).toBeInViewport({ timeout: 500 });
  }).toPass({ timeout: 5000 });
}

for (const width of [390, 1365]) {
  test(`keeps Public Projects columns stable across virtual row swaps at ${width}px`, async ({
    page,
  }) => {
    const items = Array.from({ length: 100 }, (_, index) => ({
      name: `project-${index}${index >= 95 ? "-namespace".repeat(12) : ""}`,
      title:
        index >= 95
          ? "A project title describing its distribution and package collection. ".repeat(
              3,
            )
          : "Utilities",
    }));
    await page.route(
      (url) => url.pathname === "/ui-api/v1/projects",
      (route) =>
        route.fulfill({
          json: { items, next_cursor: null } satisfies Schema["ProjectPage"],
        }),
    );
    await page.setViewportSize({ width, height: 800 });
    await page.goto("/project");
    const table = page.getByRole("table", { name: "Public Projects" });
    const first = table.getByRole("rowheader", {
      name: items[0]!.name,
      exact: true,
    });
    const last = table.getByRole("rowheader", {
      name: items.at(-1)!.name,
      exact: true,
    });
    await expect(first).toBeVisible();
    await page.evaluate(() => document.fonts.ready.then(() => undefined));
    await scrollBrowseTable(table, first, "start");
    await table.evaluate((node) => {
      node.parentElement!.scrollLeft = 24;
    });
    await expect(last).toHaveCount(0);
    const baseline = await expectStableColumns(table);

    await scrollBrowseTable(table, last, "end");
    await expect(first).toHaveCount(0);
    await expectStableColumns(table, baseline);

    await scrollBrowseTable(table, first, "start");
    await expect(last).toHaveCount(0);
    await expectStableColumns(table, baseline);
  });

  test(`keeps nonvirtual Binaries columns stable while scrolling at ${width}px`, async ({
    page,
  }) => {
    const target = "Factory/hello/standard/x86_64";
    const binaries = Array.from({ length: 60 }, (_, index) => ({
      filename: `hello-${index}${index === 59 ? "-debuginfo".repeat(18) : ""}.x86_64.rpm`,
      size: index === 59 ? 123_456_789 : 512,
      mtime: 1_700_000_000,
    }));
    await page.route(
      "/ui-api/v1/projects/Factory/packages/hello/repositories/standard/x86_64/binaries",
      (route) =>
        route.fulfill({ json: binaries satisfies Schema["BuildBinary"][] }),
    );
    await page.setViewportSize({ width, height: 800 });
    await page.goto(`/package/binaries/${target}`);
    const table = page.getByRole("table", { name: "Build artifacts" });
    const files = table.getByRole("rowheader");
    const first = files.first();
    const last = files.last();
    const pagination = page.getByRole("navigation", {
      name: "Binaries pagination",
    });
    await expect(files).toHaveCount(50);
    await pagination.getByRole("button", { name: "Next" }).click();
    await expect(files).toHaveCount(10);
    await expect(last).toHaveText(binaries.at(-1)!.filename);
    await pagination.getByLabel("Per page").selectOption("100");
    await expect(files).toHaveCount(binaries.length);
    await page.evaluate(() => document.fonts.ready.then(() => undefined));
    await scrollBrowseTable(table, first, "start");
    await expect(last).not.toBeInViewport();
    await table.evaluate((node) => {
      node.parentElement!.scrollLeft = 24;
    });
    const baseline = await expectStableColumns(table);

    await scrollBrowseTable(table, last, "end");
    await expect(first).not.toBeInViewport();
    await expect(files).toHaveCount(binaries.length);
    await expect(last).toHaveText(binaries.at(-1)!.filename);
    await expectStableColumns(table, baseline);

    await scrollBrowseTable(table, first, "start");
    await expect(last).not.toBeInViewport();
    await expectStableColumns(table, baseline);
  });
}

test("opens project creation by keyboard and restores the visibility override and trigger on Escape", async ({
  page,
}) => {
  await page.goto("/project?all=1");
  const create = page.getByRole("link", {
    name: "Create Project",
    exact: true,
  });
  await create.press("Enter");
  await expect(page).toHaveURL("/project/new");
  const dialog = page.getByRole("dialog", { name: "Create Project" });
  const name = dialog.getByRole("textbox", { name: "Project name" });
  await expect(name).toBeFocused();
  await page.keyboard.press("Shift+Tab");
  await expect(
    dialog.getByRole("button", { name: "Create Project", exact: true }),
  ).toBeFocused();
  await page.keyboard.press("Escape");
  await expect(page).toHaveURL("/project?all=1");
  await expect(dialog).toBeHidden();
  await expect(
    page.getByRole("checkbox", { name: "Show all projects" }),
  ).toBeChecked();
  await expect(create).toBeFocused();
});

for (const { path, title, field } of [
  {
    path: "/project/new?namespace=Factory",
    title: "Create Subproject",
    field: "Project name",
  },
  {
    path: "/package/new/Factory",
    title: "Create Package",
    field: "Package name",
  },
]) {
  test(`Cancel on direct ${title.toLowerCase()} entry returns focus to the parent action`, async ({
    page,
    writes,
  }) => {
    writes.seedFactory();
    await page.goto(path);
    const dialog = page.getByRole("dialog", { name: title });
    await expect(dialog.getByRole("textbox", { name: field })).toBeFocused();
    await dialog.getByRole("button", { name: "Cancel" }).press("Enter");
    await expect(page).toHaveURL("/project/show/Factory");
    await expect(dialog).toBeHidden();
    await expect(
      page.getByRole("link", { name: title, exact: true }),
    ).toBeFocused();
  });
}

test("Escape from a direct creation route without permission focuses the package list", async ({
  page,
  writes,
}) => {
  writes.seedFactory(false);
  await page.goto("/package/new/Factory");
  const dialog = page.getByRole("dialog", { name: "Create Package" });
  await expect(dialog.getByRole("button", { name: "Cancel" })).toBeFocused();
  await page.keyboard.press("Escape");
  await expect(page).toHaveURL("/project/show/Factory");
  await expect(
    page.getByRole("heading", { name: "Packages", exact: true }),
  ).toBeFocused();
});

test("searches public projects, browses packages and reopens a historical revision", async ({
  page,
}) => {
  await page.goto("/project");
  await expect(
    page.getByRole("heading", { name: "Public Projects" }),
  ).toBeVisible();
  const search = page.getByRole("searchbox", { name: "Search projects" });
  await search.fill("missing");
  await search.press("Enter");
  await expect(page.getByText("No matching projects.")).toBeVisible();
  await search.fill("fact");
  const factory = page.getByRole("link", { name: "Factory", exact: true });
  await expect(factory).toBeVisible();
  await checkA11y(page);

  await factory.click();
  await expect(
    page.getByRole("heading", { name: "Factory distribution" }),
  ).toBeVisible();
  await expect(page.getByText("Development packages")).toBeVisible();
  await checkA11y(page);
  await page
    .getByRole("link", { name: "Repositories & Flags", exact: true })
    .click();
  const repositories = page.getByRole("table", {
    name: "Repositories for Factory",
  });
  await expect(
    repositories.getByRole("link", { name: "Base/standard" }),
  ).toHaveAttribute("href", "/repositories/Base");
  await expect(repositories.getByText("x86_64, aarch64")).toBeVisible();
  await checkA11y(page);
  await page.getByRole("link", { name: "Overview" }).click();
  const filter = page.getByRole("searchbox", { name: "Filter packages" });
  await filter.fill("missing");
  await expect(page.getByText("No matching packages.")).toBeVisible();
  await filter.fill("hello");
  await page.getByRole("link", { name: "hello", exact: true }).click();
  const trail = page.getByRole("navigation", { name: "Breadcrumb" });
  await expect(trail.getByRole("link")).toHaveText([
    "Home",
    "Projects",
    "Factory",
    "hello",
  ]);
  await expect(trail.getByRole("link", { name: "Factory" })).toHaveAttribute(
    "href",
    "/project/show/Factory",
  );
  await expect(trail.getByRole("link", { name: "hello" })).toHaveAttribute(
    "aria-current",
    "page",
  );
  await expect(
    page.getByRole("heading", { name: "Hello world" }),
  ).toBeVisible();
  await expect(page.getByText("hello.spec")).toBeVisible();
  await checkA11y(page);

  await page.getByRole("link", { name: "Revisions" }).click();
  await expect(page.getByText("Initial package")).toBeVisible();
  await checkA11y(page);
  await page.getByRole("link", { name: "Revision 1", exact: true }).click();
  await expect(
    page.getByRole("table", { name: "Source files at revision 1" }),
  ).toBeVisible();
  expect(await page.evaluate(() => window.cspViolations)).toEqual([]);
  await page.reload();
  await expect(page.getByText(/Showing revision 1/)).toBeVisible();
  await page.getByRole("link", { name: "View latest files" }).click();
  await expect(page).toHaveURL("/package/show/Factory/hello");
  await expect(
    page.getByRole("table", { name: "Source files at revision 2" }),
  ).toBeVisible();
});

for (const [path, heading] of [
  ["/project/show/Factory", "Packages"],
  ["/package/show/Factory/hello", "Source Files"],
] as const) {
  test(`shows build results before the long ${heading} list on narrow screens`, async ({
    page,
  }) => {
    await page.route(
      (url) => url.pathname === "/ui-api/v1/projects/Factory/packages",
      (route) =>
        route.fulfill({
          json: packageList(
            new URL(route.request().url()).searchParams,
            Array.from({ length: 200 }, (_, index) => ({
              name: `pkg-${index}`,
              title: "",
            })),
          ),
        }),
    );
    await page.route("**/Factory/packages/hello/files?*", (route) =>
      route.fulfill({
        json: {
          ...files,
          files: Array.from({ length: 64 }, (_, index) => ({
            ...files.files[0],
            name: `file-${index}.spec`,
          })),
        },
      }),
    );
    await page.setViewportSize({ width: 390, height: 900 });
    await page.goto(path);
    const results = page.getByRole("heading", { name: "Build Results" });
    const list = page.getByRole("heading", { name: heading, exact: true });
    await expect(results).toBeVisible();
    await expect(list).toBeVisible();
    await expect(
      page.getByRole("button", { name: "Refresh", exact: true }),
    ).toBeInViewport();
    expect((await results.boundingBox())!.y).toBeLessThan(
      (await list.boundingBox())!.y,
    );

    await page.setViewportSize({ width: 1365, height: 900 });
    expect((await results.boundingBox())!.x).toBeGreaterThan(
      (await list.boundingBox())!.x,
    );
    if (heading === "Packages") {
      const status = page.getByRole("link", {
        name: "Building: 1, standard / x86_64",
      });
      await status.focus();
      await expect(status).toHaveCSS("outline-style", "solid");
      await page.keyboard.press("Enter");
      await expect(page.getByLabel("Repository", { exact: true })).toHaveValue(
        "standard",
      );
      await expect(page.getByLabel("Architecture")).toHaveValue("x86_64");
      await expect(page.getByLabel("Status", { exact: true })).toHaveValue(
        "building",
      );
    }
  });
}

test("shows one page of projects and resets the cursor on search or visibility changes", async ({
  page,
}) => {
  await page.route(
    (url) => url.pathname === "/ui-api/v1/projects",
    (route) => {
      const params = new URL(route.request().url()).searchParams;
      const all = params.get("all") === "true";
      const next = params.get("cursor") === "Factory";
      const q = params.get("q");
      return route.fulfill({
        json: {
          items: [
            {
              name: next ? "home:alice" : q ? "Matching" : "Factory",
              title: "",
            },
          ],
          next_cursor: all && !next && !q ? "Factory" : null,
        } satisfies Schema["ProjectPage"],
      });
    },
  );
  await page.goto("/project");
  const toggle = page.getByRole("checkbox", { name: "Show all projects" });
  const pager = page.getByRole("navigation", { name: "Projects pagination" });
  const next = pager.getByRole("button", { name: "Next", exact: true });
  const previous = pager.getByRole("button", { name: "Previous", exact: true });
  await toggle.check();
  await next.click();
  const home = page.getByRole("link", { name: "home:alice", exact: true });
  await expect(home).toHaveAttribute("href", "/project/show/home:alice");
  const factory = page.getByRole("link", { name: "Factory", exact: true });
  await expect(factory).toHaveCount(0);
  await previous.click();
  await expect(factory).toBeVisible();
  await next.click();
  const search = page.getByRole("searchbox", { name: "Search projects" });
  await search.fill("match");
  await expect(page.getByRole("link", { name: "Matching" })).toBeVisible();
  await expect(previous).toBeDisabled();
  await search.clear();
  await next.click();
  await expect(home).toBeVisible();
  await toggle.uncheck();
  await expect(factory).toBeVisible();
  await expect(home).toHaveCount(0);
  await expect(next).toBeDisabled();
});

test("keeps a 1,000-package list bounded across navigation, history and reload", async ({
  page,
}) => {
  const items = Array.from({ length: 1000 }, (_, index) => ({
    name: `package-${String(index + 1).padStart(4, "0")}`,
    title: index % 2 === 1 ? "Build utilities" : "",
  }));
  const requests: {
    limit: string | null;
    offset: string | null;
    q: string | null;
  }[] = [];
  await page.route(
    (url) => url.pathname === "/ui-api/v1/projects/Factory/packages",
    (route) => {
      const params = new URL(route.request().url()).searchParams;
      requests.push({
        limit: params.get("limit"),
        offset: params.get("offset"),
        q: params.get("q"),
      });
      return route.fulfill({ json: packageList(params, items) });
    },
  );

  const overview = "/project/show/Factory";
  const table = page.getByRole("table", { name: "Packages" });
  const size = page.getByRole("combobox", { name: "Per page" });
  await page.goto(overview);
  await size.selectOption("25");
  await expect(table).toHaveAttribute("aria-rowcount", "26");
  await expect(page).toHaveURL(overview);
  requests.length = 0;

  await page.goto(`${overview}?page=3&pageSize=100`);
  await expect(page).toHaveURL(`${overview}?page=3`);
  await expect(size).toHaveValue("25");
  const filter = page.getByRole("searchbox", { name: "Filter packages" });
  const first = { limit: "25", offset: "50", q: null };
  const next = { limit: "25", offset: "75", q: null };
  const filtered = { limit: "25", offset: "0", q: "utilities" };
  await expect(table.getByRole("link", { name: "package-0051" })).toBeVisible();
  await expect(table).toHaveAttribute("aria-rowcount", "26");
  expect(requests).toEqual([first]);

  await page.getByRole("button", { name: "Next", exact: true }).click();
  await expect(page).toHaveURL(/[?&]page=4(?:&|$)/);
  await filter.scrollIntoViewIfNeeded();
  await expect(table.getByRole("link", { name: "package-0076" })).toBeVisible();
  await expect(table.getByRole("link", { name: "package-0051" })).toHaveCount(
    0,
  );

  await filter.fill("utilities");
  await expect(page.getByText("500 of 1000")).toBeVisible();
  await expect(filter).toBeFocused();
  await expect(table).toHaveAttribute("aria-rowcount", "26");
  await expect(table.getByRole("link", { name: "package-0002" })).toBeVisible();
  await expect(table.getByRole("link", { name: "package-0001" })).toHaveCount(
    0,
  );
  expect(new URL(page.url()).searchParams.has("page")).toBe(false);
  expect(requests).toEqual([first, next, filtered]);

  await page.goBack();
  await expect(filter).toHaveValue("");
  await filter.scrollIntoViewIfNeeded();
  await expect(table.getByRole("link", { name: "package-0051" })).toBeVisible();
  await page.goForward();
  await expect(filter).toHaveValue("utilities");
  await filter.scrollIntoViewIfNeeded();
  await expect(table.getByRole("link", { name: "package-0002" })).toBeVisible();
  // Either history entry may be served from the client cache.
  expect(requests.length).toBeLessThanOrEqual(5);
  for (const request of requests.slice(3))
    expect([first, filtered]).toContainEqual(request);

  requests.length = 0;
  await page.reload();
  await expect(filter).toHaveValue("utilities");
  await filter.scrollIntoViewIfNeeded();
  await expect(page.getByRole("combobox", { name: "Per page" })).toHaveValue(
    "25",
  );
  await expect(table.getByRole("link", { name: "package-0002" })).toBeVisible();
  await expect(table).toHaveAttribute("aria-rowcount", "26");
  expect(requests).toEqual([filtered]);
});

test("shares the page size between Packages, Projects and Monitor across reloads", async ({
  page,
}) => {
  const factory = "/project/show/Factory";
  const other = "/project/show/Other";
  const otherPackages = Array.from({ length: 30 }, (_, i) => ({
    name: `other-${i + 1}`,
    title: "",
  }));
  const requests: {
    all: string | null;
    limit: string | null;
    cursor: string | null;
  }[] = [];
  await page.route(
    (url) => url.pathname === "/ui-api/v1/projects",
    (route) => {
      const params = new URL(route.request().url()).searchParams;
      const all = params.get("all");
      const cursor = params.get("cursor");
      requests.push({ all, limit: params.get("limit"), cursor });
      const items = cursor
        ? [{ name: "Second", title: "" }]
        : [
            { name: "Factory", title: "" },
            { name: "Other", title: "" },
          ];
      return route.fulfill({
        json: {
          items,
          next_cursor: all === "true" && !cursor ? "next+page" : null,
        },
      });
    },
  );
  await page.route("**/ui-api/v1/projects/Other", (route) =>
    route.fulfill({ json: { ...project, name: "Other", title: "Other" } }),
  );
  await page.route("**/ui-api/v1/projects/Other/packages?*", (route) =>
    route.fulfill({
      json: packageList(
        new URL(route.request().url()).searchParams,
        otherPackages,
      ),
    }),
  );
  const size = page.getByRole("combobox", { name: "Per page" });
  const table = page.getByRole("table", { name: "Packages" });
  await page.goto(factory);
  await size.selectOption("25");
  await expect(size).toHaveValue("25");
  await expect(page).toHaveURL(factory);
  await table.getByRole("link", { name: "hello", exact: true }).click();
  await expect(page).toHaveURL("/package/show/Factory/hello");
  await page.goBack();
  await expect(page).toHaveURL(factory);
  await expect(size).toHaveValue("25");
  await expect(
    table.getByRole("link", { name: "hello", exact: true }),
  ).toBeVisible();

  await page
    .getByRole("navigation", { name: "Site", exact: true })
    .getByRole("link", { name: "Projects", exact: true })
    .click();
  await expect(size).toHaveValue("25");
  expect(requests).toContainEqual({ all: "false", limit: "25", cursor: null });
  await page.getByRole("link", { name: "Other", exact: true }).click();
  for (const reload of [false, true]) {
    if (reload) await page.reload();
    await expect(page).toHaveURL(other);
    await expect(size).toHaveValue("25");
    await expect(
      table.getByRole("link", { name: "other-1", exact: true }),
    ).toBeVisible();
    await expect(table).toHaveAttribute("aria-rowcount", "26");
  }
  await page
    .getByRole("navigation", { name: "Site", exact: true })
    .getByRole("link", { name: "Monitor", exact: true })
    .click();
  await expect(page).toHaveURL("/monitor");
  await expect(size).toHaveValue("25");
  await page.getByRole("button", { name: "Next", exact: true }).click();
  await expect(
    page.getByRole("link", { name: "Second", exact: true }),
  ).toHaveAttribute("href", "/project/monitor/Second");
  await expect(
    page.getByRole("heading", { name: "Recent projects" }),
  ).toBeVisible();
  expect(requests).toContainEqual({
    all: "true",
    limit: "25",
    cursor: "next+page",
  });
});

test("remembers project visibility across pages and reloads, with temporary URL overrides", async ({
  page,
}) => {
  const requests: string[] = [];
  await page.route(
    (url) => url.pathname === "/ui-api/v1/projects",
    (route) => {
      const { searchParams } = new URL(route.request().url());
      const all = searchParams.get("all") ?? "";
      requests.push(all);
      return route.fulfill({
        json: {
          items: [
            { name: "Factory", title: "" },
            ...(all === "true" ? [{ name: "home:alice", title: "" }] : []),
          ],
          next_cursor: null,
        } satisfies Schema["ProjectPage"],
      });
    },
  );
  await page.goto("/project");
  const toggle = page.getByRole("checkbox", { name: "Show all projects" });
  const home = page.getByRole("link", { name: "home:alice", exact: true });
  await toggle.check();
  await expect(page).toHaveURL("/project");
  await expect(home).toBeVisible();

  await page.getByRole("link", { name: "Factory", exact: true }).click();
  await expect(page).toHaveURL("/project/show/Factory");
  await page
    .getByRole("navigation", { name: "Site", exact: true })
    .getByRole("link", { name: "Projects", exact: true })
    .click();
  await expect(toggle).toBeChecked();

  requests.length = 0;
  await page.reload();
  await expect(toggle).toBeChecked();
  await expect(home).toBeVisible();
  expect(requests).toEqual(["true"]);

  requests.length = 0;
  await page.goto("/project?all=0");
  await expect(toggle).not.toBeChecked();
  await expect(home).toHaveCount(0);
  expect(requests).toEqual(["false"]);
  await page.goBack();
  await expect(page).toHaveURL("/project");
  await expect(toggle).toBeChecked();
  await page.goForward();
  await expect(page).toHaveURL("/project?all=0");
  await expect(toggle).not.toBeChecked();

  await toggle.click();
  await expect(page).toHaveURL("/project?all=true");
  await expect(home).toBeVisible();
  await page.goBack();
  await expect(page).toHaveURL("/project");
  await page.goForward();
  await expect(page).toHaveURL("/project?all=true");

  await toggle.click();
  await expect(page).toHaveURL("/project?all=false");
  await page.goto("/project?all=1");
  await expect(toggle).toBeChecked();
  await expect(home).toBeVisible();
  await page.goto("/project?all=invalid");
  await expect(toggle).not.toBeChecked();
  await expect(home).toHaveCount(0);
});
