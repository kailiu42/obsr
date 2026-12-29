import type { Page } from "@playwright/test";
import type { Schema } from "../src/api/client";
import { pkg, project } from "../src/test/fixtures/p1";
import { expect, test } from "./support/mockApi";
import {
  auditVisual,
  expectStableColumns,
  pinTheme,
  visualCases,
} from "./support/visual";

const api = `/ui-api/v1/projects/${project.name}`;
const layer = `/projects/${project.name}/layer`;
const commit = "1234567890".repeat(4);
const sample = '<img data-layer-mark="literal">';
const filename = `${sample}.txt`;
const symlinkTarget = `../${sample}`;
const paths = ["123", "true", "hash#path", "100%25"];
const sourceFile = "hello.spec";
const sizeLimit = 2 * 1024 * 1024;

const newest: Schema["Snapshot"] = {
  id: 12,
  commit_sha: commit,
  subdir: "different",
  manifest_sha256: "a".repeat(64),
  commit_time: 1797000000,
  commit_author: `Author ${sample}`,
  commit_subject: `Subject ${sample}`,
  created_at: 1797000000,
};
const current: Schema["Snapshot"] = {
  ...newest,
  id: 11,
  subdir: "layers/core",
};
const scmsync: Schema["ScmsyncStatus"] = {
  source: {
    url: "https://git.example.com/team/layer.git?subdir=layers%2Fcore#main",
    current_commit: commit,
    state: "failed",
    checked_at: null,
    synced_at: null,
    last_error: { code: "fetch_failed", detail: `Sync status ${sample}` },
    sync_required_after_unlock: false,
  },
  can_edit: true,
  can_sync: true,
};

function regular(path: string, size = 50): Schema["TreeEntry"] {
  return { path, kind: "file", size, sha256: "a".repeat(64) };
}

async function mockLayer(
  page: Page,
  role: "layer" | "bitbake" = "layer",
  digest = commit,
) {
  const reads: string[] = [];
  await page.route(`**${api}/yocto`, (route) =>
    route.fulfill({ json: { role } }),
  );
  await page.route(`**${api}/scmsync`, (route) =>
    route.fulfill({ json: scmsync }),
  );
  await page.route(
    (url) => url.pathname.startsWith(`${api}/layer/`),
    (route) => {
      const url = new URL(route.request().url());
      const resource = url.pathname.slice(`${api}/layer/`.length);
      const path = url.searchParams.get("path");
      reads.push(path === null ? resource : `${resource}:${path}`);
      if (route.request().method() !== "GET")
        return route.fulfill({ status: 405 });
      if (resource === "snapshots") {
        return route.fulfill({
          json: url.searchParams.has("before")
            ? { items: [current], next_before: null }
            : { items: [newest], next_before: newest.id },
        });
      }
      if (resource.endsWith("/tree")) {
        const entries: Schema["TreeEntry"][] =
          path === null
            ? [
                { path: "recipes", kind: "directory" },
                regular("huge", sizeLimit + 1),
                regular("non-utf8"),
                { path: "symbol", kind: "symlink", target: symlinkTarget },
                ...paths.map((path) => regular(path)),
              ]
            : path === "recipes"
              ? [regular(`recipes/${filename}`)]
              : path === "wide"
                ? Array.from({ length: 10_000 }, (_, i) =>
                    regular(`wide/recipe-${i}`),
                  )
                : path === "symbol"
                  ? [{ path, kind: "symlink", target: symlinkTarget }]
                  : [regular(path, path === "huge" ? sizeLimit + 1 : 50)];
        return route.fulfill({ json: { entries, truncated: path === "wide" } });
      }
      if (resource.endsWith("/file")) {
        return route.fulfill({
          contentType: "application/octet-stream",
          body:
            path === "non-utf8"
              ? Buffer.from([0xc3, 0x28])
              : `File content ${sample}`,
        });
      }
      if (resource === "diff") {
        if (path === null) {
          return route.fulfill({
            json: {
              changes: [
                { path: filename, kind: "modified" },
                { path: "permissions", kind: "mode_changed" },
                { path: "binary", kind: "modified" },
                { path: "large", kind: "modified" },
                { path: "rejected", kind: "modified" },
                ...Array.from({ length: 9_991 }, (_, i) => ({
                  path: `recipe-${i}`,
                  kind: "added",
                })),
                ...paths.map((path) => ({ path, kind: "modified" })),
              ],
              truncated: true,
            },
          });
        }
        if (path === "rejected") {
          return route.fulfill({
            status: 400,
            contentType: "application/problem+json",
            json: {
              type: "about:blank",
              status: 400,
              code: "diff_limit",
              title: "Bad Request",
              detail: `Storage status ${sample}`,
            },
          });
        }
        if (path === "binary")
          return route.fulfill({ json: { kind: "binary" } });
        if (path === "unchanged")
          return route.fulfill({ json: { kind: "unchanged" } });
        const patch =
          path === "permissions"
            ? "diff --git a/permissions b/permissions\nold mode 100644\nnew mode 100755\n"
            : path === "large"
              ? "+A change in a long unified diff.\n".repeat(70_000)
              : `--- a/${path}\n+++ b/${path}\n@@ -1 +1 @@\n-old\n+Diff content ${sample}`;
        return route.fulfill({ json: { kind: "text", patch } });
      }
      return route.fulfill({ status: 404 });
    },
  );
  const packageApi = `${api}/packages/${pkg.name}`;
  await page.route(`**${packageApi}`, (route) =>
    route.fulfill({
      json: role === "layer" ? { ...pkg, current: null } : pkg,
    }),
  );
  await page.route(
    (url) => url.pathname.startsWith(`${packageApi}/files`),
    (route) => {
      const url = new URL(route.request().url());
      const rev = url.searchParams.get("rev");
      reads.push(`${url.pathname.slice(packageApi.length)}:${rev}`);
      if (url.pathname.endsWith("/files")) {
        return route.fulfill({
          json: {
            rev: role === "layer" ? digest : String(pkg.current.rev),
            srcmd5: "a".repeat(32),
            vrev: null,
            files: [
              {
                name: sourceFile,
                size: 50,
                mtime: 1797000000,
                md5: "a".repeat(32),
              },
            ],
          },
        });
      }
      return route.fulfill({
        contentType: "application/octet-stream",
        body: `Package content ${sample}`,
      });
    },
  );
  return reads;
}

function comparison(path?: string) {
  const search = new URLSearchParams({ from: "11", to: "12" });
  if (path !== undefined) search.set("path", path);
  return `${layer}/diff?${search}`;
}

for (const width of [390, 1365]) {
  for (const [caption, path, resource] of [
    ["Layer files", `${layer}?snapshot=11`, "snapshots/11/tree"],
    ["Changed paths", comparison(), "diff"],
  ] as const) {
    test(`keeps ${caption} columns stable across virtual row swaps at ${width}px`, async ({
      page,
    }) => {
      const names = Array.from(
        { length: 100 },
        (_, index) =>
          `recipe-${index}${index >= 95 ? "-distribution".repeat(12) : ""}.bb`,
      );
      await mockLayer(page);
      await page.route(
        (url) => url.pathname === `${api}/layer/${resource}`,
        (route) =>
          route.fulfill({
            json:
              resource === "diff"
                ? {
                    changes: names.map((path, index) => ({
                      path,
                      kind: index >= 95 ? "mode_changed" : "added",
                    })),
                    truncated: false,
                  }
                : {
                    entries: names.map((path, index) =>
                      index >= 95 && index < 99
                        ? { path, kind: "symlink", target: "target.bb" }
                        : regular(path, index === 99 ? 123_456_789_012 : 50),
                    ),
                    truncated: false,
                  },
          }),
      );
      await page.setViewportSize({ width, height: 800 });
      await page.goto(path);
      await page
        .getByRole("navigation", { name: `${caption} pagination` })
        .getByRole("combobox")
        .selectOption("100");
      const table = page.getByRole("table", { name: caption });
      const first = table.getByRole("rowheader", {
        name: names[0]!,
        exact: true,
      });
      const last = table.getByRole("rowheader", {
        name: names.at(-1)!,
        exact: true,
      });
      await expect(first).toBeVisible();
      await page.evaluate(() => document.fonts.ready.then(() => undefined));
      const scrollToRow = async (edge: "start" | "end") => {
        await expect(async () => {
          await table.evaluate((node, edge) => {
            const { top, bottom } = node.getBoundingClientRect();
            window.scrollBy(
              0,
              edge === "start" ? top - 80 : bottom - window.innerHeight + 40,
            );
          }, edge);
          await expect(edge === "start" ? first : last).toBeInViewport({
            timeout: 500,
          });
        }).toPass({ timeout: 5000 });
      };
      await scrollToRow("start");
      await table.evaluate((node) => {
        node.parentElement!.scrollLeft = 24;
      });
      await expect(last).toHaveCount(0);
      const baseline = await expectStableColumns(table);

      await scrollToRow("end");
      await expect(first).toHaveCount(0);
      await expectStableColumns(table, baseline);

      await scrollToRow("start");
      await expect(last).toHaveCount(0);
      await expectStableColumns(table, baseline);
    });
  }
}

test("uses the loaded current snapshot or pins the newest fallback and keeps Git text literal", async ({
  page,
}) => {
  const reads = await mockLayer(page);
  await page.goto(layer);
  await expect(page.getByText(/Newest available snapshot .*12/)).toBeVisible();
  await expect(
    page.getByText(`Sync status ${sample}`, { exact: false }),
  ).toBeVisible();
  expect(reads.filter((read) => read === "snapshots")).toHaveLength(1);
  await page.getByRole("link", { name: "recipes", exact: true }).click();
  await expect(page).toHaveURL(/snapshot=12/);
  await expect(page.getByRole("table", { name: "Layer files" })).toBeVisible();
  await page.getByRole("link", { name: filename, exact: true }).click();
  const editor = page.getByRole("textbox", { name: `recipes/${filename}` });
  await expect(editor).toHaveAttribute("aria-readonly", "true");
  await expect(editor).toContainText(`File content ${sample}`);
  await expect(page.locator("img[data-layer-mark]")).toHaveCount(0);
  await expect(
    page.getByRole("button", { name: /edit|delete|rebuild/iu }),
  ).toHaveCount(0);
  expect(reads).toContain(`snapshots/12/file:recipes/${filename}`);

  const views = page.getByRole("navigation", { name: "Layer views" });
  await views.getByRole("link", { name: "Snapshots", exact: true }).click();
  await expect(page.getByText(`Subject ${sample}`)).toBeVisible();
  await expect(page.getByText(`Author ${sample}`)).toBeVisible();
  await expect(page.getByText("Current", { exact: true })).toHaveCount(0);
  await page
    .getByRole("navigation", { name: "Snapshots pagination" })
    .getByRole("button", { name: "Next", exact: true })
    .click();
  const currentRow = page
    .getByRole("listitem")
    .filter({ has: page.getByRole("link", { name: "Snapshot 11" }) });
  await expect(currentRow.getByText("Current", { exact: true })).toBeVisible();
  await expect(
    currentRow.getByRole("link", { name: "Compare 11 with 12" }),
  ).toHaveAttribute("href", /from=11&to=12/);
  await expect(page.locator("img[data-layer-mark]")).toHaveCount(0);
  await views.getByRole("link", { name: "Browse layer" }).click();
  await expect(page.getByText(/Newest available snapshot .*12/)).toBeVisible();
});

test("virtualizes wide directories and downloads oversized or invalid UTF-8 without rendering links as targets", async ({
  page,
}) => {
  const reads = await mockLayer(page);
  await page.goto(`${layer}?snapshot=11&path=wide`);
  await expect(
    page.getByText("Showing the first 10,000 entries in this directory."),
  ).toBeVisible();
  const rows = page
    .getByRole("table", { name: "Layer files" })
    .getByRole("row");
  await expect(rows.first()).toBeVisible();
  expect(await rows.count()).toBeLessThan(100);
  await page.getByRole("link", { name: "Layer root" }).click();
  await page.getByRole("link", { name: "huge", exact: true }).click();
  await expect(page.getByText(/exceeds the 2 MiB preview limit/)).toBeVisible();
  await expect(page.getByRole("link", { name: "Download" })).toHaveAttribute(
    "href",
    `${api}/layer/snapshots/11/file?path=huge`,
  );
  expect(reads).not.toContain("snapshots/11/file:huge");
  await page.getByRole("link", { name: "Layer root" }).click();
  await page.getByRole("link", { name: "non-utf8", exact: true }).click();
  await expect(page.getByText(/binary or is not valid UTF-8/)).toBeVisible();
  await expect(page.getByRole("textbox")).toHaveCount(0);
  await page.getByRole("link", { name: "Layer root" }).click();
  await page.getByRole("link", { name: "symbol", exact: true }).click();
  await expect(page.getByText(symlinkTarget)).toBeVisible();
  await expect(page.getByRole("link", { name: symlinkTarget })).toHaveCount(0);
  await expect(page.locator("img[data-layer-mark]")).toHaveCount(0);
  expect(reads).not.toContain("snapshots/11/file:symbol");
});

test("preserves literal numeric, boolean, hash and percent paths in direct layer and diff links", async ({
  page,
}) => {
  const reads = await mockLayer(page);
  await page.goto(`${layer}?snapshot=11`);
  for (const path of paths) {
    await page.getByRole("link", { name: path, exact: true }).click();
    await expect(
      page.getByRole("textbox", { name: path, exact: true }),
    ).toContainText("File content");
    await page.reload();
    await expect(
      page.getByRole("textbox", { name: path, exact: true }),
    ).toContainText("File content");
    await page.goto(comparison(path));
    await expect(
      page.getByRole("textbox", { name: `Diff for ${path}`, exact: true }),
    ).toContainText(`+++ b/${path}`);
    expect(reads).toContain(`snapshots/11/file:${path}`);
    expect(reads).toContain(`diff:${path}`);
    await page.goto(`${layer}?snapshot=11`);
  }
});

test("loads only the selected diff and reports permission changes, binary files, unchanged files and limits", async ({
  page,
}) => {
  const reads = await mockLayer(page);
  await page.goto(comparison());
  await expect(
    page.getByText("Showing the first 10,000 changed paths."),
  ).toBeVisible();
  const rows = page
    .getByRole("table", { name: "Changed paths" })
    .getByRole("row");
  expect(await rows.count()).toBeLessThan(100);
  expect(reads.filter((read) => read.startsWith("diff"))).toEqual(["diff"]);
  await page.getByRole("link", { name: filename, exact: true }).click();
  const editor = page.getByRole("textbox", { name: `Diff for ${filename}` });
  await expect(editor).toHaveAttribute("aria-readonly", "true");
  await expect(editor).toContainText(`Diff content ${sample}`);
  await expect(page.locator("img[data-layer-mark]")).toHaveCount(0);
  expect(reads.filter((read) => read.startsWith("diff:"))).toEqual([
    `diff:${filename}`,
  ]);

  for (const [path, message] of [
    ["permissions", "Only file permissions changed."],
    ["binary", "Binary file changed. No text diff is available."],
    ["unchanged", "This file is unchanged."],
    ["rejected", `Storage status ${sample}`],
    ["large", "Syntax highlighting is off for diffs larger than 2 MiB."],
  ] as const) {
    await page.goto(comparison(path));
    await expect(
      page.getByText(message, { exact: path !== "rejected" }),
    ).toBeVisible();
    if (path === "rejected")
      await expect(page.locator("img[data-layer-mark]")).toHaveCount(0);
    if (path === "large")
      await expect(
        page.getByRole("textbox", { name: "Diff for large" }),
      ).toContainText("A change in a long unified diff.");
  }
  await expect(page.locator("img[data-layer-mark]")).toHaveCount(0);
});

for (const [role, selector] of [
  ["layer", commit],
  ["layer", "a".repeat(32)],
  ["bitbake", "2"],
] as const) {
  test(`${role} package sources are read-only (${selector.length}-character revision)`, async ({
    page,
  }) => {
    const reads = await mockLayer(page, role, selector);
    const forbidden: string[] = [];
    page.on("request", (request) => {
      const path = new URL(request.url()).pathname;
      if (
        path.startsWith(api) &&
        (request.method() !== "GET" ||
          /\/(?:results|services)(?:\/|$)/.test(path))
      ) {
        forbidden.push(path);
      }
    });
    await page.goto(`/package/show/${project.name}/${pkg.name}`);
    if (role === "layer")
      await expect(
        page.getByRole("code").filter({ hasText: selector }),
      ).toBeVisible();
    await expect(page.getByRole("link", { name: "Add File" })).toHaveCount(0);
    await expect(
      page.getByRole("button", { name: /delete|rebuild/iu }),
    ).toHaveCount(0);
    await page.getByRole("link", { name: sourceFile }).click();
    await expect(
      page.getByRole("textbox", { name: sourceFile }),
    ).toHaveAttribute("aria-readonly", "true");
    await expect(page.getByRole("textbox", { name: sourceFile })).toContainText(
      `Package content ${sample}`,
    );
    await expect(page.getByRole("button", { name: "Edit" })).toHaveCount(0);
    expect(reads).toContain(`/files/${sourceFile}:${selector}`);
    expect(forbidden).toEqual([]);
  });
}

for (const visual of visualCases) {
  test.describe(visual.name, () => {
    test.use(visual.options);
    test("layer file, snapshot and diff views", async ({ page }, info) => {
      await pinTheme(page, visual.theme);
      await mockLayer(page);
      await page.goto(
        `${layer}?${new URLSearchParams({ snapshot: "11", path: `recipes/${filename}` })}`,
      );
      await expect(
        page.getByRole("textbox", { name: `recipes/${filename}` }),
      ).toBeVisible();
      await auditVisual(page, info, visual, "layer-file");
      await page.goto(`${layer}/snapshots`);
      await expect(
        page.getByRole("link", { name: "Snapshot 12" }),
      ).toBeVisible();
      await auditVisual(page, info, visual, "layer-snapshots");
      await page.goto(comparison(filename));
      await expect(
        page.getByRole("textbox", { name: `Diff for ${filename}` }),
      ).toBeVisible();
      await auditVisual(page, info, visual, "layer-diff", { fullPage: false });
    });
  });
}
