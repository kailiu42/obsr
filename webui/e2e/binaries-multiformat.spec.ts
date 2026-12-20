import { readFile } from "node:fs/promises";
import type { Page, Route } from "@playwright/test";
import type { Schema } from "../src/api/client";
import { expect, test } from "./support/mockApi";

const overview = "/package/show/Factory/hello";
const api = "/ui-api/v1/projects/Factory/packages/hello/repositories";
const debian = "standard/x86_64";
const arm = "standard/aarch64";
const arch = "testing/x86_64";

// Keep the filenames and bytes aligned with obsr-api's build_artifacts fixtures.
function file(filename: string, bytes: string, mtime: number) {
  const body = Buffer.from(bytes, "latin1");
  return { metadata: { filename, size: body.length, mtime }, body };
}

type Artifact = { metadata: Schema["BuildBinary"]; body: Buffer };
const deb = file("app_1-1_amd64.deb", "deb\x00payload", 1700000000);
const debug = file("app-dbgsym_1-1_amd64.ddeb", "private", 1700000100);
const source = file("app_1.orig.tar.xz", "upstream source", 1700000200);
const debFiles = [
  deb,
  debug,
  source,
  file("app_1-1.dsc", "debian source metadata", 1700000300),
  file("app_1-1_amd64.changes", "debian changes", 1700000400),
  file("app_1-1.debian.tar.zst", "debian delta", 1700000500),
];
const armFiles = [file(source.metadata.filename, "arm source", 1700100000)];
const archFiles = [
  file("app-1-1-x86_64.pkg.tar.zst", "zstd\x28", 1700200000),
  file("app-1-1-x86_64.pkg.tar.zst.sig", "signature\xff", 1700200100),
] as const;

test.use({ locale: "en-US", timezoneId: "UTC" });

function listPath(target: string) {
  return `${api}/${target}/binaries`;
}

async function serve(page: Page, target: string, files: readonly Artifact[]) {
  const path = listPath(target);
  const json: Schema["BuildBinary"][] = files.map((item) => item.metadata);
  await page.route(path, (route) => route.fulfill({ json }));
  for (const { metadata, body } of files) {
    await page.route(`${path}/${metadata.filename}`, (route) =>
      route.fulfill({ body, contentType: "application/octet-stream" }),
    );
  }
}

async function openTarget(page: Page, target: string) {
  await page
    .getByRole("link", {
      name: `Binaries: ${target.replace("/", " ")}`,
      exact: true,
    })
    .click();
  await expect(page).toHaveURL(`/package/binaries/Factory/hello/${target}`);
}

async function returnToOverview(page: Page) {
  await page
    .getByRole("navigation", { name: "Package", exact: true })
    .getByRole("link", { name: "Overview" })
    .click();
}

function artifactRow(page: Page, filename: string) {
  return page
    .getByRole("table", { name: "Build artifacts" })
    .getByRole("row")
    .filter({
      has: page.getByRole("rowheader", { name: filename, exact: true }),
    });
}

async function checkFiles(page: Page, files: readonly Artifact[]) {
  const table = page.getByRole("table", { name: "Build artifacts" });
  await expect(table.getByRole("rowheader")).toHaveCount(files.length);
  await expect(table.getByRole("button")).toHaveCount(files.length);
  for (const {
    metadata: { filename, size, mtime },
    body,
  } of files) {
    const row = artifactRow(page, filename);
    await expect(row).toBeVisible();
    await expect(row.getByRole("rowheader")).toHaveText(filename);
    const date = new Date(mtime * 1000);
    const modified = date.toLocaleString("en-US", {
      dateStyle: "medium",
      timeStyle: "short",
      timeZone: "UTC",
    });
    await expect(row.getByRole("cell")).toHaveText([
      String(size),
      modified,
      "Download",
    ]);
    await expect(row.locator("time")).toHaveAttribute(
      "datetime",
      date.toISOString(),
    );
    const [download] = await Promise.all([
      page.waitForEvent("download"),
      row
        .getByRole("button", { name: `Download ${filename}`, exact: true })
        .click(),
    ]);
    expect(download.suggestedFilename()).toBe(filename);
    expect(await readFile(await download.path())).toEqual(body);
  }
  await expect(table).not.toContainText(/verified|signed package/i);
}

test("saves Debian files and the Arch package and signature separately across targets", async ({
  page,
}) => {
  await serve(page, arch, archFiles);
  await serve(page, debian, debFiles);
  await serve(page, arm, armFiles);
  await page.goto(overview);
  await openTarget(page, arch);
  await checkFiles(page, archFiles);
  await returnToOverview(page);
  await openTarget(page, debian);
  await checkFiles(page, debFiles);
  await returnToOverview(page);
  await openTarget(page, arm);
  await checkFiles(page, armFiles);
});

test("a late Debian list cannot replace the current architecture's source archive", async ({
  page,
}) => {
  let release!: () => void;
  const blocked = new Promise<void>((resolve) => {
    release = resolve;
  });
  const path = listPath(debian);
  await page.route(path, async (route) => {
    await blocked;
    await route.fulfill({ json: debFiles.map((item) => item.metadata) });
  });
  await serve(page, arm, armFiles);
  await page.goto(overview);
  const pending = page.waitForRequest(path);
  await openTarget(page, debian);
  await pending;
  await page.goBack();
  await openTarget(page, arm);
  await expect(
    page.getByRole("rowheader", { name: source.metadata.filename }),
  ).toBeVisible();
  const late = page.waitForResponse(path);
  release();
  expect(await (await late).finished()).toBeNull();
  await checkFiles(page, armFiles);
});

function problem(route: Route, status: number, code: string, title: string) {
  return route.fulfill({
    status,
    contentType: "application/problem+json",
    json: { type: "about:blank", status, code, title },
  });
}

test("uses only visible files and clears downloads when the project becomes hidden", async ({
  page,
}) => {
  const requests: string[] = [];
  page.on("request", (request) => {
    const path = new URL(request.url()).pathname;
    if (path.includes("/binaries/") && path.startsWith("/ui-api/"))
      requests.push(path);
  });
  await serve(page, debian, [deb]);
  await serve(page, arch, archFiles);
  await page.route(listPath(arm), (route) =>
    problem(route, 404, "unknown_project", "Unknown project"),
  );
  await page.goto(overview);
  await openTarget(page, debian);
  await checkFiles(page, [deb]);
  await returnToOverview(page);
  await openTarget(page, arch);
  await checkFiles(page, archFiles);
  await returnToOverview(page);
  await openTarget(page, arm);
  await expect(
    page.getByRole("heading", { name: "Page Not Found" }),
  ).toBeVisible();
  await expect(
    page.getByRole("table", { name: "Build artifacts" }),
  ).toHaveCount(0);
  await expect(page.getByRole("button", { name: /^Download/ })).toHaveCount(0);
  expect(requests).toEqual([
    `${listPath(debian)}/${deb.metadata.filename}`,
    ...archFiles.map(
      ({ metadata }) => `${listPath(arch)}/${metadata.filename}`,
    ),
  ]);
});

test("revoked downloads report the affected file instead of saving a problem response", async ({
  page,
}) => {
  await serve(page, debian, debFiles);
  const downloads: string[] = [];
  page.on("download", (download) =>
    downloads.push(download.suggestedFilename()),
  );
  await page.goto(overview);
  await openTarget(page, debian);
  await expect(page.getByRole("rowheader")).toHaveCount(debFiles.length);
  for (const [artifact, status, code, title, message] of [
    [
      deb,
      403,
      "download_binary_no_permission",
      "Permission denied",
      "You do not have permission to download",
    ],
    [debug, 404, "not_found", "Not found", "This file is no longer available"],
    [source, 404, "not_found", "Not found", "This file is no longer available"],
  ] as const) {
    const { filename } = artifact.metadata;
    const path = `${listPath(debian)}/${filename}`;
    await page.route(path, (route) => problem(route, status, code, title));
    const response = page.waitForResponse(path);
    const row = artifactRow(page, filename);
    await row
      .getByRole("button", { name: `Download ${filename}`, exact: true })
      .click();
    expect((await response).status()).toBe(status);
    await expect(row.getByRole("status")).toContainText(
      `${filename}: Could not download. ${message}`,
    );
    await expect(
      page.getByText(/download (complete|successful)|successfully downloaded/i),
    ).toHaveCount(0);
  }
  expect(downloads).toEqual([]);
});

test("a failed signature request stays with the signature and can be retried", async ({
  page,
}) => {
  await serve(page, arch, archFiles);
  const [pkg, signature] = archFiles;
  const { filename } = signature.metadata;
  const path = `${listPath(arch)}/${filename}`;
  let release!: () => void;
  const blocked = new Promise<void>((resolve) => {
    release = resolve;
  });
  let fail = true;
  await page.route(path, async (route) => {
    await blocked;
    if (fail) {
      await route.fulfill({ status: 503, body: "Service unavailable" });
    } else {
      await route.fulfill({
        body: signature.body,
        contentType: "application/octet-stream",
      });
    }
  });
  const downloads: string[] = [];
  page.on("download", (download) =>
    downloads.push(download.suggestedFilename()),
  );

  await page.goto(overview);
  await openTarget(page, arch);
  const row = artifactRow(page, filename);
  const button = row.getByRole("button", {
    name: `Download ${filename}`,
    exact: true,
  });
  try {
    await button.press("Enter");
    await expect(row.getByRole("status")).toContainText("Downloading");
    await expect(button).toBeFocused();
    await expect(button).toBeDisabled();
    await expect(
      artifactRow(page, pkg.metadata.filename).getByRole("button"),
    ).toBeEnabled();
  } finally {
    release();
  }
  await expect(row.getByRole("status")).toContainText(
    "The service is temporarily unavailable. Try again later.",
  );
  expect(downloads).toEqual([]);

  fail = false;
  const [download] = await Promise.all([
    page.waitForEvent("download"),
    button.press("Enter"),
  ]);
  expect(download.suggestedFilename()).toBe(filename);
  expect(await readFile(await download.path())).toEqual(signature.body);
  await expect(row.getByRole("status")).toBeEmpty();
});
