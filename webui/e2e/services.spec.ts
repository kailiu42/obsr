import type { Route } from "@playwright/test";
import type { Schema } from "../src/api/client";
import { files, matrix, pkg, revisions } from "../src/test/fixtures/p1";
import { checkA11y, expect, test } from "./support/mockApi";

const overview = "/package/show/Factory/hello";
const history = "/package/revisions/Factory/hello";
const projectApi = "/ui-api/v1/projects/Factory";
const packageApi = `${projectApi}/packages/hello`;
const services = `${packageApi}/services`;

const idle: Schema["SourceServiceStatus"] = {
  revision: 2,
  runId: null,
  mark: null,
  state: "idle",
  steps: [],
  error: null,
  canRun: true,
  canMerge: false,
};
const queued: Schema["SourceServiceStatus"] = {
  ...idle,
  runId: 7,
  mark: "1".repeat(32),
  state: "queued",
  steps: [
    { name: "verify_file", mode: null },
    { name: "set_version", mode: "serveronly" },
  ],
};
const succeeded: Schema["SourceServiceStatus"] = {
  ...queued,
  state: "succeeded",
  canMerge: true,
};

function gate() {
  let open!: () => void;
  const ready = new Promise<void>((resolve) => {
    open = resolve;
  });
  return { open, ready };
}

function event(route: Route, name: "reset" | "invalidate") {
  return route.fulfill({
    contentType: "text/event-stream",
    body: `event: ${name}\ndata: {}\n\n`,
  });
}

function problem(route: Route, status: number, code: string) {
  return route.fulfill({
    status,
    contentType: "application/problem+json",
    json: { type: "about:blank", status, code, title: code },
  });
}

test("runs services live and merges the observed result into a new source revision", async ({
  page,
}, testInfo) => {
  let status = idle;
  let current = pkg.current;
  const runRevision = {
    ...pkg.current,
    rev: 3,
    comment: "Run source services",
  };
  const mergeRevision = {
    ...pkg.current,
    rev: 4,
    comment: "Merge service results",
  };
  const generated = {
    name: "hello.tar.gz",
    size: 512,
    mtime: mergeRevision.time,
    md5: "4".repeat(32),
  };
  await page.route(services, (route) => route.fulfill({ json: status }));
  await page.route(`${services}/runs`, (route) => {
    current = runRevision;
    status = { ...queued, revision: current.rev };
    return route.fulfill({ status: 202 });
  });
  await page.route(`${services}/merge`, (route) => {
    current = mergeRevision;
    status = { ...idle, revision: current.rev };
    return route.fulfill({ json: { revision: current.rev } });
  });
  await page.route(packageApi, (route) =>
    route.fulfill({ json: { ...pkg, current } }),
  );
  await page.route(
    (url) =>
      url.pathname === `${packageApi}/files` &&
      url.searchParams.get("rev") === "latest",
    (route) =>
      route.fulfill({
        json: {
          ...files,
          rev: String(current.rev),
          files:
            current === mergeRevision
              ? [...files.files, generated]
              : files.files,
        },
      }),
  );
  await page.route(
    (url) => url.pathname === `${packageApi}/revisions`,
    (route) =>
      route.fulfill({
        json: {
          ...revisions,
          items: [
            ...[mergeRevision, runRevision].filter(
              ({ rev }) => rev <= current.rev,
            ),
            ...revisions.items,
          ],
        },
      }),
  );
  await page.route(
    (url) =>
      url.pathname === `${projectApi}/results` &&
      url.searchParams.get("package") === "hello",
    (route) =>
      route.fulfill({
        json: {
          cursor: current === mergeRevision ? "snapshot-2" : matrix.cursor,
          targets: matrix.targets.slice(0, 1),
          rows: [
            {
              package: "hello",
              details: {},
              codes: [current === mergeRevision ? "scheduled" : "building"],
            },
          ],
        },
      }),
  );

  const startRunning = gate();
  const finishRun = gate();
  let connections = 0;
  await page.route(`${services}/events`, async (route) => {
    // Each finite stream closes at EOF. Release changes only after the
    // preceding state is visible so none can be skipped on a fast browser.
    switch (++connections) {
      case 1:
        return event(route, "reset");
      case 2:
        await startRunning.ready;
        status = { ...status, state: "running" };
        return event(route, "invalidate");
      case 3:
        await finishRun.ready;
        status = { ...succeeded, revision: runRevision.rev };
        return event(route, "reset");
      default:
        return route.fulfill({
          contentType: "text/event-stream",
          body: ": connected\n\n",
        });
    }
  });

  let documents = 0;
  page.on("request", (request) => {
    if (request.resourceType() === "document") documents++;
  });
  await page.goto(history);
  const revision2 = page.getByRole("link", { name: "Revision 2", exact: true });
  const revision4 = page.getByRole("link", { name: "Revision 4", exact: true });
  await expect(revision2).toBeVisible();
  await expect(revision4).toHaveCount(0);
  const tabs = page.getByRole("navigation", { name: "Package", exact: true });
  await tabs.getByRole("link", { name: "Overview" }).click();

  const heading = page.getByRole("heading", { name: "Source Services" });
  const run = page.getByRole("button", { name: "Run Services" });
  const merge = page.getByRole("button", { name: "Merge Results" });
  await expect(heading).toBeVisible();
  await expect(page.getByText("Idle", { exact: true })).toBeVisible();
  await expect(
    page.getByRole("table", { name: "Source files at revision 2" }),
  ).toBeVisible();
  await expect(
    page.getByRole("link", {
      name: "building: hello standard x86_64 build log",
    }),
  ).toBeVisible();

  const runRequest = page.waitForRequest(`${services}/runs`);
  await run.click();
  const runPost = await runRequest;
  expect(runPost.method()).toBe("POST");
  expect(runPost.postData()).toBeNull();
  await expect(page.getByText("Queued", { exact: true })).toBeVisible();
  startRunning.open();
  await expect(page.getByText("Running", { exact: true })).toBeVisible();
  finishRun.open();
  await expect(page.getByText("Succeeded", { exact: true })).toBeVisible();
  await expect(page.getByText(/results have not been merged/i)).toBeVisible();
  await expect(merge).toBeEnabled();
  await expect(
    page.getByRole("table", { name: "Source files at revision 3" }),
  ).toBeVisible();
  await expect(
    page.getByRole("listitem").filter({ hasText: /verify_file|set_version/ }),
  ).toHaveText(["verify_file (Default)", "set_version (serveronly)"]);
  await checkA11y(page);
  await testInfo.attach("source-services-succeeded", {
    body: await page.screenshot({ fullPage: true }),
    contentType: "image/png",
  });

  const mergeRequest = page.waitForRequest(`${services}/merge`);
  await merge.click();
  const mergePost = await mergeRequest;
  expect(mergePost.method()).toBe("POST");
  expect(mergePost.postDataJSON()).toEqual({
    expectedRev: runRevision.rev,
    expectedMark: succeeded.mark,
  });
  await expect(
    page.getByText(/Merged results into source revision 4/),
  ).toBeVisible();
  await expect(page.getByText(/Current revision:\s*4/)).toBeVisible();
  const mergedFiles = page.getByRole("table", {
    name: "Source files at revision 4",
  });
  await expect(
    mergedFiles.getByRole("link", { name: generated.name }),
  ).toBeVisible();
  await expect(
    page.getByRole("link", {
      name: "scheduled: hello standard x86_64 build log",
    }),
  ).toBeVisible();

  await tabs.getByRole("link", { name: "Revisions" }).click();
  await expect(revision4).toBeVisible();
  await revision2.click();
  await expect(page.getByText(/Showing revision 2/)).toBeVisible();
  await expect(page.getByRole("link", { name: generated.name })).toHaveCount(0);
  await expect(heading).toHaveCount(0);
  await expect(run).toHaveCount(0);
  await expect(merge).toHaveCount(0);
  await expect(page.getByRole("link", { name: "Add File" })).toHaveCount(0);
  expect(documents).toBe(1);
});

test("refreshes after a stale merge without replaying the write", async ({
  page,
}) => {
  let status = succeeded;
  const writes: unknown[] = [];
  await page.route(services, (route) => route.fulfill({ json: status }));
  await page.route(`${services}/merge`, (route) => {
    writes.push(route.request().postDataJSON());
    status = {
      ...queued,
      runId: 8,
      mark: "5".repeat(32),
      state: "failed",
      error: "invalid source service input",
    };
    return problem(route, 409, "source_service_stale");
  });

  await page.goto(overview);
  await expect(page.getByText("Succeeded", { exact: true })).toBeVisible();
  const merge = page.getByRole("button", { name: "Merge Results" });
  await merge.click();
  await expect(
    page.getByText(/The source revision or service inputs changed/),
  ).toBeVisible();
  await expect(page.getByText("Failed", { exact: true })).toBeVisible();
  await expect(merge).toHaveCount(0);
  expect(writes).toEqual([
    { expectedRev: succeeded.revision, expectedMark: succeeded.mark },
  ]);
});

test("blocks both writes until the accepted merge revision is visible", async ({
  page,
}) => {
  const finishMerge = gate();
  let status = succeeded;
  await page.route(services, (route) => route.fulfill({ json: status }));
  await page.route(`${services}/merge`, async (route) => {
    await finishMerge.ready;
    return route.fulfill({ json: { revision: 3 } });
  });

  await page.goto(overview);
  const run = page.getByRole("button", { name: "Run Services" });
  const merge = page.getByRole("button", { name: "Merge Results" });
  const refresh = page.getByRole("button", { name: "Refresh Status" });
  const priorRun = page.getByText("Succeeded", { exact: true });
  try {
    await expect(priorRun).toBeVisible();
    await merge.click();
    await expect(run).toBeDisabled();
    await expect(merge).toBeDisabled();
    await expect(refresh).toBeDisabled();
  } finally {
    finishMerge.open();
  }

  await expect(
    page.getByText(/Merged results into source revision 3/),
  ).toBeVisible();
  await expect(refresh).toBeEnabled();
  await expect(priorRun).toHaveCount(0);
  await expect(run).toBeDisabled();
  await expect(merge).toBeDisabled();

  status = { ...idle, revision: 3 };
  await refresh.click();
  await expect(page.getByText("Idle", { exact: true })).toBeVisible();
  await expect(run).toBeEnabled();
  await expect(merge).toHaveCount(0);
});

test("hides previous service status and actions when a reconnect is denied", async ({
  page,
}) => {
  const revoke = gate();
  let connected = false;
  let revoked = false;
  await page.route(services, (route) =>
    revoked
      ? problem(route, 403, "permission_denied")
      : route.fulfill({ json: succeeded }),
  );
  await page.route(`${services}/events`, async (route) => {
    if (!connected) {
      connected = true;
      return event(route, "reset");
    }
    await revoke.ready;
    revoked = true;
    return problem(route, 403, "permission_denied");
  });

  await page.goto(overview);
  const status = page.getByText("Succeeded", { exact: true });
  const step = page.getByText(/verify_file/);
  const run = page.getByRole("button", { name: "Run Services" });
  const merge = page.getByRole("button", { name: "Merge Results" });
  const refresh = page.getByRole("button", { name: "Refresh Status" });
  await expect(status).toBeVisible();
  await expect(step).toBeVisible();
  await expect(run).toBeVisible();
  await expect(merge).toBeVisible();
  await expect(refresh).toBeVisible();
  revoke.open();
  await expect(
    page.getByText("Source service access is no longer available.", {
      exact: true,
    }),
  ).toBeVisible();
  await expect(status).toHaveCount(0);
  await expect(step).toHaveCount(0);
  await expect(run).toHaveCount(0);
  await expect(merge).toHaveCount(0);
  await expect(refresh).toHaveCount(0);
});
