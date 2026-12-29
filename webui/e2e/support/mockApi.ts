import { AxeBuilder } from "@axe-core/playwright";
import { test as base, expect, type Page, type Route } from "@playwright/test";
import type { Schema } from "../../src/api/client";
import { authenticated } from "../../src/test/fixtures";
import {
  project,
  pkg,
  packageList,
  revisions,
  idleServices,
  files,
  matrix,
  summary,
  log,
  meta,
} from "../../src/test/fixtures/p1";
import { mockArchitectures, mockWrites } from "./mockWrites";
export { expect };

export const defaultSccPolicy = {
  mode: "legacy",
  max_waves: 2,
  on_limit: "held",
  equivalence: "meta",
  scope: "internal",
  internal_edges: [],
  downstream_edges: [],
  required_local_producers: [],
} satisfies Schema["EffectiveSccPolicy"];

export async function mockProjects(page: Page, writes = mockWrites()) {
  const documents = new Map<string, string>();
  await page.route("**/ui-api/v1/projects/**", handle);
  await page.route((url) => url.pathname === "/ui-api/v1/projects", handle);
  async function handle(route: Route) {
    const request = route.request();
    const { pathname, searchParams } = new URL(request.url());
    const parts = pathname.split("/").slice(4).map(decodeURIComponent);
    const resource = parts.at(-1);
    const handled = writes.handle(route, parts, searchParams);
    if (handled) return handled;
    if (parts.length === 1) return route.fulfill({ json: project });
    if (parts.length === 3 && parts[1] === "packages")
      return route.fulfill({ json: pkg });
    switch (resource) {
      case "flags":
        return route.fulfill({
          json: { flags: [] },
          headers: { ETag: project.meta_etag },
        });
      case "packages":
        return route.fulfill({ json: packageList(searchParams) });
      case "yocto":
        return route.fulfill({ json: { role: null } });
      case "scmsync":
        if (request.method() !== "GET") return route.fulfill({ status: 405 });
        return route.fulfill({
          json: { source: null, can_edit: false, can_sync: false },
        });
      case "scc-policy":
        if (request.method() !== "GET") return route.fulfill({ status: 405 });
        return route.fulfill({
          json: {
            revision: 0,
            effective_revision: 0,
            explicit: {},
            effective: defaultSccPolicy,
          },
          headers: { ETag: '"scc-policy-1-0"' },
        });
      case "files": {
        const rev = searchParams.get("rev");
        return route.fulfill({
          json: rev && rev !== "latest" ? { ...files, rev } : files,
        });
      }
      case "revisions":
        return route.fulfill({ json: revisions });
      case "services":
        return route.fulfill({ json: idleServices });
      case "events":
        if (parts.at(-2) === "services") return route.fulfill({ status: 204 });
        return route.fulfill({
          contentType: "text/event-stream",
          body: ": connected\n\n",
        });
      case "log":
        return route.fulfill({ json: log });
      case "results":
        return route.fulfill({
          json:
            searchParams.get("view") === "summary"
              ? summary
              : searchParams.has("package")
                ? { ...matrix, rows: matrix.rows.slice(0, 1) }
                : matrix,
        });
      case "meta":
      case "prjconf": {
        if (request.method() === "PUT")
          documents.set(pathname, request.postDataJSON().content);
        const content =
          documents.get(pathname) ??
          (resource === "prjconf"
            ? "Macros:"
            : parts.includes("packages")
              ? '<package name="hello"/>'
              : meta.content);
        return route.fulfill({
          json: { content },
          headers: { ETag: documents.has(pathname) ? '"v2"' : '"v1"' },
        });
      }
      default:
        return route.fulfill({ status: 404 });
    }
  }
}
export const test = base.extend<{ writes: ReturnType<typeof mockWrites> }>({
  writes: async ({ context }, use) => {
    await context.route("/ui-api/v1/architectures", mockArchitectures);
    await use(mockWrites());
  },
  page: async ({ page, writes }, use) => {
    await page.addInitScript(() => {
      window.cspViolations = [];
      document.addEventListener("securitypolicyviolation", (e) =>
        window.cspViolations.push(`${e.effectiveDirective}: ${e.blockedURI}`),
      );
    });
    await page.route("/ui-api/v1/session", (route) =>
      route.fulfill({ json: authenticated }),
    );
    await mockProjects(page, writes);
    await use(page);
    if (!page.isClosed())
      expect(await page.evaluate(() => window.cspViolations)).toEqual([]);
  },
});
export async function checkA11y(page: Page) {
  const { violations } = await new AxeBuilder({ page }).analyze();
  expect(
    violations
      .filter((v) => v.impact === "serious" || v.impact === "critical")
      .map((v) => [v.id, v.nodes.map((n) => n.target)]),
  ).toEqual([]);
}
