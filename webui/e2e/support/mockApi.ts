import { AxeBuilder } from "@axe-core/playwright";
import { test as base, expect, type Page, type Route } from "@playwright/test";
import { authenticated } from "../../src/test/fixtures";
import {
  project,
  projects,
  pkg,
  packages,
  revisions,
  files,
  matrix,
  summary,
  log,
  meta,
} from "../../src/test/fixtures/p1";
export { expect };

export async function mockProjects(page: Page) {
  const documents = new Map<string, string>();
  await page.route("**/ui-api/v1/projects/**", handle);
  await page.route((url) => url.pathname === "/ui-api/v1/projects", handle);
  async function handle(route: Route) {
    const request = route.request();
    const { pathname, searchParams } = new URL(request.url());
    const parts = pathname.split("/").slice(4);
    const resource = parts.at(-1);
    if (!parts.length) {
      const q = searchParams.get("q")?.toLowerCase() ?? "";
      return route.fulfill({
        json: {
          ...projects,
          items: projects.items.filter((item) =>
            item.name.toLowerCase().includes(q),
          ),
        },
      });
    }
    if (parts.length === 1) return route.fulfill({ json: project });
    if (parts.length === 3 && parts[1] === "packages")
      return route.fulfill({ json: pkg });
    switch (resource) {
      case "packages":
        return route.fulfill({ json: packages });
      case "files": {
        const rev = searchParams.get("rev");
        return route.fulfill({
          json: rev && rev !== "latest" ? { ...files, rev } : files,
        });
      }
      case "revisions":
        return route.fulfill({ json: revisions });
      case "events":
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
export const test = base.extend({
  page: async ({ page }, use) => {
    await page.addInitScript(() => {
      window.cspViolations = [];
      document.addEventListener("securitypolicyviolation", (e) =>
        window.cspViolations.push(`${e.effectiveDirective}: ${e.blockedURI}`),
      );
    });
    await page.route("/ui-api/v1/session", (route) =>
      route.fulfill({ json: authenticated }),
    );
    await mockProjects(page);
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
