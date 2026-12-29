import { projects } from "../src/test/fixtures/p1";
import { checkA11y, expect, test } from "./support/mockApi";

const endpoint = "/ui-api/v1/search";

for (const { width, mobile } of [
  { width: 1280, mobile: false },
  { width: 390, mobile: true },
]) {
  test(`opens global Search from the ${mobile ? "mobile menu" : "desktop top bar"}`, async ({
    page,
  }) => {
    await page.setViewportSize({ width, height: 840 });
    await page.route("/ui-api/v1/projects", (route) =>
      route.fulfill({ json: projects }),
    );
    await page.goto("/");

    const site = page.getByRole("navigation", { name: "Site", exact: true });
    const search = site.getByRole("link", { name: "Search", exact: true });
    if (mobile) {
      await expect(search).toBeHidden();
      await page
        .getByRole("button", { name: "Menu", exact: true })
        .press("Enter");
    }
    await expect(search).toBeVisible();
    await search.press("Enter");
    await expect(page).toHaveURL("/search");
    await expect(
      page.getByRole("heading", { name: "Search", exact: true }),
    ).toBeVisible();
    await expect(page.getByRole("searchbox", { name: "Name" })).toBeVisible();
    await checkA11y(page);
  });
}

test("restores pagination through history and resets it after query and category changes", async ({
  page,
}) => {
  const requests: Record<string, string>[] = [];
  await page.route(
    (url) => url.pathname === endpoint,
    (route) => {
      const params = new URL(route.request().url()).searchParams;
      requests.push(Object.fromEntries(params));
      const offset = Number(params.get("offset"));
      const limit = Number(params.get("limit"));
      const query = params.get("q");
      const project = params.get("kind") === "package" ? "Factory" : null;
      const total = 51;
      const items = Array.from(
        { length: Math.max(0, Math.min(limit, total - offset)) },
        (_, index) => ({ name: `${query}-${offset + index + 1}`, project }),
      );
      return route.fulfill({ json: { items, total } });
    },
  );

  await page.goto("/search?q=widget");
  const input = page.getByRole("searchbox", { name: "Name" });
  const first = page.getByRole("link", { name: "widget-1", exact: true });
  const second = page.getByRole("link", { name: "widget-51", exact: true });
  await expect(first).toBeVisible();
  const categories = page.getByRole("navigation", {
    name: "Search categories",
  });
  const projectCategory = categories.getByRole("link", { name: "Projects" });
  const packageCategory = categories.getByRole("link", { name: "Packages" });
  await expect(projectCategory).toHaveAttribute("aria-current", "page");
  await expect(packageCategory).not.toHaveAttribute("aria-current", "page");
  await page.getByRole("button", { name: "Next", exact: true }).click();
  await expect(second).toBeVisible();
  await page.goBack();
  await expect(first).toBeVisible();
  await page.goForward();
  await expect(second).toBeVisible();
  const previous = page.getByRole("button", { name: "Previous", exact: true });
  await expect(previous).toBeVisible();

  await input.fill("  tools  ");
  await input.press("Enter");
  const firstTool = page.getByRole("link", { name: "tools-1", exact: true });
  await expect(firstTool).toBeVisible();
  await expect(input).toHaveValue("tools");
  await expect(previous).toBeDisabled();

  await page.getByRole("button", { name: "Next", exact: true }).click();
  await expect(
    page.getByRole("link", { name: "tools-51", exact: true }),
  ).toBeVisible();
  await packageCategory.click();
  await expect(firstTool).toHaveAttribute(
    "href",
    "/package/show/Factory/tools-1",
  );
  await expect(input).toHaveValue("tools");
  await expect(previous).toBeDisabled();
  await expect(packageCategory).toHaveAttribute("aria-current", "page");
  await expect(projectCategory).not.toHaveAttribute("aria-current", "page");
  const pager = page.getByRole("navigation", {
    name: "Search results pagination",
  });
  await pager.getByRole("button", { name: "Next", exact: true }).click();
  await expect(pager.getByRole("status")).toHaveText("51–51 of 51");
  await pager.getByLabel("Per page").selectOption("25");
  await expect(pager.getByRole("status")).toHaveText("1–25 of 51");
  await expect(firstTool).toBeVisible();
  expect(new URL(page.url()).searchParams.has("page")).toBe(false);
  expect(new URL(page.url()).searchParams.has("pageSize")).toBe(false);
  expect(requests.filter(({ limit }) => limit === "25")).toEqual([
    { q: "tools", kind: "package", limit: "25", offset: "0" },
  ]);
  expect(requests).toEqual(
    expect.arrayContaining([
      { q: "widget", kind: "project", limit: "50", offset: "0" },
      { q: "widget", kind: "project", limit: "50", offset: "50" },
      { q: "tools", kind: "project", limit: "50", offset: "0" },
      { q: "tools", kind: "project", limit: "50", offset: "50" },
      { q: "tools", kind: "package", limit: "50", offset: "0" },
    ]),
  );
});

test("links same-name packages to their own projects", async ({ page }) => {
  await page.route(
    (url) => url.pathname === endpoint,
    (route) =>
      route.fulfill({
        json: {
          items: [
            { name: "widgets", project: "Factory" },
            { name: "widgets", project: "home:alice" },
          ],
          total: 2,
        },
      }),
  );

  await page.goto("/search?q=widgets&kind=package");
  const main = page.getByRole("main");
  const packages = main.getByRole("link", { name: "widgets", exact: true });
  const homePackage = /\/package\/show\/home(?::|%3A)alice\/widgets$/;
  await expect(packages).toHaveCount(2);
  await expect(packages.nth(0)).toHaveAttribute(
    "href",
    "/package/show/Factory/widgets",
  );
  await expect(packages.nth(1)).toHaveAttribute("href", homePackage);
  await expect(main.getByText("Factory", { exact: true })).toBeVisible();
  await expect(main.getByText("home:alice", { exact: true })).toBeVisible();
  await packages.nth(1).click();
  await expect(page).toHaveURL(homePackage);
});
