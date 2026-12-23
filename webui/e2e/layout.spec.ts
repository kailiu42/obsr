import { AxeBuilder } from "@axe-core/playwright";
import { expect, test } from "@playwright/test";
import type { Schema } from "../src/api/client";
import { anonymous, authenticated } from "../src/test/fixtures";
import { admin } from "./support/adminFixtures";
import { mockProjects } from "./support/mockApi";
import { computedColors, pinTheme } from "./support/visual";

declare global {
  interface Window {
    cspViolations: string[];
  }
}

test.beforeEach(async ({ page }) => {
  await mockProjects(page);
  await page.route("/ui-api/v1/session", (route) =>
    route.fulfill({ json: anonymous }),
  );
});

test("shows the desktop sidebar and remembers that it was collapsed after a reload", async ({
  page,
}) => {
  await page.setViewportSize({ width: 1280, height: 800 });
  await page.goto("/");

  const places = page.getByRole("navigation", { name: "Places", exact: true });
  const collapse = page.getByRole("button", { name: "Collapse sidebar" });
  const expand = page.getByRole("button", { name: "Expand sidebar" });
  await expect(places.getByRole("link", { name: "Projects" })).toBeVisible();
  await expect(
    page.getByRole("button", { name: "Places", exact: true }),
  ).toBeHidden();
  await collapse.click();
  await expect(expand).toBeVisible();

  await page.reload();
  await expect(expand).toBeVisible();
  await expand.click();
  await expect(collapse).toBeVisible();
});

test("replaces the sidebar with bottom navigation on a narrow screen", async ({
  page,
}) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto("/");

  await expect(
    page.getByRole("button", { name: "Collapse sidebar" }),
  ).toBeHidden();
  const places = page.getByRole("navigation", { name: "Places", exact: true });
  const projects = places.getByRole("link", { name: "Projects", exact: true });
  await expect(projects).toBeHidden();
  await places.getByRole("button", { name: "Places", exact: true }).click();
  await projects.click();
  await expect(page).toHaveURL("/project");
});

test("shows package breadcrumbs, navigates to the project, and offers only local footer links", async ({
  page,
}) => {
  await page.goto("/package/show/example/widgets");

  const breadcrumb = page.getByRole("navigation", { name: "Breadcrumb" });
  await expect(breadcrumb.getByRole("link", { name: "Home" })).toHaveAttribute(
    "href",
    "/",
  );
  await expect(
    breadcrumb.getByRole("link", { name: "Projects" }),
  ).toHaveAttribute("href", "/project");
  await expect(breadcrumb.locator('[aria-current="page"]')).toHaveText(
    "widgets",
  );
  await breadcrumb.getByRole("link", { name: "example", exact: true }).click();
  await expect(page).toHaveURL("/project/show/example");
  await expect(breadcrumb.locator('[aria-current="page"]')).toHaveText(
    "example",
  );

  const footer = page.getByRole("contentinfo");
  await expect(footer.getByRole("link")).toHaveCount(2);
  await expect(footer.getByRole("link", { name: "Projects" })).toHaveAttribute(
    "href",
    "/project",
  );
  await expect(
    footer.getByRole("link", { name: "Components" }),
  ).toHaveAttribute("href", "/components");
});

test("opens Components from the public footer and expands crates by keyboard on mobile", async ({
  page,
}) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.route("/ui-api/v1/components", (route) =>
    route.fulfill({
      json: {
        components: [
          {
            id: "api",
            name: "obsr-api",
            role: "api",
            status: "running",
            version: "0.1.0",
            git_commit: "fedcba987654",
            crates: [{ name: "obsr-core", version: "0.1.0" }],
            reason: null,
          },
        ],
        errors: [],
      } satisfies Schema["ComponentStatusResponse"],
    }),
  );
  await page.goto("/");
  const footerLink = page.getByRole("contentinfo").getByRole("link", {
    name: "Components",
  });
  const footerColor = await footerLink.evaluate(
    (el) => getComputedStyle(el).color,
  );
  await footerLink.hover();
  await expect(footerLink).not.toHaveCSS("color", footerColor);
  await footerLink.click();
  await expect(page).toHaveURL("/components");
  await expect(page.getByRole("heading", { name: "Components" })).toBeVisible();
  await expect(page.getByText("Page loaded")).toBeVisible();

  const inventory = page.getByRole("region", { name: "Component inventory" });
  expect(
    await inventory.evaluate((el) => el.scrollWidth > el.clientWidth),
  ).toBe(true);
  const summary = inventory.getByLabel("Details for api", { exact: true });
  const crate = inventory.getByText("obsr-core", { exact: true });
  await expect(crate).toBeHidden();
  await summary.press("Enter");
  await expect(summary).toBeFocused();
  await expect(summary).toHaveCSS("outline-style", "solid");
  await expect(crate).toBeVisible();
  await summary.press("Space");
  await expect(crate).toBeHidden();
});

test("keeps account actions on one line and long names inside the viewport", async ({
  page,
}) => {
  let user = authenticated.user;
  await page.route("/ui-api/v1/session", (route) =>
    route.fulfill({ json: { ...authenticated, user } }),
  );
  const header = page.getByRole("banner");
  for (const width of [1280, 320]) {
    if (width === 320) {
      const login = "longusername".repeat(8);
      user = {
        ...user,
        login,
        home_project: `home:${login}`,
        realname: "LongName".repeat(12),
      };
    }
    await page.setViewportSize({ width, height: 800 });
    await page.goto("/");
    const toggle = header.getByRole("button", {
      name: user.login,
      exact: true,
    });
    await expect(toggle).toBeInViewport({ ratio: 1 });
    await toggle.press("Enter");
    const menu = page.getByRole("menu");
    await expect(menu).toBeInViewport({ ratio: 1 });
    const name = menu.getByText(user.realname, { exact: true });
    await expect(name).toBeVisible();
    expect(
      await name.evaluate((el) => {
        const rect = el.getBoundingClientRect();
        return (
          rect.left >= 0 &&
          rect.right <= innerWidth &&
          el.scrollWidth <= el.clientWidth
        );
      }),
    ).toBe(true);
    const home = menu.getByRole("menuitem", { name: "Your Home Project" });
    await expect(home).toBeVisible();
    expect(
      await home.evaluate((el) => {
        const range = document.createRange();
        const text = [...el.childNodes].find(
          (node) => node.textContent?.trim() === "Your Home Project",
        );
        if (!text) return 0;
        range.selectNodeContents(text);
        return range.getClientRects().length;
      }),
    ).toBe(1);
    await page.keyboard.press("Escape");
    await expect(home).toBeHidden();
    await expect(toggle).toBeFocused();
  }
});

test("keeps both admin and account menus keyboard accessible at 320px", async ({
  page,
}) => {
  await page.setViewportSize({ width: 320, height: 800 });
  await page.route("/ui-api/v1/session", (route) =>
    route.fulfill({
      json: {
        ...authenticated,
        user: { ...authenticated.user, is_admin: true },
      },
    }),
  );
  await page.goto("/");
  const header = page.getByRole("banner");
  const admin = header.getByRole("button", { name: "Site Admin" });
  await admin.press("Enter");
  const config = page.getByRole("menuitem", { name: "Site Configuration" });
  await expect(config).toBeInViewport({ ratio: 1 });
  await page.keyboard.press("Escape");
  await expect(admin).toBeFocused();
  await page.keyboard.press("Tab");
  const account = header.getByRole("button", { name: "alice" });
  await expect(account).toBeFocused();
  await account.press("Enter");
  await expect(page.getByRole("menuitem", { name: "Log Out" })).toBeInViewport({
    ratio: 1,
  });
});

for (const theme of ["light", "dark"] as const) {
  test(`uses menu colors without underlining any menu links in ${theme} mode`, async ({
    page,
  }) => {
    await pinTheme(page, theme);
    await page.route("/ui-api/v1/session", (route) =>
      route.fulfill({ json: admin }),
    );
    await page.goto("/");
    const root = page.locator("html");
    await expect(root).toHaveCSS("color-scheme", theme);
    const { normal, highlighted, highlightBackground } = await computedColors(
      page,
      {
        normal: "--popover-foreground",
        highlighted: "--accent-foreground",
        highlightBackground: "--accent",
      },
    );
    const header = page.getByRole("banner");
    for (const [triggerName, linkNames, otherItem] of [
      [
        "Site Admin",
        [
          "Site Configuration",
          "Worker Monitor",
          "Resource Sizing",
          "Source Access",
        ],
        "Worker Monitor",
      ],
      [authenticated.user.login, ["Your Home Project"], "Log Out"],
    ] as const) {
      const trigger = header.getByRole("button", {
        name: triggerName,
        exact: true,
      });
      await trigger.click();
      const menu = page.getByRole("menu");
      await expect(menu.locator("a[href]")).toHaveCount(linkNames.length);
      for (const name of linkNames) {
        const link = menu.getByRole("menuitem", { name, exact: true });
        // Move the highlight to another item so the link is neither hovered
        // nor the keyboard active item when checking its resting colors.
        await menu
          .getByRole("menuitem", {
            name: name === otherItem ? linkNames[0] : otherItem,
            exact: true,
          })
          .hover();
        await expect(link).toHaveCSS("text-decoration-line", "none");
        await expect(link).toHaveCSS("color", normal);
        await expect(link).toHaveCSS("background-color", "rgba(0, 0, 0, 0)");

        await link.hover();
        await expect(link).toHaveCSS("text-decoration-line", "none");
        await expect(link).toHaveCSS("color", highlighted);
        await expect(link).toHaveCSS("background-color", highlightBackground);
      }
      await page.keyboard.press("Escape");
      await expect(menu).toBeHidden();
    }
  });
}

test("renders a not-found page when an unknown URL is opened directly", async ({
  page,
}) => {
  await page.goto("/does-not-exist");
  await expect(
    page.getByRole("heading", { name: "Page Not Found" }),
  ).toBeVisible();
  await page.getByRole("link", { name: "Return Home" }).press("Enter");
  await expect(page).toHaveURL("/");
});

test("renders under the preview CSP and has no serious or critical axe violations", async ({
  page,
}) => {
  await page.addInitScript(() => {
    const violations: string[] = [];
    window.cspViolations = violations;
    document.addEventListener("securitypolicyviolation", (event) => {
      violations.push(`${event.effectiveDirective}: ${event.blockedURI}`);
    });
  });

  const response = await page.goto("/");
  const policy = await response?.headerValue("Content-Security-Policy");
  expect(policy).toContain("default-src 'self'");
  expect(policy).not.toContain("'unsafe-inline'");
  await expect(
    page.getByRole("link", { name: "Log In", exact: true }),
  ).toBeVisible();
  expect(await page.evaluate(() => window.cspViolations)).toEqual([]);

  const { violations } = await new AxeBuilder({ page }).analyze();
  expect(
    violations
      .filter(({ impact }) => impact === "serious" || impact === "critical")
      .map(({ id, impact, nodes }) => ({
        id,
        impact,
        targets: nodes.map(({ target }) => target),
      })),
  ).toEqual([]);
});
