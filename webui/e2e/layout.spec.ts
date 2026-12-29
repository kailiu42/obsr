import { AxeBuilder } from "@axe-core/playwright";
import { expect, test } from "@playwright/test";
import type { Schema } from "../src/api/client";
import { anonymous, authenticated } from "../src/test/fixtures";
import { projects } from "../src/test/fixtures/p1";
import {
  admin,
  architectureReadiness,
  configuration,
} from "./support/adminFixtures";
import { checkA11y, mockProjects } from "./support/mockApi";
import { computedColors, pinTheme, visualCases } from "./support/visual";

declare global {
  interface Window {
    cspViolations: string[];
  }
}

test.beforeEach(async ({ page }) => {
  await mockProjects(page);
  await page.route("/ui-api/v1/projects", (route) =>
    route.fulfill({ json: projects }),
  );
  await page.route("/ui-api/v1/session", (route) =>
    route.fulfill({ json: anonymous }),
  );
});

test("shows the desktop sidebar and remembers that it was collapsed after a reload", async ({
  page,
}) => {
  await page.setViewportSize({ width: 1280, height: 800 });
  await page.goto("/");

  const site = page.getByRole("navigation", { name: "Site", exact: true });
  const collapse = page.getByRole("button", { name: "Collapse sidebar" });
  const expand = page.getByRole("button", { name: "Expand sidebar" });
  await expect(site.getByRole("list").getByRole("link")).toHaveText([
    "Projects",
    "Search",
    "Monitor",
    "Components",
  ]);
  await expect(
    page.getByRole("button", { name: "Menu", exact: true }),
  ).toBeHidden();
  await collapse.click();
  await expect(expand).toBeVisible();

  await page.reload();
  await expect(expand).toBeVisible();
  await expand.click();
  await expect(collapse).toBeVisible();
});

test("folds the global links into a mobile navigation disclosure", async ({
  page,
}) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto("/");

  await expect(
    page.getByRole("button", { name: "Collapse sidebar" }),
  ).toBeHidden();
  const site = page.getByRole("navigation", { name: "Site", exact: true });
  const menu = page.getByRole("button", { name: "Menu", exact: true });
  const projects = site.getByRole("link", { name: "Projects", exact: true });
  await expect(projects).toBeHidden();
  await menu.press("Enter");
  await expect(projects).toBeVisible();
  await checkA11y(page);
  await page.keyboard.press("Escape");
  await expect(projects).toBeHidden();
  await expect(menu).toBeFocused();
  await menu.press("Space");
  await projects.press("Enter");
  await expect(page).toHaveURL("/project");
  await menu.press("Enter");
  await expect(projects).toHaveAttribute("aria-current", "page");
});

test("opens All Projects by keyboard on desktop and goes back without visiting the alias", async ({
  page,
}) => {
  await page.setViewportSize({ width: 1280, height: 800 });
  await page.goto("/");

  const shortcut = page
    .getByRole("complementary")
    .getByRole("link", { name: "All Projects", exact: true });
  await expect(shortcut).toHaveAttribute("href", "/projects");
  await expect(
    page.getByRole("link", { name: "All Projects", exact: true }),
  ).toHaveCount(1);
  await expect(shortcut).not.toHaveAttribute("aria-current");
  await shortcut.hover();
  await expect(shortcut).toHaveCSS("text-decoration-line", "none");
  await shortcut.press("Enter");
  await expect(page).toHaveURL("/project");
  await expect(shortcut).toHaveAttribute("aria-current", "page");
  await expect(shortcut).toHaveCSS("text-decoration-line", "none");
  await page.goBack();
  await expect(page).toHaveURL("/");
  await expect(shortcut).not.toHaveAttribute("aria-current");
});

test("activates the only mobile All Projects shortcut and closes Quick Access even on the list", async ({
  page,
}) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto("/");

  const open = page.getByRole("button", { name: "Quick Access", exact: true });
  const shortcut = page
    .getByRole("navigation", { name: "Quick Access", exact: true })
    .getByRole("link", { name: "All Projects", exact: true });
  await expect(shortcut).toBeHidden();
  await open.press("Enter");
  await expect(shortcut).toBeVisible();
  await expect(
    page.getByRole("link", { name: "All Projects", exact: true }),
  ).toHaveCount(1);
  await shortcut.press("Enter");
  await expect(page).toHaveURL("/project");
  await expect(shortcut).toBeHidden();
  await open.press("Space");
  await expect(shortcut).toHaveAttribute("aria-current", "page");
  await shortcut.press("Enter");
  await expect(shortcut).toBeHidden();
  await expect(page).toHaveURL("/project");
});

test("shows package breadcrumbs and keeps global navigation out of the footer", async ({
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
  await expect(footer.getByRole("link")).toHaveText([
    "About",
    "Documentation",
    "API",
    "GitHub",
    "Issues",
  ]);
  for (const name of ["GitHub", "Issues"]) {
    const link = footer.getByRole("link", { name, exact: true });
    await expect(link).toHaveAttribute("target", "_blank");
    await expect(link).toHaveAttribute("rel", "noopener noreferrer");
  }
});

test("opens public Components from the mobile menu and expands crates by keyboard", async ({
  page,
}) => {
  await page.setViewportSize({ width: 390, height: 844 });
  const workerStatusRequests: string[] = [];
  page.on("request", (request) => {
    if (new URL(request.url()).pathname === "/ui-api/v1/workerstatus") {
      workerStatusRequests.push(request.url());
    }
  });
  await page.route("/ui-api/v1/components", (route) =>
    route.fulfill({
      json: {
        architecture_readiness: architectureReadiness,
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
  await page.getByRole("button", { name: "Menu", exact: true }).click();
  const componentLink = page
    .getByRole("navigation", { name: "Site" })
    .getByRole("link", {
      name: "Components",
    });
  await componentLink.click();
  await expect(page).toHaveURL("/components");
  await expect(page.getByRole("heading", { name: "Components" })).toBeVisible();
  await expect(page.getByText("Page loaded")).toBeVisible();

  const readiness = page.getByRole("region", {
    name: "Architecture readiness",
    exact: true,
  });
  const table = readiness.getByRole("table", {
    name: "Readiness by architecture",
    exact: true,
  });
  const aarch64 = table.getByRole("row").filter({
    has: page.getByRole("rowheader", { name: "aarch64", exact: true }),
  });
  await expect(aarch64.getByText("No workers", { exact: true })).toBeVisible();
  await expect(aarch64.getByRole("cell")).toHaveCount(2);
  await expect
    .poll(() =>
      page.evaluate(() => {
        const root = document.documentElement;
        return root.scrollWidth - root.clientWidth;
      }),
    )
    .toBeLessThanOrEqual(0);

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
  expect(workerStatusRequests).toEqual([]);
});

for (const [link, path, heading] of [
  ["About", "/about", /About/],
  ["Documentation", "/docs", /Documentation/],
  ["API", "/api-docs", /API/],
] as const) {
  test(`opens and reloads ${link} without an account`, async ({ page }) => {
    const adminRequests: string[] = [];
    page.on("request", (request) => {
      if (
        /^\/ui-api\/v1\/(?:admin\/|configuration$|workerstatus$)/.test(
          new URL(request.url()).pathname,
        )
      ) {
        adminRequests.push(request.url());
      }
    });
    await pinTheme(page, "dark");
    await page.goto("/");
    await page
      .getByRole("contentinfo")
      .getByRole("link", { name: link, exact: true })
      .click();
    await expect(page).toHaveURL(path);
    const main = page.getByRole("main");
    await expect(
      main.getByRole("heading", { level: 1, name: heading }),
    ).toBeVisible();
    await page.reload();
    await expect(
      main.getByRole("heading", { level: 1, name: heading }),
    ).toBeVisible();
    if (path === "/api-docs") {
      await expect(
        main.getByText(/OBSR Rust CLI \(osc\).*XML API origin/),
      ).toBeVisible();
      await expect(
        main.getByText(
          /api\.obsr\.localhost:8443 serves the XML API while build\.obsr\.localhost:8443 serves the Web UI/,
        ),
      ).toBeVisible();
      await expect(
        main.getByText(/\/ui-api\/v1\/.*browser requests use a session/),
      ).toBeVisible();
      await expect(main.getByText(/not an osc endpoint/)).toBeVisible();
    }
    await expect(
      page
        .getByRole("navigation", { name: "Site" })
        .getByRole("button", { name: "Admin" }),
    ).toHaveCount(0);
    await checkA11y(page);
    expect(adminRequests).toEqual([]);
  });
}

test("uses the configured instance name only when the setting is available", async ({
  page,
}) => {
  await page.route("/ui-api/v1/session", (route) =>
    route.fulfill({ json: admin }),
  );
  let name = "Example build farm";
  await page.route("/ui-api/v1/configuration", (route) =>
    route.fulfill({ json: { ...configuration, name } }),
  );
  await page.goto("/");
  const footer = page.getByRole("contentinfo");
  await expect(footer.getByText(name, { exact: true })).toBeVisible();
  name = "   ";
  await page.reload();
  await expect(footer.getByText("OBSR", { exact: true })).toBeVisible();
});

test("shares favorites and recent projects between the project page and mobile quick access", async ({
  page,
}) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.route("/ui-api/v1/session", (route) =>
    route.fulfill({ json: authenticated }),
  );
  const toggle = page.getByRole("button", { name: "Favorite project" });
  const open = page.getByRole("button", { name: "Quick Access", exact: true });
  const favorites = page.getByRole("region", { name: "Favorites" });
  const recent = page.getByRole("region", { name: "Recent" });

  await page.goto("/project/show/Factory");
  await expect(toggle).toHaveAttribute("aria-pressed", "false");
  await toggle.click();
  await expect(toggle).toHaveAttribute("aria-pressed", "true");
  await page.reload();
  await expect(toggle).toHaveAttribute("aria-pressed", "true");

  await open.click();
  await expect(favorites.getByRole("link", { name: "Factory" })).toBeVisible();
  await expect(recent.getByRole("link", { name: "Factory" })).toBeVisible();
  await checkA11y(page);
  await page.keyboard.press("Escape");
  await expect(favorites).toBeHidden();
  await toggle.click();
  await expect(toggle).toHaveAttribute("aria-pressed", "false");
  await open.click();
  await expect(favorites.getByRole("link", { name: "Factory" })).toHaveCount(0);
  await expect(recent.getByRole("link", { name: "Factory" })).toBeVisible();
  await expect(page).toHaveURL("/project/show/Factory");
  await page.keyboard.press("Escape");

  await page.getByRole("button", { name: "Menu", exact: true }).click();
  await page
    .getByRole("navigation", { name: "Site" })
    .getByRole("link", { name: "Monitor" })
    .click();
  await expect(page).toHaveURL("/monitor");
  await page
    .getByRole("main")
    .getByRole("link", { name: "Factory", exact: true })
    .click();
  await expect(page).toHaveURL("/project/monitor/Factory");
  await open.click();
  await recent.getByRole("link", { name: "Factory" }).click();
  await expect(page).toHaveURL("/project/show/Factory");
});

for (const visual of visualCases) {
  test(`keeps project shortcuts readable in ${visual.name}`, async ({
    page,
  }, info) => {
    const long =
      "home:build-team:continuous-integration:staging:rolling-release";
    await page.setViewportSize(visual.options.viewport);
    await pinTheme(page, visual.theme);
    await page.addInitScript((name) => {
      for (const list of ["favorites", "recent"]) {
        localStorage.setItem(
          `obsr:project-shortcuts:anonymous:${list}`,
          JSON.stringify(["Factory", name]),
        );
      }
    }, long);
    await page.goto("/project/show/Factory");
    const mobile = visual.options.viewport.width < 1200;
    if (mobile) {
      await page
        .getByRole("button", { name: "Quick Access", exact: true })
        .click();
    }
    const panel = mobile
      ? page.getByRole("navigation", { name: "Quick Access", exact: true })
      : page.getByRole("complementary");
    for (const [section, icon] of [
      ["Favorites", "star"],
      ["Recent", "clock"],
    ]) {
      const group = panel.getByRole("region", { name: section });
      const heading = group.getByRole("heading", { name: section });
      await expect(heading.locator(`svg.lucide-${icon}`)).toBeVisible();
      await expect(group.locator("svg")).toHaveCount(1);
      const full = group.getByRole("link", { name: long, exact: true });
      const short = group.getByRole("link", { name: "Factory", exact: true });
      await expect(short).toHaveAttribute("aria-current", "page");
      await expect(group.getByRole("listitem").getByRole("button")).toHaveCount(
        0,
      );
      const label = full.getByText(long, { exact: true });
      expect(
        await label.evaluate((el) => {
          const link = el.closest("a")!;
          const { paddingLeft, paddingRight } = getComputedStyle(link);
          return (
            link.clientWidth -
            parseFloat(paddingLeft) -
            parseFloat(paddingRight) -
            el.clientWidth
          );
        }),
      ).toBeCloseTo(0, 0);
      await expect(label).toHaveCSS("white-space", "nowrap");
      await expect(label).toHaveCSS("text-overflow", "ellipsis");
      expect(await label.evaluate((el) => el.scrollWidth)).toBeGreaterThan(
        await label.evaluate((el) => el.clientWidth),
      );
      expect((await full.boundingBox())?.height).toBe(
        (await short.boundingBox())?.height,
      );
      if (section === "Favorites") await full.hover();
      else {
        await short.focus();
        await page.keyboard.press("Tab");
        await expect(full).toBeFocused();
      }
      const tooltip = page.getByRole("tooltip");
      await expect(tooltip).toBeVisible();
      await expect(tooltip).toHaveText(long);
      if (section === "Favorites") await heading.hover();
      else await page.keyboard.press("Escape");
      await expect(tooltip).toBeHidden();
    }
    if (
      mobile &&
      !(await panel.getByRole("region", { name: "Recent" }).isVisible())
    ) {
      await page
        .getByRole("button", { name: "Quick Access", exact: true })
        .click();
    }
    expect(await panel.evaluate((el) => el.scrollWidth)).toBeLessThanOrEqual(
      await panel.evaluate((el) => el.clientWidth),
    );
    await checkA11y(page);
    await info.attach(`quick-access-${visual.name}`, {
      body: await panel.screenshot({ animations: "disabled" }),
      contentType: "image/png",
    });
  });
}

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
    await expect(menu.getByRole("menuitem", { name: "Log Out" })).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(menu).toBeHidden();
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
  const navigation = header.getByRole("button", { name: "Menu", exact: true });
  await navigation.press("Enter");
  const admin = header.getByRole("button", { name: "Admin", exact: true });
  await admin.press("Enter");
  const config = page.getByRole("menuitem", { name: "Site Configuration" });
  await expect(config).toBeInViewport({ ratio: 1 });
  await page.keyboard.press("Escape");
  await expect(admin).toBeFocused();
  await page.keyboard.press("Escape");
  await expect(navigation).toBeFocused();
  const account = header.getByRole("button", { name: "alice" });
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
        "Admin",
        [
          "Site Configuration",
          "Worker Monitor",
          "Resource Sizing",
          "Source Access",
        ],
        "Worker Monitor",
      ],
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
