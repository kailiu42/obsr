import { AxeBuilder } from "@axe-core/playwright";
import type { Page } from "@playwright/test";
import { join } from "node:path";
import { expect, test } from "./support/mockApi";

const themeKey = "obsr:theme";
type Preference = "Light" | "Dark" | "System";
type ColorScheme = "light" | "dark";

function themeTrigger(page: Page) {
  return page.getByRole("button", { name: "Theme", exact: true });
}

async function expectScheme(page: Page, scheme: ColorScheme) {
  const root = page.locator("html");
  const darkClass = /(?:^|\s)dark(?:\s|$)/;
  if (scheme === "dark") await expect(root).toHaveClass(darkClass);
  else await expect(root).not.toHaveClass(darkClass);
}

async function chooseTheme(page: Page, name: Preference) {
  await themeTrigger(page).click();
  await page.getByRole("menuitemradio", { name, exact: true }).click();
  await expect(page.getByRole("menu")).toBeHidden();
}

async function expectPreference(page: Page, name: Preference) {
  await expect(page.locator("html")).toHaveCSS(
    "color-scheme",
    name === "System" ? "light dark" : name.toLowerCase(),
  );
  await themeTrigger(page).click();
  const checked = page.getByRole("menuitemradio", { checked: true });
  await expect(checked).toHaveAccessibleName(name);
  await page.keyboard.press("Escape");
  await expect(checked).toBeHidden();
}

function storedTheme(page: Page) {
  return page.evaluate((key) => localStorage.getItem(key), themeKey);
}

async function changeSystemScheme(page: Page, colorScheme: ColorScheme) {
  await page.emulateMedia({ colorScheme });
  // Cross a rendering update before asserting that a pinned theme stayed put.
  await page.evaluate(
    () =>
      new Promise<void>((resolve) => {
        requestAnimationFrame(() => requestAnimationFrame(() => resolve()));
      }),
  );
}

async function expectNoAxeViolations(page: Page) {
  const { violations } = await new AxeBuilder({ page }).analyze();
  expect(
    violations
      .filter(
        ({ id, impact }) =>
          id === "color-contrast" ||
          impact === "serious" ||
          impact === "critical",
      )
      .map(({ id, nodes }) => ({
        id,
        targets: nodes.map(({ target }) => target),
      })),
  ).toEqual([]);
}

test("paints the saved theme before the application module loads", async ({
  page,
}) => {
  await page.emulateMedia({ colorScheme: "light" });
  await page.addInitScript((key) => {
    localStorage.setItem(key, "dark");
    const observer = new MutationObserver(() => {
      if (document.documentElement?.classList.contains("dark")) {
        performance.mark("test:dark-applied");
        observer.disconnect();
      }
    });
    observer.observe(document, {
      childList: true,
      attributes: true,
      attributeFilter: ["class"],
      subtree: true,
    });
  }, themeKey);

  // The production app and its chunks are under /assets; the classic theme
  // initializer is served separately and can still apply the saved preference.
  const assets = "**/assets/*.js";
  let releaseApplication!: () => void;
  const application = new Promise<void>((resolve) => {
    releaseApplication = resolve;
  });
  await page.route(assets, async (route) => {
    await application;
    await route.continue();
  });

  try {
    await Promise.all([
      page.waitForRequest(assets),
      page.goto("/", { waitUntil: "commit" }),
    ]);
    await expect(themeTrigger(page)).toHaveCount(0);
    await expectScheme(page, "dark");
    await expect(page.locator("html")).toHaveCSS("color-scheme", "dark");
    await expect
      .poll(() =>
        page.evaluate(() => {
          const [theme] = performance.getEntriesByName("test:dark-applied");
          const [paint] = performance.getEntriesByName("first-paint", "paint");
          return theme && paint ? theme.startTime <= paint.startTime : null;
        }),
      )
      .toBe(true);
  } finally {
    releaseApplication();
  }

  await expect(themeTrigger(page)).toBeVisible();
  await expectScheme(page, "dark");
  await expectPreference(page, "Dark");
});

test("persists Light, Dark and System across reloads and preserves the theme on navigation", async ({
  page,
}) => {
  await page.emulateMedia({ colorScheme: "light" });
  await page.goto("/");
  await expectScheme(page, "light");
  await expectPreference(page, "System");
  expect(await storedTheme(page)).toBeNull();

  await changeSystemScheme(page, "dark");
  await expectScheme(page, "dark");
  await chooseTheme(page, "Light");
  await expectScheme(page, "light");
  expect(await storedTheme(page)).toBe("light");
  await changeSystemScheme(page, "light");
  await changeSystemScheme(page, "dark");
  await expectScheme(page, "light");
  await page.reload();
  await expectScheme(page, "light");
  await expectPreference(page, "Light");

  await chooseTheme(page, "Dark");
  expect(await storedTheme(page)).toBe("dark");
  await changeSystemScheme(page, "light");
  await expectScheme(page, "dark");
  const originalDocument = await page.evaluate(() => performance.timeOrigin);
  await page
    .getByRole("navigation", { name: "Places", exact: true })
    .getByRole("link", { name: "Projects", exact: true })
    .click();
  await expect(page).toHaveURL("/project");
  await expect(
    page.getByRole("heading", { name: "Public Projects" }),
  ).toBeVisible();
  expect(await page.evaluate(() => performance.timeOrigin)).toBe(
    originalDocument,
  );
  await expectScheme(page, "dark");
  await expectPreference(page, "Dark");
  await page.reload();
  await expectScheme(page, "dark");
  await expectPreference(page, "Dark");

  await chooseTheme(page, "System");
  await expectScheme(page, "light");
  expect(await storedTheme(page)).toBeNull();
  await changeSystemScheme(page, "dark");
  await expectScheme(page, "dark");
  await page.reload();
  await expectScheme(page, "dark");
  await expectPreference(page, "System");
});

test("treats an invalid stored preference as System", async ({ page }) => {
  await page.addInitScript(
    (key) => localStorage.setItem(key, "sepia"),
    themeKey,
  );
  await page.emulateMedia({ colorScheme: "dark" });
  await page.goto("/");
  await expectScheme(page, "dark");
  await expectPreference(page, "System");
  await changeSystemScheme(page, "light");
  await expectScheme(page, "light");
  await chooseTheme(page, "Dark");
  await expectScheme(page, "dark");
  expect(await storedTheme(page)).toBe("dark");
});

test("still changes the theme when access to localStorage is denied", async ({
  page,
}) => {
  await page.addInitScript(() => {
    Object.defineProperty(window, "localStorage", {
      get() {
        throw new DOMException("Storage is blocked", "SecurityError");
      },
    });
  });
  await page.emulateMedia({ colorScheme: "dark" });
  await page.goto("/");
  await expectScheme(page, "dark");
  await expectPreference(page, "System");
  await chooseTheme(page, "Light");
  await expectScheme(page, "light");
  await expectPreference(page, "Light");
  await page.reload();
  await expectScheme(page, "dark");
  await expectPreference(page, "System");
});

test("keeps theme changes in memory if saving or removing the preference fails", async ({
  page,
}) => {
  await page.addInitScript((key) => {
    localStorage.setItem(key, "dark");
    const { setItem, removeItem } = Storage.prototype;
    Storage.prototype.setItem = function (this: Storage, name, value) {
      if (name === key) {
        throw new DOMException("Storage is full", "QuotaExceededError");
      }
      setItem.call(this, name, value);
    };
    Storage.prototype.removeItem = function (this: Storage, name) {
      if (name === key) {
        throw new DOMException("Storage is blocked", "SecurityError");
      }
      removeItem.call(this, name);
    };
  }, themeKey);
  await page.emulateMedia({ colorScheme: "light" });
  await page.goto("/");
  await expectScheme(page, "dark");
  await chooseTheme(page, "Light");
  await expectScheme(page, "light");
  await expectPreference(page, "Light");
  expect(await storedTheme(page)).toBe("dark");

  await changeSystemScheme(page, "dark");
  await expectScheme(page, "light");
  await chooseTheme(page, "System");
  await expectScheme(page, "dark");
  await expectPreference(page, "System");
  expect(await storedTheme(page)).toBe("dark");
  await changeSystemScheme(page, "light");
  await expectScheme(page, "light");
});

test("supports keyboard focus and disables theme menu transitions for reduced motion", async ({
  page,
}) => {
  await page.emulateMedia({ reducedMotion: "no-preference" });
  await page.goto("/");
  const trigger = themeTrigger(page);
  await trigger.press("ArrowDown");
  const menu = page.getByRole("menu");
  const options = menu.getByRole("menuitemradio");
  await expect(options.first()).toBeFocused();
  await page.keyboard.press("ArrowDown");
  await expect(options.nth(1)).toBeFocused();
  await expect(menu).toHaveCSS("transition-duration", /[1-9]/);
  await page.emulateMedia({ reducedMotion: "reduce" });
  await expect(menu).toHaveCSS("transition-property", "none");
  await page.keyboard.press("Escape");
  await expect(menu).toBeHidden();
  await expect(trigger).toBeFocused();
});

test("loads the production Inter font from the application origin", async ({
  page,
}) => {
  const font = page.waitForResponse(
    (response) => response.request().resourceType() === "font",
  );
  await page.goto("/");
  const response = await font;
  expect(response.ok()).toBe(true);
  const url = new URL(response.url());
  expect(url.origin).toBe(new URL(page.url()).origin);
  expect(url.pathname).toMatch(/^\/assets\/inter-.*\.woff2$/);
  expect(
    await page.evaluate(async () => {
      const faces = await document.fonts.load('400 16px "Inter Variable"');
      return faces.some((face) => face.status === "loaded");
    }),
  ).toBe(true);
});

for (const [width, height] of [
  [1280, 800],
  [390, 844],
] as const) {
  for (const [preference, scheme] of [
    ["Light", "light"],
    ["Dark", "dark"],
  ] as const) {
    test(`keeps ${preference} theme contrast at ${width}px`, async ({
      page,
    }, testInfo) => {
      await page.setViewportSize({ width, height });
      await page.emulateMedia({
        colorScheme: scheme === "light" ? "dark" : "light",
      });
      await page.goto("/project");
      await expect(
        page
          .getByRole("banner")
          .getByRole("button", { name: "alice", exact: true }),
      ).toBeVisible();
      await expect(
        page.getByRole("link", { name: "Factory", exact: true }),
      ).toBeVisible();
      await chooseTheme(page, preference);
      await expectScheme(page, scheme);
      await expect(page.locator("html")).toHaveCSS("color-scheme", scheme);
      expect(
        await page.evaluate(() => {
          const { scrollWidth, clientWidth } = document.documentElement;
          return scrollWidth - clientWidth;
        }),
      ).toBe(0);

      const artifact = join(
        testInfo.project.outputDir,
        "theme",
        `${width}-${scheme}`,
      );
      await page.screenshot({
        path: `${artifact}.png`,
        animations: "disabled",
      });
      await expectNoAxeViolations(page);

      await themeTrigger(page).click();
      await expect(page.getByRole("menu")).toBeInViewport({ ratio: 1 });
      await expect(
        page.getByRole("menuitemradio", { checked: true }),
      ).toHaveAccessibleName(preference);
      await page.screenshot({
        path: `${artifact}-menu.png`,
        animations: "disabled",
      });
      await expectNoAxeViolations(page);
    });
  }
}
