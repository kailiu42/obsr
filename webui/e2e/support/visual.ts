import { AxeBuilder } from "@axe-core/playwright";
import { expect, type Page, type TestInfo } from "@playwright/test";

const themes = ["light", "dark"] as const;
const viewports = [
  { width: 1280, height: 800 },
  { width: 390, height: 844 },
];

export const visualCases = themes.flatMap((theme) =>
  viewports.map((viewport) => ({
    theme,
    name: `${theme}-${viewport.width}x${viewport.height}`,
    options: {
      viewport,
      // Use the opposite system preference so a missing explicit choice fails.
      colorScheme: theme === "light" ? "dark" : "light",
      reducedMotion: "reduce",
    } as const,
  })),
);

type VisualCase = (typeof visualCases)[number];

export async function pinTheme(page: Page, theme: VisualCase["theme"]) {
  await page.addInitScript((choice) => {
    localStorage.setItem("obsr:theme", choice);
  }, theme);
}

export function computedColors<Key extends string>(
  page: Page,
  tokens: Record<Key, string>,
): Promise<Record<Key, string>> {
  // Raw custom properties retain minifier syntax; resolve them the same
  // way that getComputedStyle resolves colors on the real controls.
  return page.evaluate((properties) => {
    const sample = document.createElement("span");
    document.body.append(sample);
    const style = getComputedStyle(sample);
    const colors: Record<string, string> = {};
    for (const key in properties) {
      sample.style.color = `var(${properties[key]})`;
      colors[key] = style.color;
    }
    sample.remove();
    return colors;
  }, tokens) as Promise<Record<Key, string>>;
}

export async function auditVisual(
  page: Page,
  info: TestInfo,
  visual: VisualCase,
  surface: string,
  { fullPage = true } = {},
) {
  const name = `${surface}-${visual.name}`;
  const root = page.locator("html");
  await expect(root).toHaveCSS("color-scheme", visual.theme);
  if (visual.theme === "dark") await expect(root).toHaveClass(/\bdark\b/);
  else await expect(root).not.toHaveClass(/\bdark\b/);

  // The caller waits for the fixture-backed content, not network idle: several
  // routes keep an event stream open even after all initial content is ready.
  await page.evaluate(async () => {
    await document.fonts.ready;
  });
  const { width, scrollWidth } = await page.evaluate(() => ({
    width: document.documentElement.clientWidth,
    scrollWidth: document.documentElement.scrollWidth,
  }));
  expect
    .soft(scrollWidth, `${name}: document width`)
    .toBeLessThanOrEqual(width);

  const { violations } = await new AxeBuilder({ page }).analyze();
  expect
    .soft(
      violations
        .filter(
          ({ id, impact }) =>
            id === "color-contrast" ||
            impact === "serious" ||
            impact === "critical",
        )
        .map(({ id, impact, nodes }) => ({
          id,
          impact,
          nodes: nodes.map(({ target, failureSummary }) => ({
            target,
            failureSummary,
          })),
        })),
      `${name}: whole-document axe violations`,
    )
    .toEqual([]);

  const path = info.outputPath(`${name}.png`);
  await page.screenshot({ path, animations: "disabled", fullPage });
  await info.attach(name, { path, contentType: "image/png" });
}
