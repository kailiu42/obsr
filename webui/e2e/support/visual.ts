import { AxeBuilder } from "@axe-core/playwright";
import {
  expect,
  type Locator,
  type Page,
  type TestInfo,
} from "@playwright/test";

export function readColumnLayout(table: Locator) {
  return table.evaluate(async (element: HTMLTableElement) => {
    await document.fonts.ready;
    const scroller = element.parentElement!;
    const bounds = (cell: Element) => {
      const { x, width } = cell.getBoundingClientRect();
      return { x, width };
    };
    const head = element.tHead!;
    const rows = Array.from(element.tBodies).flatMap((body) =>
      Array.from(body.rows).filter((row) =>
        row.cells[0]?.matches('th[scope="row"]'),
      ),
    );
    const rowName = (row: HTMLTableRowElement) =>
      row.cells[0]!.textContent!.trim();
    const headerBottom = head.getBoundingClientRect().bottom;
    const visible = rows.filter((row) => {
      const { top, bottom } = row.getBoundingClientRect();
      return bottom > Math.max(0, headerBottom) && top < window.innerHeight;
    });
    return {
      table: bounds(element),
      headers: Array.from(head.rows[0]!.cells, bounds),
      renderedRows: rows.map(rowName),
      visibleRowNames: visible.map(rowName),
      visibleRows: visible.map((row) => Array.from(row.cells, bounds)),
      scrollLeft: scroller.scrollLeft,
      viewportWidth: document.documentElement.clientWidth,
      documentWidth: document.documentElement.scrollWidth,
    };
  });
}

type ColumnLayout = Awaited<ReturnType<typeof readColumnLayout>>;

export async function expectStableColumns(
  table: Locator,
  baseline?: ColumnLayout,
) {
  const layout = await readColumnLayout(table);
  expect(layout.visibleRows.length).toBeGreaterThan(0);
  expect(layout.documentWidth).toBeLessThanOrEqual(layout.viewportWidth);
  function expectAligned(columns: ColumnLayout["headers"]) {
    expect(columns).toHaveLength(layout.headers.length);
    for (const [index, column] of columns.entries()) {
      const header = layout.headers[index]!;
      expect(Math.abs(column.x - header.x)).toBeLessThan(1);
      expect(Math.abs(column.width - header.width)).toBeLessThan(1);
    }
  }

  if (baseline) {
    expect(layout.scrollLeft).toBe(baseline.scrollLeft);
    expectAligned(baseline.headers);
  }
  for (const row of layout.visibleRows) expectAligned(row);
  // At a nonzero offset the sticky first column intentionally covers some of
  // the scrolled content. Check the underlying tracks at the unscrolled edge.
  if (layout.scrollLeft === 0) {
    for (const [index, header] of layout.headers.entries()) {
      const previous = layout.headers[index - 1];
      const edge = previous ? previous.x + previous.width : layout.table.x;
      expect(Math.abs(header.x - edge)).toBeLessThan(1);
    }
    const last = layout.headers.at(-1)!;
    expect(
      Math.abs(last.x + last.width - layout.table.x - layout.table.width),
    ).toBeLessThan(1);
  }
  return layout;
}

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

export function contrastRatio(
  page: Page,
  foreground: string,
  background: string,
  surface: string,
) {
  return page.evaluate(
    ({ foreground, background, surface }) => {
      // Canvas resolves OKLCH and color-mix to sRGB and composites alpha.
      const canvas = document.createElement("canvas");
      canvas.width = canvas.height = 1;
      const context = canvas.getContext("2d")!;
      const paint = (color: string) => {
        context.fillStyle = color;
        context.fillRect(0, 0, 1, 1);
      };
      const luminance = () => {
        const [r = 0, g = 0, b = 0] = context.getImageData(0, 0, 1, 1).data;
        const linear = (byte: number) => {
          const value = byte / 255;
          return value <= 0.04045
            ? value / 12.92
            : ((value + 0.055) / 1.055) ** 2.4;
        };
        return 0.2126 * linear(r) + 0.7152 * linear(g) + 0.0722 * linear(b);
      };
      paint(surface);
      paint(background);
      const base = luminance();
      paint(foreground);
      const ink = luminance();
      return (Math.max(base, ink) + 0.05) / (Math.min(base, ink) + 0.05);
    },
    { foreground, background, surface },
  );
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
