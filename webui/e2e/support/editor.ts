import { expect, type Locator } from "@playwright/test";

export async function expectHighlight(editor: Locator, ...tokens: string[]) {
  await expect
    .poll(() =>
      editor.evaluate((content, tokens) => {
        const bodyColor = getComputedStyle(content).color;
        const spans = Array.from(content.querySelectorAll(".cm-line span"));
        return tokens.filter((text) => {
          const token = spans.find((span) => span.textContent?.trim() === text);
          return !token || getComputedStyle(token).color === bodyColor;
        });
      }, tokens),
    )
    .toEqual([]);
}
