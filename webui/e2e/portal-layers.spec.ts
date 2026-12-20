import type { Locator } from "@playwright/test";
import { expect, test } from "./support/mockApi";

const fixturePath = "/?portal-examples";
const viewports = [
  { width: 390, height: 844, mobile: true },
  { width: 1280, height: 800, mobile: false },
] as const;

function hitSlot(target: Locator, offset?: number) {
  return target.evaluate((el, inset) => {
    const { x, y, width, height } = el.getBoundingClientRect();
    return document
      .elementFromPoint(x + (inset ?? width / 2), y + (inset ?? height / 2))
      ?.closest("[data-slot]")
      ?.getAttribute("data-slot");
  }, offset);
}

for (const { width, height, mobile } of viewports) {
  test.describe(`${width} × ${height} portal layers`, () => {
    test.use({ viewport: { width, height } });
    test.beforeEach(async ({ page }) => {
      await page.goto(fixturePath);
    });

    test("keeps a one-line toast fully visible and dismissible", async ({
      page,
    }) => {
      const bottomNav = page.locator("#bottom-navigation-area");
      if (mobile) {
        await expect(bottomNav).toBeInViewport({ ratio: 1 });
      } else {
        await expect(bottomNav).toBeHidden();
      }

      await page.getByRole("button", { name: "Show notification" }).click();
      const toast = page.locator('[data-slot="toast"]');
      const title = toast.getByText("Example saved", { exact: true });
      const dismiss = toast.getByRole("button", {
        name: "Dismiss notification",
      });
      await expect(title).toBeVisible();
      expect(
        await title.evaluate((el) => {
          const range = document.createRange();
          range.selectNodeContents(el);
          return range.getClientRects().length;
        }),
      ).toBe(1);

      const gapInRem = () =>
        toast.evaluate((el, hasBottomNav) => {
          const boundary = hasBottomNav
            ? document
                .getElementById("bottom-navigation-area")!
                .getBoundingClientRect().top
            : innerHeight;
          return (
            (boundary - el.getBoundingClientRect().bottom) /
            parseFloat(getComputedStyle(document.documentElement).fontSize)
          );
        }, mobile);
      await expect(toast).toBeInViewport({ ratio: 1 });
      await expect.poll(gapInRem).toBeCloseTo(1, 2);

      const navTop = () =>
        bottomNav.evaluate((el) => el.getBoundingClientRect().top);
      const initialNavTop = mobile ? await navTop() : 0;
      await page.evaluate(() => {
        document.documentElement.style.setProperty(
          "--shell-safe-area-bottom",
          "24px",
        );
      });
      if (mobile) {
        await expect.poll(navTop).toBeCloseTo(initialNavTop - 24, 0);
      }
      await expect.poll(gapInRem).toBeCloseTo(1, 2);
      await expect(toast).toBeInViewport({ ratio: 1 });
      // Base UI exposes the close control to assistive tech on hover or focus.
      await toast.hover();
      await expect(dismiss).toBeInViewport({ ratio: 1 });
      await dismiss.click();
      await expect(toast).toBeHidden();
    });

    test("the backdrop intercepts hits over the shell and Escape restores trigger focus", async ({
      page,
    }) => {
      const trigger = page.getByRole("button", { name: "Open actions" });
      await trigger.press("Enter");
      const modal = page.getByRole("dialog", { name: "Example actions" });
      await expect(modal).toBeVisible();

      const brand = page.locator("#top-navigation-area .shell-brand");
      await expect(brand).toBeInViewport({ ratio: 1 });
      await expect.poll(() => hitSlot(brand)).toBe("dialog-overlay");
      if (mobile) {
        const places = page.locator("#bottom-navigation-area button");
        await expect(places).toBeInViewport({ ratio: 1 });
        await expect.poll(() => hitSlot(places)).toBe("dialog-overlay");
      }

      await page.keyboard.press("Escape");
      await expect(modal).toBeHidden();
      await expect(trigger).toBeFocused();
    });

    test("scrolls inside a tall dialog to reach its last action", async ({
      page,
    }) => {
      const initialPageScroll = await page.evaluate(() => scrollY);
      const trigger = page.getByRole("button", { name: "Open review" });
      await trigger.click();
      const modal = page.getByRole("dialog", { name: "Review notes" });
      const lastAction = modal.getByRole("button", {
        name: "Mark all as read",
      });
      await expect(modal.getByRole("heading")).toBeFocused();
      await expect(modal).toBeInViewport({ ratio: 1 });
      await expect(lastAction).not.toBeInViewport();

      await modal.hover();
      await page.mouse.wheel(0, 1600);
      await expect
        .poll(() => modal.evaluate((el) => el.scrollTop))
        .toBeGreaterThan(0);
      await expect(lastAction).toBeInViewport({ ratio: 1 });
      expect(await page.evaluate(() => scrollY)).toBe(initialPageScroll);
      await lastAction.click();
      await expect(modal).toBeHidden();
      await expect(page.getByText("All notes read")).toBeVisible();
    });

    test("keeps a menu in a modal usable alongside a toast", async ({
      page,
    }) => {
      await page.getByRole("button", { name: "Show notification" }).click();
      const toast = page.locator('[data-slot="toast"]');
      await expect(toast).toBeVisible();
      await page.getByRole("button", { name: "Open actions" }).click();
      const modal = page.getByRole("dialog", { name: "Example actions" });
      await modal.getByRole("button", { name: "Actions menu" }).click();
      const item = page.getByRole("menuitem", { name: "Select example" });
      await expect(item).toBeInViewport({ ratio: 1 });
      await expect.poll(() => hitSlot(toast)).toBe("dialog-overlay");
      await item.click();
      await expect(item).toBeHidden();
      await expect(
        modal.getByText("Example selected", { exact: true }),
      ).toBeVisible();
      await expect(toast).toBeVisible();
      await page.keyboard.press("Escape");
      await expect(modal).toBeHidden();
      await toast.hover();
      await toast.getByRole("button", { name: "Dismiss notification" }).click();
      await expect(toast).toBeHidden();
    });

    test("the nested alert backdrop covers its parent dialog", async ({
      page,
    }) => {
      const trigger = page.getByRole("button", { name: "Open actions" });
      await trigger.click();
      const parent = page.getByRole("dialog", { name: "Example actions" });
      const alertTrigger = parent.getByRole("button", {
        name: "Open confirmation",
      });
      await alertTrigger.click();
      const alert = page.getByRole("alertdialog", { name: "Confirm example" });
      const cancel = alert.getByRole("button", { name: "Cancel" });
      await expect(cancel).toBeFocused();
      await expect
        .poll(() => hitSlot(page.locator('[data-slot="dialog-content"]'), 8))
        .toBe("alert-dialog-overlay");
      await cancel.click();
      await expect(alert).toBeHidden();
      await expect(alertTrigger).toBeFocused();
      await page.keyboard.press("Escape");
      await expect(parent).toBeHidden();
      await expect(trigger).toBeFocused();
    });
  });
}
