import type { Schema } from "../src/api/client";
import { files } from "../src/test/fixtures/p1";
import { checkA11y, expect, test } from "./support/mockApi";

const path = "/ui-api/v1/projects/Factory/packages/hello";
const revisionsPage = "/package/revisions/Factory/hello";
const side = { project: "Factory", package: "hello", srcmd5: "abc", rev: "2" };

test("compares a historical link revision and restores comparison state", async ({
  page,
}) => {
  await page.route(
    (url) => url.pathname === `${path}/files`,
    (route) => {
      expect(new URL(route.request().url()).searchParams.get("rev")).toBe("2");
      return route.fulfill({
        json: {
          ...files,
          files: [
            ...files.files,
            { name: "_link", md5: "abc", size: 15, mtime: 0 },
          ],
        },
      });
    },
  );
  await page.route(
    (url) =>
      url.pathname === `${path}/diff` || url.pathname === `${path}/linkdiff`,
    (route) => {
      const { pathname, searchParams } = new URL(route.request().url());
      expect(searchParams.get("rev")).toBe("2");
      const link = pathname.endsWith("/linkdiff");
      if (link) expect(searchParams.has("orev")).toBe(false);
      return route.fulfill({
        json: {
          old: {
            ...side,
            package: link ? "origin" : side.package,
            rev: searchParams.get("orev") ?? "1",
          },
          new: side,
          files: Array.from({ length: 52 }, (_, index) => ({
            state: "changed",
            oldName: `hello-${index + 1}.spec`,
            newName: `hello-${index + 1}.spec`,
            diff: "-Version: 1\n+Version: 2\n",
            lines: 2,
            shown: 2,
            binary: false,
            truncated: false,
          })),
        } satisfies Schema["PackageDiff"],
      });
    },
  );
  await page.goto(revisionsPage);
  await page.getByRole("link", { name: "Compare revision 2" }).click();
  await expect(
    page.getByText("Factory/hello · revision 1 → Factory/hello · revision 2"),
  ).toBeVisible();
  await page.getByRole("spinbutton", { name: "Base revision" }).fill("0");
  await page.getByRole("button", { name: "Compare", exact: true }).click();
  await expect(page.getByText(/Empty tree \(revision 0\)/)).toBeVisible();
  await page.getByRole("link", { name: "Linkdiff", exact: true }).click();
  await expect(page.getByText(/Factory\/origin · revision 1/)).toBeVisible();
  const pagination = page.getByRole("navigation", {
    name: "Changed files pagination",
  });
  const currentPage = pagination.getByRole("spinbutton", { name: "Page" });
  const target = page.getByRole("heading", { name: "Modified: hello-51.spec" });
  await pagination.getByRole("button", { name: "Next" }).click();
  await page
    .getByRole("navigation", { name: "Changed files" })
    .getByRole("link", { name: "hello-51.spec" })
    .click();
  await expect(page).toHaveURL(/#diff-file-51$/);
  await page.reload();
  await expect(currentPage).toHaveValue("2");
  await expect(target).toBeInViewport();
  await expect(
    page.getByRole("region", { name: "Modified: hello-51.spec" }),
  ).toContainText("+Version: 2");
  await checkA11y(page);
  await page
    .getByRole("navigation", { name: "Changed files" })
    .getByRole("link", { name: "hello-52.spec" })
    .click();
  await expect(page).toHaveURL(/#diff-file-52$/);
  await page.goBack();
  await expect(page).toHaveURL(/#diff-file-51$/);
  await expect(target).toBeInViewport();
  await page.goBack();
  await expect(page).not.toHaveURL(/#diff-file-51$/);
  await pagination.getByRole("button", { name: "Previous" }).click();
  await expect(currentPage).toHaveValue("1");
  await page.goForward();
  await expect(page).toHaveURL(/#diff-file-51$/);
  await expect(currentPage).toHaveValue("2");
  await expect(target).toBeInViewport();
  const perPage = pagination.getByRole("combobox", { name: "Per page" });
  await perPage.selectOption("25");
  await expect(currentPage).toHaveValue("3");
  await expect(target).toBeInViewport();
  await pagination.getByRole("button", { name: "Previous" }).click();
  await expect(page).not.toHaveURL(/#diff-file-51$/);
  await expect(currentPage).toHaveValue("2");
  await expect(target).toHaveCount(0);
  await perPage.selectOption("50");
  await expect(currentPage).toHaveValue("1");
  await expect(target).toHaveCount(0);
  await page.goBack();
  await expect(page.getByText(/Factory\/origin · revision 1/)).toBeVisible();
  await page.goBack();
  await expect(
    page.getByRole("spinbutton", { name: "Base revision" }),
  ).toHaveValue("0");
  await page.getByRole("link", { name: "Back to revisions" }).click();
  await expect(
    page.getByRole("link", { name: "Compare revision 2" }),
  ).toBeVisible();
});
