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
          files: [
            {
              state: "changed",
              oldName: "hello.spec",
              newName: "hello.spec",
              diff: "-Version: 1\n+Version: 2\n",
              lines: 2,
              shown: 2,
              binary: false,
              truncated: false,
            },
          ],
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
  await page
    .getByRole("navigation", { name: "Changed files" })
    .getByRole("link", { name: "hello.spec" })
    .click();
  await expect(page).toHaveURL(/#diff-file-1$/);
  await page.reload();
  await expect(
    page.getByRole("region", { name: "Modified: hello.spec" }),
  ).toContainText("+Version: 2");
  await checkA11y(page);
  await page.goBack();
  await expect(page).not.toHaveURL(/#diff-file-1$/);
  await page.goBack();
  await expect(
    page.getByRole("spinbutton", { name: "Base revision" }),
  ).toHaveValue("0");
  await page.getByRole("link", { name: "Back to revisions" }).click();
  await expect(
    page.getByRole("link", { name: "Compare revision 2" }),
  ).toBeVisible();
});
