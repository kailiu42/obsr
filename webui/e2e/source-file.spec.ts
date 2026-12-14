import { expect, test } from "./support/mockApi";
import { files } from "../src/test/fixtures/p1";

const pkg = "/projects/Factory/packages/hello";
const api = `/ui-api/v1${pkg}`;
const file = `${pkg}/files/hello.spec`;

test("creates an empty file named new and opens it for editing", async ({
  page,
  writes,
}) => {
  writes.seedFactory();
  await page.goto(`${pkg}/files/new`);
  await page.getByLabel("Filename", { exact: true }).fill("new");
  await page.getByLabel("Commit message").fill("Start a new file");
  await page.getByRole("button", { name: "Commit files" }).click();
  await page.getByRole("link", { name: "new", exact: true }).click();
  await page.getByRole("button", { name: "Edit", exact: true }).click();
  await expect(
    page.getByRole("textbox", { name: "new", exact: true }),
  ).toHaveText("");
});

for (const reason of ["oversized", "invalid UTF-8"]) {
  test(`${reason} sources are download-only`, async ({ page, writes }) => {
    writes.seedFactory();
    const oversized = reason === "oversized";
    await page.route(`${api}/files?*`, (route) =>
      route.fulfill({
        json: {
          ...files,
          files: files.files.map((entry) => ({
            ...entry,
            size: oversized ? 2 * 1024 * 1024 + 1 : 1,
          })),
        },
      }),
    );
    let reads = 0;
    await page.route(`${api}/files/hello.spec?*`, (route) => {
      reads++;
      return route.fulfill({
        body: Buffer.from([0xff]),
        contentType: "application/octet-stream",
      });
    });
    await page.goto(file);
    await expect(
      page.getByText(/cannot be opened in the editor/),
    ).toBeVisible();
    await expect(page.getByRole("link", { name: "Download" })).toHaveAttribute(
      "href",
      `${api}/files/hello.spec?rev=2&expand=false`,
    );
    await expect(
      page.getByRole("button", { name: "Edit", exact: true }),
    ).toHaveCount(0);
    expect(reads).toBe(oversized ? 0 : 1);
  });
}

for (const code of ["stale_revision", "upload_pending"]) {
  test(`${code} keeps the draft and offers only applicable recovery`, async ({
    page,
    writes,
  }) => {
    writes.seedFactory();
    await page.route(`${api}/commits`, (route) =>
      route.fulfill({
        status: 409,
        contentType: "application/problem+json",
        json: { type: "about:blank", code, status: 409, title: "Conflict" },
      }),
    );
    await page.goto(file);
    await page.getByRole("button", { name: "Edit", exact: true }).click();
    const editor = page.getByRole("textbox", { name: "hello.spec" });
    await editor.press("ControlOrMeta+a");
    await page.keyboard.insertText("Name: draft");
    const comment = page.getByLabel("Commit message");
    await comment.fill("Keep my changes");
    await page.getByRole("button", { name: "Save", exact: true }).click();
    const stale = code === "stale_revision";
    await expect(page.getByRole("alert")).toContainText(
      stale ? "newer revision" : "osc",
    );
    await expect(editor).toHaveText("Name: draft");
    await expect(comment).toHaveValue("Keep my changes");
    const reload = page.getByRole("button", { name: "Reload latest" });
    if (stale) {
      await reload.click();
      await expect(editor).toHaveText("Name: hello");
    } else {
      await expect(reload).toHaveCount(0);
    }
  });
}
