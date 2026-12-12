import { checkA11y, expect, test } from "./support/mockApi";

const project = "/ui-api/v1/projects/Factory";
const meta = `${project}/meta`;

test("saving project metadata refreshes metadata, overview with repositories and results, not packages", async ({
  page,
}) => {
  // Visit Overview first so both packages and results have live cache entries.
  await page.goto("/project/show/Factory");
  await page.getByRole("link", { name: "Meta", exact: true }).click();
  const editor = page.getByRole("textbox", { name: "Project metadata" });
  await expect(editor).toHaveAttribute("aria-readonly", "true");
  await page.getByRole("button", { name: "Edit" }).click();
  const content = '<project name="Factory"><title>Updated</title></project>';
  await editor.press("ControlOrMeta+a");
  await page.keyboard.insertText(content);
  await expect(editor).toHaveText(content);
  await checkA11y(page);

  const reads: string[] = [];
  page.on("request", (request) => {
    const { pathname } = new URL(request.url());
    if (request.method() === "GET" && pathname.startsWith(project))
      reads.push(pathname);
  });
  await page.getByRole("button", { name: "Save" }).click();
  await expect(page.getByText("Changes saved")).toBeVisible();
  await expect(editor).toHaveAttribute("aria-readonly", "true");
  await expect(editor).toHaveText(content);
  expect(reads.sort()).toEqual([project, meta, `${project}/results`]);
});

test("server validation details are visible alongside the editable draft", async ({
  page,
}) => {
  const detail = "Missing closing tag for project.";
  await page.route(meta, (route) =>
    route.request().method() === "PUT"
      ? route.fulfill({
          status: 400,
          contentType: "application/problem+json",
          json: {
            type: "about:blank",
            title: "Invalid XML",
            status: 400,
            code: "invalid_meta",
            detail,
          },
        })
      : route.fallback(),
  );
  await page.goto("/projects/Factory/meta");
  await page.getByRole("button", { name: "Edit" }).click();
  const editor = page.getByRole("textbox", { name: "Project metadata" });
  await editor.press("ControlOrMeta+a");
  await page.keyboard.insertText("<project>");
  await page.getByRole("button", { name: "Save" }).click();
  await expect(page.getByRole("alert")).toHaveText(detail);
  await expect(editor).toBeEditable();
  await expect(editor).toHaveText("<project>");
});

for (const [path, name, content] of [
  ["/projects/Factory/prjconf", "Project configuration", "Macros:"],
  [
    "/projects/Factory/packages/hello/meta",
    "Package metadata",
    '<package name="hello"/>',
  ],
] as const) {
  test(`${name} opens read-only and allows editing`, async ({ page }) => {
    await page.goto(path);
    const editor = page.getByRole("textbox", { name });
    await expect(editor).toHaveText(content);
    await expect(editor).toHaveAttribute("aria-readonly", "true");
    await page.getByRole("button", { name: "Edit" }).click();
    await expect(editor).toBeEditable();
    await editor.hover();
    await checkA11y(page);
    await page.getByRole("button", { name: "Cancel" }).hover();
    await checkA11y(page);
  });
}
