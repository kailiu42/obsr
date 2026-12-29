import { expectHighlight } from "./support/editor";
import { checkA11y, expect, test } from "./support/mockApi";

const project = "/ui-api/v1/projects/Factory";
const meta = `${project}/meta`;

test("saving project metadata refreshes metadata, overview with repositories and results, not packages", async ({
  page,
}) => {
  // Visit Overview first so both packages and results have live cache entries.
  await page.goto("/project/show/Factory");
  await expect(
    page.getByRole("columnheader", { name: "Status" }),
  ).toBeVisible();
  await page.getByRole("link", { name: "Meta", exact: true }).click();
  const editor = page.getByRole("textbox", { name: "Project metadata" });
  await expect(editor).toHaveAttribute("aria-readonly", "true");
  await expectHighlight(editor, "project", "name", '"Factory"');
  await page.getByRole("button", { name: "Edit" }).click();
  await expect(editor).toBeEditable();
  await expectHighlight(editor, "project", "name", '"Factory"');
  const content = '<project name="Factory"><title>Updated</title></project>';
  await editor.press("ControlOrMeta+a");
  await page.keyboard.insertText(content);
  await expect(editor).toHaveText(content);
  await expectHighlight(editor, "title");
  await expect(
    page
      .getByRole("form", { name: "SCC convergence policy", exact: true })
      .getByLabel("Mode", { exact: true }),
  ).toHaveValue("legacy");
  await checkA11y(page);

  const reads: string[] = [];
  page.on("request", (request) => {
    const { pathname } = new URL(request.url());
    if (request.method() === "GET" && pathname.startsWith(project))
      reads.push(pathname);
  });
  await page.getByRole("button", { name: "Save", exact: true }).click();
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
  await page.getByRole("button", { name: "Save", exact: true }).click();
  await expect(page.getByRole("alert")).toHaveText(detail);
  await expect(editor).toBeEditable();
  await expect(editor).toHaveText("<project>");
});

const prjconf = [
  "# Build settings",
  "Prefer: hello",
  "Macros:",
  "%_target %{_arch}",
  ":Macros",
].join("\n");

for (const [path, name, content, tokens] of [
  [
    "/projects/Factory/prjconf",
    "Project configuration",
    prjconf,
    ["# Build settings", "Prefer:", "Macros:", "%{_arch}", ":Macros"],
  ],
  [
    "/projects/Factory/packages/hello/meta",
    "Package metadata",
    '<package name="hello"/>',
    ["package", '"hello"'],
  ],
] as const) {
  test(`${name} stays highlighted when editing`, async ({ page }) => {
    if (content === prjconf)
      await page.route(`${project}/prjconf`, (route) =>
        route.fulfill({ json: { content }, headers: { ETag: '"v1"' } }),
      );
    await page.goto(path);
    const editor = page.getByRole("textbox", { name });
    await expect(editor).toHaveText(content, { useInnerText: true });
    await expect(editor).toHaveAttribute("aria-readonly", "true");
    await expectHighlight(editor, ...tokens);
    const edit = page.getByRole("button", { name: "Edit" });
    await edit.press("Enter");
    await expect(editor).toBeEditable();
    await expectHighlight(editor, ...tokens);
    await editor.hover();
    await checkA11y(page);
    const cancel = page.getByRole("button", { name: "Cancel" });
    await cancel.hover();
    await checkA11y(page);
    await editor.press("ControlOrMeta+a");
    await page.keyboard.insertText("Unsaved draft");
    await expect(editor).toHaveText("Unsaved draft");
    await cancel.press("Enter");
    await expect(edit).toBeFocused();
    await expect(editor).toHaveAttribute("aria-readonly", "true");
    await expect(editor).toHaveText(content, { useInnerText: true });
  });
}
