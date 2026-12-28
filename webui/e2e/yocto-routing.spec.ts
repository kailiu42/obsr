import { project } from "../src/test/fixtures/p1";
import { expect, test } from "./support/mockApi";

const factory = "/ui-api/v1/projects/Factory";

for (const role of ["layer", "bitbake"] as const) {
  test(`${role} retains metadata and permission management without source edits`, async ({
    page,
    writes,
  }) => {
    writes.seedFactory();
    await page.route(
      (url) => url.pathname === factory,
      (route) =>
        route.fulfill({
          json: {
            ...project,
            permissions: { ...project.permissions, delete: true },
          },
        }),
    );
    await page.route(`${factory}/yocto`, (route) =>
      route.fulfill({ json: { role } }),
    );
    await page.goto("/project/show/Factory");
    const projectTabs = page.getByRole("navigation", {
      name: "Project",
      exact: true,
    });
    await expect(
      projectTabs.getByRole("link", { name: "Users & Roles" }),
    ).toHaveAttribute("href", "/project/roles/Factory");
    await page
      .getByRole("button", { name: "Delete project", exact: true })
      .click();
    const deletion = page.getByRole("alertdialog", { name: "Delete project?" });
    await expect(deletion).toBeVisible();
    await deletion.getByRole("button", { name: "Cancel" }).click();
    await expect(
      page.getByRole("link", { name: "Create Package" }),
    ).toHaveCount(0);
    await expect(
      page.getByRole("button", { name: "Trigger Rebuild" }),
    ).toHaveCount(0);

    await projectTabs.getByRole("link", { name: "Meta", exact: true }).click();
    await page.getByRole("button", { name: "Edit", exact: true }).click();
    await expect(
      page.getByRole("textbox", { name: "Project metadata" }),
    ).toBeEditable();

    await page.goto("/package/show/Factory/hello");
    const packageTabs = page.getByRole("navigation", {
      name: "Package",
      exact: true,
    });
    await expect(
      packageTabs.getByRole("link", { name: "Users & Roles" }),
    ).toHaveAttribute("href", "/package/roles/Factory/hello");
    await expect(page.getByRole("link", { name: "Add File" })).toHaveCount(0);
    await expect(
      page.getByRole("button", { name: "Delete hello.spec" }),
    ).toHaveCount(0);
    await packageTabs.getByRole("link", { name: "Meta", exact: true }).click();
    await page.getByRole("button", { name: "Edit", exact: true }).click();
    await expect(
      page.getByRole("textbox", { name: "Package metadata" }),
    ).toBeEditable();
  });

  test(`${role} hides package flags and guards the direct route`, async ({
    page,
  }) => {
    await page.route(`${factory}/yocto`, (route) =>
      route.fulfill({ json: { role } }),
    );
    let flagRequests = 0;
    await page.route(`${factory}/packages/hello/flags`, (route) => {
      flagRequests++;
      return route.fulfill({ json: { flags: [] } });
    });
    await page.goto("/package/flags/Factory/hello");
    await expect(page).toHaveURL("/package/show/Factory/hello");
    const tabs = page.getByRole("navigation", {
      name: "Package",
      exact: true,
    });
    await expect(
      tabs.getByRole("link", { name: "Users & Roles" }),
    ).toBeVisible();
    await expect(
      tabs.getByRole("link", { name: "Flags", exact: true }),
    ).toHaveCount(0);
    expect(flagRequests).toBe(0);
  });
}

test("installing a Layer refreshes its metadata and saves using the new ETag", async ({
  page,
}) => {
  let role: "layer" | null = null;
  const before = '<project name="Factory"/>';
  const after = '<project name="Factory"><repository name="layer"/></project>';
  await page.route(`${factory}/yocto`, (route) => {
    if (route.request().method() === "PUT") role = "layer";
    return route.fulfill({ json: { role } });
  });
  await page.route(`${factory}/meta`, (route) =>
    route.fulfill({
      json: { content: role ? after : before },
      headers: { ETag: role ? '"layer-meta"' : '"initial-meta"' },
    }),
  );
  await page.goto("/projects/Factory/meta");
  const editor = page.getByRole("textbox", { name: "Project metadata" });
  await expect(editor).toHaveText(before);
  await page.getByRole("radio", { name: "Layer", exact: true }).check();
  await page.getByRole("button", { name: "Set Yocto role" }).click();
  await page
    .getByRole("alertdialog")
    .getByRole("button", { name: "Set Yocto role" })
    .click();
  await expect(editor).toHaveText(after);
  await page.getByRole("button", { name: "Edit", exact: true }).click();
  const write = page.waitForRequest(
    (request) =>
      request.method() === "PUT" &&
      new URL(request.url()).pathname === `${factory}/meta`,
  );
  await page.getByRole("button", { name: "Save", exact: true }).click();
  expect((await write).headers()["if-match"]).toBe('"layer-meta"');
  await expect(page.getByText("Changes saved")).toBeVisible();
});

test("a Layer maintainer cannot open the project or package source creation forms", async ({
  page,
  writes,
}) => {
  writes.seedFactory();
  await page.route("/ui-api/v1/projects/Factory/yocto", (route) =>
    route.fulfill({ json: { role: "layer" } }),
  );

  await page.goto("/package/new/Factory");
  await expect(page).toHaveURL("/project/show/Factory");
  await expect(
    page.getByRole("heading", { name: "Packages", exact: true }),
  ).toBeVisible();
  await expect(page.getByRole("link", { name: "Create Package" })).toHaveCount(
    0,
  );
  await expect(page.getByRole("dialog")).toHaveCount(0);

  await page.goto("/projects/Factory/packages/hello/files/new");
  await expect(page).toHaveURL("/package/show/Factory/hello");
  await expect(
    page
      .getByRole("navigation", { name: "Package", exact: true })
      .getByRole("link", { name: "Snapshots" }),
  ).toBeVisible();
  await expect(page.getByRole("dialog")).toHaveCount(0);
});

test("an unavailable Yocto role does not block an ordinary project's overview", async ({
  page,
  writes,
}) => {
  writes.seedFactory();
  await page.route("/ui-api/v1/projects/Factory/yocto", (route) =>
    route.fulfill({ status: 503 }),
  );
  await page.goto("/project/show/Factory");
  await expect(
    page.getByRole("link", { name: "Create Package" }),
  ).toBeVisible();
  const tabs = page.getByRole("navigation", { name: "Project", exact: true });
  await expect(
    tabs.getByRole("link", { name: "Project Config" }),
  ).toBeVisible();
  await expect(tabs.getByRole("link", { name: "Yocto Config" })).toHaveCount(0);
});
