import { expect, test } from "./support/mockApi";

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
