import { anonymous, authenticated } from "../src/test/fixtures";
import {
  packageList,
  packages,
  pkg,
  project,
  projects,
} from "../src/test/fixtures/p1";
import { checkA11y, expect, test } from "./support/mockApi";
import { computedColors } from "./support/visual";

const projectPath = `/project/show/${project.name}`;
const packagePath = `/package/show/${project.name}/${pkg.name}`;
const projectApi = `/ui-api/v1/projects/${project.name}`;
const packageApi = `${projectApi}/packages/${pkg.name}`;

const resources = [
  {
    kind: "project",
    overview: projectPath,
    from: "/project?all=true",
    destination: "/project",
    path: projectApi,
    list: "/ui-api/v1/projects",
    listing: projects,
    detail: project,
    dependency: "repo_dependency",
    reason: "repository depends on this project",
  },
  {
    kind: "package",
    overview: packagePath,
    from: projectPath,
    destination: projectPath,
    path: packageApi,
    list: `${projectApi}/packages`,
    listing: packages,
    detail: pkg,
    dependency: "delete_error",
    reason: "development reference to this resource",
  },
] as const;

for (const resource of resources) {
  test(`cancels, reports a dependency, and replaces history after deleting a ${resource.kind}`, async ({
    page,
  }) => {
    const name = resource.detail.name;
    let deleted = false;
    let completeDelete!: () => void;
    const pendingDelete = new Promise<void>((resolve) => {
      completeDelete = resolve;
    });
    const deletes: { params: [string, string][]; csrf: string | undefined }[] =
      [];
    await page.route(
      (url) => url.pathname === resource.list,
      (route) =>
        route.fulfill({
          json:
            resource.kind === "package"
              ? packageList(
                  new URL(route.request().url()).searchParams,
                  deleted ? [] : resource.listing.items,
                )
              : deleted
                ? { ...resource.listing, items: [] }
                : resource.listing,
        }),
    );
    await page.route(
      (url) => url.pathname === resource.path,
      async (route) => {
        const request = route.request();
        if (request.method() === "GET") {
          if (deleted) return route.fulfill({ status: 404 });
          return route.fulfill({
            json: {
              ...resource.detail,
              permissions: { ...resource.detail.permissions, delete: true },
            },
          });
        }
        expect(request.method()).toBe("DELETE");
        deletes.push({
          params: [...new URL(request.url()).searchParams.entries()],
          csrf: request.headers()["x-csrf-token"],
        });
        if (deletes.length === 1) {
          return route.fulfill({
            status: 400,
            contentType: "application/problem+json",
            json: {
              type: "about:blank",
              status: 400,
              code: resource.dependency,
              title: `A ${resource.kind} dependency prevents deletion`,
            },
          });
        }
        await pendingDelete;
        deleted = true;
        await route.fulfill({ status: 204 });
      },
    );

    await page.goto(resource.from);
    const link = page
      .getByRole("main")
      .getByRole("link", { name, exact: true });
    await link.click();
    await expect(page).toHaveURL(resource.overview);
    const action = `Delete ${resource.kind}`;
    const trigger = page.getByRole("button", { name: action, exact: true });
    const modal = page.getByRole("alertdialog", { name: `${action}?` });
    const cancel = modal.getByRole("button", { name: "Cancel" });
    const confirm = modal.getByRole("button", { name: action, exact: true });
    const confirmation = modal.getByLabel(`Type ${name} to confirm`);
    const comment = modal.getByRole("textbox", { name: "Reason (optional)" });

    await trigger.press("Enter");
    await expect(cancel).toBeFocused();
    await expect(confirm).toBeDisabled();
    await confirmation.fill(`${name} `);
    await expect(confirm).toBeDisabled();
    await confirmation.press("Enter");
    expect(deletes).toEqual([]);
    await confirmation.fill(name);
    const { danger } = await computedColors(page, { danger: "--destructive" });
    await expect(confirm).toHaveCSS("background-color", danger);
    await comment.fill("Discard this draft");
    await checkA11y(page);
    await page.keyboard.press("Escape");
    await expect(modal).toBeHidden();
    await expect(trigger).toBeFocused();
    expect(deletes).toEqual([]);

    await trigger.click();
    await expect(confirmation).toHaveValue("");
    await expect(comment).toHaveValue("");
    await confirmation.fill(name);
    await confirm.click();
    await expect(modal.getByRole("alert")).toContainText(resource.reason);
    await expect(page).toHaveURL(resource.overview);
    await expect(confirmation).toHaveValue(name);
    expect(deletes).toEqual([{ params: [], csrf: authenticated.csrf_token }]);

    await comment.fill("Retire & archive");
    try {
      await confirm.click();
      await expect(modal.getByRole("status")).toHaveText(
        `Deleting ${resource.kind}…`,
      );
      await expect(confirm).toBeDisabled();
      await expect(cancel).toBeDisabled();
      await page.keyboard.press("Escape");
      await expect(modal).toBeVisible();
      await expect.poll(() => deletes.length).toBe(2);
      await expect(page).toHaveURL(resource.overview);
    } finally {
      completeDelete();
    }
    await expect(page).toHaveURL(resource.destination);
    await expect(modal).toBeHidden();
    await expect(link).toHaveCount(0);
    expect(deletes).toEqual([
      { params: [], csrf: authenticated.csrf_token },
      {
        params: [["comment", "Retire & archive"]],
        csrf: authenticated.csrf_token,
      },
    ]);
    await page.goBack();
    await expect(page).toHaveURL(resource.from);
    await expect(link).toHaveCount(0);
  });
}

for (const { width, height, mobile } of [
  { width: 390, height: 844, mobile: true },
  { width: 1280, height: 800, mobile: false },
]) {
  test(`cancels the delete confirmation and recovers shell navigation at ${width}px`, async ({
    page,
  }) => {
    await page.setViewportSize({ width, height });
    await page.route(
      (url) => url.pathname === packageApi,
      (route) => {
        expect(route.request().method()).toBe("GET");
        return route.fulfill({
          json: { ...pkg, permissions: { ...pkg.permissions, delete: true } },
        });
      },
    );
    await page.goto(packagePath);
    const trigger = page.getByRole("button", { name: "Delete package" });
    await trigger.press("Enter");
    const modal = page.getByRole("alertdialog", { name: "Delete package?" });
    const cancel = modal.getByRole("button", { name: "Cancel" });
    await expect(cancel).toBeFocused();

    const shellTargets = [page.locator("#top-navigation-area .shell-brand")];
    if (mobile) {
      shellTargets.push(page.locator("#bottom-navigation-area button"));
    }
    for (const target of shellTargets) {
      await expect(target).toBeInViewport({ ratio: 1 });
      await expect
        .poll(() =>
          target.evaluate((el) => {
            const { x, y, width, height } = el.getBoundingClientRect();
            return Boolean(
              document
                .elementFromPoint(x + width / 2, y + height / 2)
                ?.closest('[data-slot="alert-dialog-portal"]'),
            );
          }),
        )
        .toBe(true);
    }
    await cancel.click();
    await expect(modal).toBeHidden();
    await expect(trigger).toBeFocused();
    await expect(page).toHaveURL(packagePath);

    const site = page.getByRole("navigation", { name: "Site", exact: true });
    if (mobile) {
      await site.getByRole("button", { name: "Menu", exact: true }).click();
    }
    await site.getByRole("link", { name: "Projects", exact: true }).click();
    await expect(page).toHaveURL("/project");
  });
}

for (const { label, session, permission } of [
  { label: "anonymous visitors", session: anonymous, permission: true },
  {
    label: "signed-in users without permission",
    session: authenticated,
    permission: false,
  },
]) {
  test(`hides project and package deletion from ${label}`, async ({ page }) => {
    await page.route("/ui-api/v1/session", (route) =>
      route.fulfill({ json: session }),
    );
    for (const { overview, path, detail, kind } of resources) {
      await page.route(
        (url) => url.pathname === path,
        (route) =>
          route.fulfill({
            json: {
              ...detail,
              permissions: { ...detail.permissions, delete: permission },
            },
          }),
      );
      await page.goto(overview);
      await expect(
        page.getByRole("heading", { name: detail.name, exact: true }),
      ).toBeVisible();
      await expect(
        page.getByRole("button", { name: `Delete ${kind}`, exact: true }),
      ).toHaveCount(0);
    }
  });
}

test("withdraws package deletion if permission is revoked while the dialog is open", async ({
  page,
}) => {
  let canDelete = true;
  await page.route(
    (url) => url.pathname === packageApi,
    (route) => {
      if (route.request().method() === "GET") {
        return route.fulfill({
          json: {
            ...pkg,
            permissions: { ...pkg.permissions, delete: canDelete },
          },
        });
      }
      canDelete = false;
      return route.fulfill({
        status: 403,
        contentType: "application/problem+json",
        json: {
          type: "about:blank",
          status: 403,
          code: "delete_package_no_permission",
          title: "Permission denied",
        },
      });
    },
  );

  await page.goto(packagePath);
  const trigger = page.getByRole("button", {
    name: "Delete package",
    exact: true,
  });
  await trigger.click();
  const modal = page.getByRole("alertdialog", { name: "Delete package?" });
  await modal.getByLabel(`Type ${pkg.name} to confirm`).fill(pkg.name);
  const deletion = modal.getByRole("button", { name: "Delete package" });
  await deletion.click();
  await expect(modal.getByRole("alert")).toContainText("permission");
  await expect(deletion).toHaveCount(0);
  await modal.getByRole("button", { name: "Cancel" }).click();
  await expect(trigger).toHaveCount(0);
  await expect(page).toHaveURL(packagePath);
});
