import { readFile } from "node:fs/promises";
import type { Schema } from "../src/api/client";
import { anonymous } from "../src/test/fixtures";
import { checkA11y, expect, test } from "./support/mockApi";

const apiPath = "/ui-api/v1/projects/Factory/key";
const keyPage = "/project/key/Factory";
const armored =
  "-----BEGIN PGP PUBLIC KEY BLOCK-----\r\n\r\ncHVibGljIGtleQ==\r\n-----END PGP PUBLIC KEY BLOCK-----\r\n";
const own = {
  source: "project",
  source_project: "Factory",
  fingerprint: "0123456789abcdef0123456789abcdef01234567",
  algorithm: "rsa",
  expires_at: 1893456000,
  armored,
} satisfies Schema["PublicProjectKey"];
const replacement = "fedcba9876543210fedcba9876543210fedcba98";
const ancestor = {
  ...own,
  source: "ancestor",
  source_project: "Base",
  fingerprint: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
  expires_at: null,
} satisfies Schema["PublicProjectKey"];
const readOnly = { create: false, extend: false, delete: false };

test("generates, downloads, extends, replaces and retires a project's signing key", async ({
  page,
}) => {
  let key: Schema["PublicProjectKey"] | null = null;
  const writes: unknown[] = [];
  await page.route(apiPath, async (route) => {
    const request = route.request();
    if (request.method() === "GET") {
      return route.fulfill({
        json: {
          key,
          permissions: {
            create: true,
            extend: key?.source === "project",
            delete: key?.source === "project",
          },
        } satisfies Schema["ProjectKeyResponse"],
      });
    }
    if (request.method() === "DELETE") {
      writes.push("delete");
      key = ancestor;
    } else {
      const body: Schema["ProjectKeyEdit"] = request.postDataJSON();
      writes.push(body);
      key =
        body.action === "extend"
          ? { ...own, expires_at: 1896048000 }
          : key
            ? { ...own, fingerprint: replacement }
            : own;
    }
    await route.fulfill({ status: 204 });
  });

  await page.goto("/project/show/Factory");
  await page.getByRole("link", { name: "Signing Key", exact: true }).click();
  await expect(page).toHaveURL(keyPage);
  await expect(
    page.getByText("No signing key is available for this project."),
  ).toBeVisible();
  const downloadKey = page.getByRole("button", {
    name: "Download public key (.asc)",
  });
  const generateKey = page.getByRole("button", {
    name: "Generate signing key",
  });
  const extendKey = page.getByRole("button", { name: "Extend signing key" });
  const replaceKey = page.getByRole("button", { name: "Replace signing key" });
  const deleteKey = page.getByRole("button", { name: "Delete signing key" });
  await expect(downloadKey).toHaveCount(0);
  await generateKey.click();
  const generate = page.getByRole("alertdialog", {
    name: "Generate signing key",
  });
  await expect(generate).toHaveAccessibleDescription(
    /create a key for this project/i,
  );
  await expect(generate.getByRole("button", { name: "Cancel" })).toBeFocused();
  expect(writes).toEqual([]);
  await generate.getByRole("button", { name: "Generate signing key" }).click();
  await expect(page.getByText("This project’s own key")).toBeVisible();
  await expect(page.getByText(own.fingerprint)).toBeVisible();
  await expect(page.getByText(own.algorithm, { exact: true })).toBeVisible();
  await expect(page.locator("time")).toHaveAttribute(
    "datetime",
    "2030-01-01T00:00:00.000Z",
  );
  await checkA11y(page);
  const [download] = await Promise.all([
    page.waitForEvent("download"),
    downloadKey.click(),
  ]);
  expect(download.suggestedFilename()).toBe("Factory.asc");
  expect(await readFile(await download.path())).toEqual(Buffer.from(armored));

  await extendKey.click();
  const extend = page.getByRole("alertdialog", { name: "Extend signing key" });
  const days = extend.getByRole("spinbutton", {
    name: "Days to extend (optional)",
  });
  await expect(extend.getByRole("button", { name: "Cancel" })).toBeFocused();
  await days.fill("100000");
  await extend.getByRole("button", { name: "Extend signing key" }).click();
  await expect(days).toBeFocused();
  expect(writes).toEqual([{ action: "create" }]);
  await days.fill("30");
  await extend.getByRole("button", { name: "Extend signing key" }).click();
  await expect(page.getByText("Signing key extended.")).toBeVisible();
  await expect(page.locator("time")).toHaveAttribute(
    "datetime",
    "2030-01-31T00:00:00.000Z",
  );

  await replaceKey.click();
  const replace = page.getByRole("alertdialog", {
    name: "Replace signing key",
  });
  await expect(replace.getByRole("button", { name: "Cancel" })).toBeFocused();
  await checkA11y(page);
  await page.keyboard.press("Escape");
  await expect(replace).toBeHidden();
  await expect(replaceKey).toBeFocused();
  expect(writes).toEqual([
    { action: "create" },
    { action: "extend", days: 30 },
  ]);
  await replaceKey.click();
  await replace.getByRole("button", { name: "Replace signing key" }).click();
  await expect(page.getByText(replacement)).toBeVisible();

  await deleteKey.click();
  const retire = page.getByRole("alertdialog", { name: "Delete signing key" });
  await expect(retire.getByRole("button", { name: "Cancel" })).toBeFocused();
  expect(writes).toEqual([
    { action: "create" },
    { action: "extend", days: 30 },
    { action: "create" },
  ]);
  await retire.getByRole("button", { name: "Delete signing key" }).click();
  await expect(page.getByText("Signing key deleted.")).toBeVisible();
  await expect(page.getByText("Inherited from Base")).toBeVisible();
  await expect(page.getByText(ancestor.fingerprint)).toBeVisible();
  await expect(page.getByText("Never expires")).toBeVisible();
  await expect(replaceKey).toHaveCount(0);
  await expect(extendKey).toHaveCount(0);
  await expect(deleteKey).toHaveCount(0);
  await expect(generateKey).toBeVisible();
  expect(writes.at(-1)).toBe("delete");
});

test("blocks generation from a cached response while checking for an existing key", async ({
  page,
}) => {
  let key: Schema["PublicProjectKey"] | null = null;
  let refresh = Promise.resolve();
  const writes: unknown[] = [];
  await page.route(apiPath, async (route) => {
    const request = route.request();
    if (request.method() === "GET") {
      await refresh;
      return route.fulfill({
        json: {
          key,
          permissions: { create: true, extend: !!key, delete: !!key },
        } satisfies Schema["ProjectKeyResponse"],
      });
    }
    writes.push(request.postDataJSON());
    key = { ...own, fingerprint: replacement };
    await route.fulfill({ status: 204 });
  });

  await page.goto(keyPage);
  const generateKey = page.getByRole("button", {
    name: "Generate signing key",
  });
  await expect(generateKey).toBeEnabled();
  await page.getByRole("link", { name: "Overview", exact: true }).click();
  key = own;
  let finishRefresh!: () => void;
  refresh = new Promise<void>((resolve) => {
    finishRefresh = resolve;
  });
  try {
    await page.getByRole("link", { name: "Signing Key", exact: true }).click();
    await expect(generateKey).toBeDisabled();
    expect(writes).toEqual([]);
  } finally {
    finishRefresh();
  }

  await expect(page.getByText(own.fingerprint)).toBeVisible();
  await page.getByRole("button", { name: "Replace signing key" }).click();
  const replace = page.getByRole("alertdialog", {
    name: "Replace signing key",
  });
  await expect(replace).toHaveAccessibleDescription(
    /will replace the signing key owned by this project/i,
  );
  expect(writes).toEqual([]);
  await replace.getByRole("button", { name: "Replace signing key" }).click();
  await expect(page.getByText(replacement)).toBeVisible();
  expect(writes).toEqual([{ action: "create" }]);
});

test("requires a fresh delete confirmation when the key changes on the server", async ({
  page,
}) => {
  let key = own;
  const deletes: string[] = [];
  await page.route(apiPath, (route) => {
    if (route.request().method() === "GET") {
      return route.fulfill({
        json: {
          key: deletes.length ? null : key,
          permissions: { create: true, extend: true, delete: true },
        } satisfies Schema["ProjectKeyResponse"],
      });
    }
    expect(route.request().method()).toBe("DELETE");
    deletes.push(key.fingerprint);
    return route.fulfill({ status: 204 });
  });

  await page.goto(keyPage);
  const trigger = page
    .getByRole("main")
    .getByRole("button", { name: "Delete signing key", exact: true });
  const dialog = page.getByRole("alertdialog", { name: "Delete signing key" });
  const submit = dialog.getByRole("button", { name: "Delete signing key" });
  await trigger.click();
  await expect(dialog.getByText(own.fingerprint)).toBeVisible();
  key = { ...own, fingerprint: replacement };
  await submit.click();
  await expect(dialog.getByRole("alert")).toContainText("have changed");
  await expect(submit).toBeDisabled();
  expect(deletes).toEqual([]);

  await dialog.getByRole("button", { name: "Cancel" }).click();
  await expect(dialog).toBeHidden();
  await expect(trigger).toBeFocused();
  await trigger.press("Enter");
  await expect(dialog.getByText(replacement)).toBeVisible();
  await submit.click();
  await expect(dialog).toBeHidden();
  await expect(
    page.getByRole("heading", { name: "Signing Key", exact: true }),
  ).toBeFocused();
  expect(deletes).toEqual([replacement]);
});

test("shows the global fallback key without write controls when signed out", async ({
  page,
}) => {
  await page.route("/ui-api/v1/session", (route) =>
    route.fulfill({ json: anonymous }),
  );
  await page.route(apiPath, (route) =>
    route.fulfill({
      json: {
        key: { ...own, source: "global", source_project: null },
        permissions: readOnly,
      } satisfies Schema["ProjectKeyResponse"],
    }),
  );
  await page.goto(keyPage);
  await expect(page.getByText("Global fallback key")).toBeVisible();
  await expect(
    page.getByRole("button", { name: "Download public key (.asc)" }),
  ).toBeVisible();
  await expect(
    page.getByRole("button", {
      name: /generate|replace|extend|delete signing key/i,
    }),
  ).toHaveCount(0);
});

test("keeps a denied retirement in place and withdraws controls after refreshing permissions", async ({
  page,
}) => {
  let permissions = { create: true, extend: true, delete: true };
  await page.route(apiPath, (route) => {
    if (route.request().method() === "GET") {
      return route.fulfill({
        json: { key: own, permissions } satisfies Schema["ProjectKeyResponse"],
      });
    }
    permissions = readOnly;
    return route.fulfill({
      status: 403,
      contentType: "application/problem+json",
      json: {
        type: "about:blank",
        title: "Permission denied",
        status: 403,
        code: "forbidden",
      } satisfies Schema["Problem"],
    });
  });
  await page.goto(keyPage);
  await page.getByRole("button", { name: "Delete signing key" }).click();
  const retire = page.getByRole("alertdialog", { name: "Delete signing key" });
  const submit = retire.getByRole("button", { name: "Delete signing key" });
  await submit.click();
  await expect(retire.getByRole("alert")).toContainText(
    "You do not have permission to perform this action.",
  );
  await expect(submit).toBeDisabled();
  await retire.getByRole("button", { name: "Cancel" }).click();
  await expect(retire).toBeHidden();
  const main = page.getByRole("main");
  await expect(main.getByText(own.fingerprint, { exact: true })).toBeVisible();
  await expect(
    main.getByRole("button", { name: /replace|extend|delete signing key/i }),
  ).toHaveCount(0);
  await expect(page).toHaveURL(keyPage);
});
