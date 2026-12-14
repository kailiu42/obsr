import type { Page } from "@playwright/test";
import { type Schema } from "../src/api/client";
import { anonymous, authenticated } from "../src/test/fixtures";
import { project } from "../src/test/fixtures/p1";
import { checkA11y, expect, test } from "./support/mockApi";

const projectPath = "/ui-api/v1/projects/Factory";
const flagsPath = `${projectPath}/flags`;
const rolesPath = `${projectPath}/roles`;
const packageRolesPath = `${projectPath}/packages/hello/roles`;

const broadRules = [
  { kind: "build", state: "disable", repository: null, arch: null },
  { kind: "build", state: "disable", repository: null, arch: "x86_64" },
  { kind: "build", state: "enable", repository: "standard", arch: null },
] satisfies Schema["BuildRule"][];

const targetRule = {
  kind: "build",
  state: "disable",
  repository: "standard",
  arch: "x86_64",
} as const;

const initialRoles = {
  users: [
    { login: "alice", role: "maintainer" },
    { login: "alice", role: "reader" },
  ],
  groups: [{ title: "release-team", role: "bugowner" }],
} satisfies Schema["RoleBindings"];

async function mockProjection<
  T extends Schema["BuildRules"] | Schema["RoleBindings"],
>(page: Page, path: string, body: T) {
  let version = 1;
  let etag = `"projection-${version}"`;
  const writes: { etag: string | undefined; body: T }[] = [];
  await page.route(path, async (route) => {
    const request = route.request();
    if (request.method() === "PUT") {
      const headers = request.headers();
      expect(headers["x-csrf-token"]).toBe(authenticated.csrf_token);
      const received = request.postDataJSON() as T;
      writes.push({ etag: headers["if-match"], body: received });
      if (headers["if-match"] !== etag) {
        await route.fulfill({
          status: 412,
          contentType: "application/problem+json",
          json: {
            status: 412,
            type: "about:blank",
            code: "precondition_failed",
            title: "Precondition failed",
          },
        });
        return;
      }
      body = received;
      etag = `"projection-${++version}"`;
    }
    await route.fulfill({ json: body, headers: { ETag: etag } });
  });
  return {
    writes,
    replace(next: T) {
      body = next;
      etag = `"projection-${++version}"`;
    },
  };
}

test("updates target flags without rewriting broader rules", async ({
  page,
}) => {
  const state = await mockProjection(page, flagsPath, {
    flags: [...broadRules, targetRule],
  } satisfies Schema["BuildRules"]);
  await page.goto("/repositories/Factory");
  const matrix = page.getByRole("table", {
    name: "Project build flag overrides by target",
  });
  const target = matrix.getByRole("row", { name: /standard \/ x86_64/ });
  await expect(
    target.getByRole("cell", { name: "Disabled", exact: true }),
  ).toBeVisible();

  await page.getByRole("button", { name: "Edit flags" }).press("Enter");
  const build = matrix.getByLabel("Build for standard / x86_64", {
    exact: true,
  });
  const publish = matrix.getByLabel("Publish for standard / x86_64");
  await expect(build).toHaveValue("disable");
  await build.selectOption("inherit");
  await publish.selectOption("disable");
  await checkA11y(page);
  await page.getByRole("button", { name: "Save flags" }).click();

  await expect(page.getByText("Flags saved")).toBeVisible();
  await expect(target.getByRole("cell").first()).toHaveText(
    "Inherit (enabled)",
  );
  await expect(page.getByRole("button", { name: "Edit flags" })).toBeFocused();
  expect(state.writes).toEqual([
    {
      etag: '"projection-1"',
      body: {
        flags: [
          ...broadRules,
          {
            kind: "publish",
            state: "disable",
            repository: "standard",
            arch: "x86_64",
          },
        ],
      },
    },
  ]);
});

for (const [scope, overview, path, kind, id, removal] of [
  [
    "project",
    "/project/show/Factory",
    rolesPath,
    "Group",
    "downloads",
    "Remove Maintainer from user alice",
  ],
  [
    "package",
    "/package/show/Factory/hello",
    packageRolesPath,
    "User",
    "bob",
    "Remove Bugowner from group release-team",
  ],
] as const) {
  test(`adds and removes direct ${scope} roles without dropping other bindings`, async ({
    page,
  }) => {
    const state = await mockProjection<Schema["RoleBindings"]>(
      page,
      path,
      initialRoles,
    );
    await page.goto(overview);
    await page.getByRole("link", { name: "Users & Roles" }).click();
    await expect(
      page.getByRole("heading", { name: "Users & Roles" }),
    ).toBeVisible();
    await page.getByRole("button", { name: "Edit roles" }).press("Enter");
    await page.getByLabel("Assign to").selectOption(kind);
    await page
      .getByLabel(kind === "Group" ? /Group title/ : /User login/)
      .fill(id);
    await page.getByLabel("Role", { exact: true }).selectOption("downloader");
    await page.getByRole("button", { name: "Add role" }).click();
    await page.getByRole("button", { name: removal }).click();
    await checkA11y(page);
    await page.getByRole("button", { name: "Save roles" }).click();
    await expect(page.getByText("Roles saved")).toBeVisible();
    await expect(
      page.getByRole("row", { name: new RegExp(`${id} Downloader`, "i") }),
    ).toBeVisible();
    expect(state.writes).toEqual([
      {
        etag: '"projection-1"',
        body:
          scope === "project"
            ? {
                users: [{ login: "alice", role: "reader" }],
                groups: [
                  ...initialRoles.groups,
                  { title: id, role: "downloader" },
                ],
              }
            : {
                users: [
                  ...initialRoles.users,
                  { login: id, role: "downloader" },
                ],
                groups: [],
              },
      },
    ]);
  });
}

test("blocks a stale role replacement until the maintainer reloads", async ({
  page,
}) => {
  const state = await mockProjection<Schema["RoleBindings"]>(
    page,
    rolesPath,
    initialRoles,
  );
  await page.goto("/project/roles/Factory");
  await page.getByRole("button", { name: "Edit roles" }).click();
  await page.getByLabel(/User login/).fill("my-draft");
  await page.getByRole("button", { name: "Add role" }).click();
  const latest = {
    users: [{ login: "remote-owner", role: "maintainer" }],
    groups: [],
  } satisfies Schema["RoleBindings"];
  state.replace(latest);

  await page.getByRole("button", { name: "Save roles" }).click();
  const conflict = page.getByRole("alert").filter({ hasText: "Save conflict" });
  await expect(conflict).toBeFocused();
  await expect(page.getByRole("rowheader", { name: "my-draft" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Save roles" })).toBeDisabled();
  await conflict
    .getByRole("button", { name: "Reload latest roles" })
    .press("Enter");

  await expect(
    page.getByRole("rowheader", { name: "remote-owner" }),
  ).toBeVisible();
  await expect(page.getByRole("rowheader", { name: "my-draft" })).toHaveCount(
    0,
  );
  await page.getByRole("button", { name: "Edit roles" }).click();
  await page.getByLabel(/User login/).fill("new-reader");
  await page.getByLabel("Role", { exact: true }).selectOption("reader");
  await page.getByRole("button", { name: "Add role" }).click();
  await page.getByRole("button", { name: "Save roles" }).click();
  await expect(page.getByText("Roles saved")).toBeVisible();
  expect(state.writes[1]).toEqual({
    etag: '"projection-2"',
    body: {
      users: [...latest.users, { login: "new-reader", role: "reader" }],
      groups: [],
    },
  });
});

test("requires a fresh flags version after a 428, even if the draft is cancelled", async ({
  page,
}) => {
  await mockProjection(page, flagsPath, { flags: [targetRule] });
  await page.route(flagsPath, (route) =>
    route.request().method() === "PUT"
      ? route.fulfill({
          status: 428,
          contentType: "application/problem+json",
          json: {
            status: 428,
            type: "about:blank",
            title: "Precondition required",
            code: "precondition_required",
          },
        })
      : route.fallback(),
  );
  await page.goto("/repositories/Factory");
  await page.getByRole("button", { name: "Edit flags" }).click();
  const build = page.getByLabel("Build for standard / x86_64", { exact: true });
  await build.selectOption("enable");
  await page.getByRole("button", { name: "Save flags" }).click();
  const warning = page
    .getByRole("alert")
    .filter({ hasText: "version is unavailable" });
  await expect(warning).toBeVisible();
  await expect(build).toHaveValue("enable");
  await expect(page.getByRole("button", { name: "Save flags" })).toBeDisabled();
  await page.getByRole("button", { name: "Cancel flags edits" }).click();
  await expect(page.getByRole("button", { name: "Edit flags" })).toHaveCount(0);
  await warning.getByRole("button", { name: "Reload latest flags" }).click();
  await expect(page.getByRole("button", { name: "Edit flags" })).toBeVisible();
});

test("displays flags and roles read-only for viewers without write access", async ({
  page,
}) => {
  await mockProjection(page, flagsPath, { flags: [targetRule] });
  await mockProjection<Schema["RoleBindings"]>(page, rolesPath, initialRoles);
  await page.route("/ui-api/v1/session", (route) =>
    route.fulfill({ json: anonymous }),
  );
  await page.goto("/repositories/Factory");
  await expect(page.getByText("Flags are read-only")).toBeVisible();
  await expect(page.getByRole("button", { name: "Edit flags" })).toHaveCount(0);

  await page.route("/ui-api/v1/session", (route) =>
    route.fulfill({ json: authenticated }),
  );
  await page.route(projectPath, (route) =>
    route.fulfill({
      json: {
        ...project,
        permissions: { ...project.permissions, edit_meta: false },
      },
    }),
  );
  await page.goto("/project/roles/Factory");
  await expect(
    page.getByRole("rowheader", { name: "release-team" }),
  ).toBeVisible();
  await expect(page.getByText("Roles are read-only")).toBeVisible();
  await expect(page.getByRole("button", { name: "Edit roles" })).toHaveCount(0);
});
