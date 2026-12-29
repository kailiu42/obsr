import type { Page } from "@playwright/test";
import { type Schema } from "../src/api/client";
import { anonymous, authenticated } from "../src/test/fixtures";
import { project, projectMeta } from "../src/test/fixtures/p1";
import { checkA11y, expect, test } from "./support/mockApi";

const projectPath = "/ui-api/v1/projects/Factory";
const flagsPath = `${projectPath}/flags`;
const metaPath = `${projectPath}/meta`;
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
      if (path === flagsPath) expect(headers["x-obsr-flags-schema"]).toBe("2");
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
    get etag() {
      return etag;
    },
    replace(next: T) {
      body = next;
      etag = `"projection-${++version}"`;
    },
  };
}

async function mockFlags(
  page: Page,
  flags: Schema["BuildRule"][],
  kind?: "maintenance_release",
) {
  const state = await mockProjection(page, flagsPath, { flags });
  await page.route(metaPath, (route) =>
    route.fulfill({
      json: projectMeta(project, kind),
      headers: { ETag: state.etag },
    }),
  );
  return state;
}

test("updates target flags without rewriting broader rules", async ({
  page,
}) => {
  const state = await mockFlags(page, [...broadRules, targetRule]);
  await page.goto("/repositories/Factory");
  const matrix = page.getByRole("table", {
    name: "Project build flag overrides by target",
  });
  await expect(matrix.getByRole("columnheader")).toHaveText([
    "Build target",
    "Build",
    "Publish",
    "Use for build",
    "Debuginfo",
    "Check",
  ]);
  const target = matrix.getByRole("row", { name: /standard \/ x86_64/ });
  await expect(target.getByRole("cell").first()).toContainText("Disabled");

  await page.getByRole("button", { name: "Edit flags" }).press("Enter");
  const build = matrix.getByLabel("Build for standard / x86_64", {
    exact: true,
  });
  const publish = matrix.getByLabel("Publish for standard / x86_64");
  const useForBuild = matrix.getByLabel("Use for build for standard / x86_64");
  const debuginfo = matrix.getByLabel("Debuginfo for standard / x86_64");
  await expect(build).toHaveValue("disable");
  await build.selectOption("inherit");
  await publish.selectOption("disable");
  await useForBuild.selectOption("disable");
  await debuginfo.selectOption("enable");
  await checkA11y(page);
  await page.getByRole("button", { name: "Save flags" }).click();

  await expect(page.getByText("Flags saved")).toBeVisible();
  await expect(target.getByRole("cell").first()).toContainText(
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
          {
            kind: "useforbuild",
            state: "disable",
            repository: "standard",
            arch: "x86_64",
          },
          {
            kind: "debuginfo",
            state: "enable",
            repository: "standard",
            arch: "x86_64",
          },
        ],
      },
    },
  ]);
});

test("edits project-wide, repository and architecture rules without replacing target rules", async ({
  page,
}) => {
  const state = await mockFlags(page, [...broadRules, targetRule]);
  await page.goto("/repositories/Factory#flags");
  await expect(
    page.getByRole("heading", { name: "Project Flags" }),
  ).toBeVisible();
  await page.getByRole("button", { name: "Edit flags" }).press("Enter");
  const all = page.getByRole("combobox", {
    name: "Build for All",
    exact: true,
  });
  const repository = page.getByRole("combobox", {
    name: "Build for Repository standard",
    exact: true,
  });
  const architecture = page.getByRole("combobox", {
    name: "Build for Architecture x86_64",
    exact: true,
  });
  await expect(all).toHaveValue("disable");
  await expect(repository).toHaveValue("enable");
  await expect(architecture).toHaveValue("disable");
  await all.selectOption("enable");
  await repository.selectOption("disable");
  await architecture.selectOption("inherit");
  await page.getByRole("button", { name: "Save flags" }).press("Enter");
  await expect(page.getByText("Flags saved")).toBeVisible();
  expect(state.writes).toHaveLength(1);
  const saved = state.writes[0];
  expect(saved?.etag).toBe('"projection-1"');
  expect(saved?.body.flags).toHaveLength(3);
  expect(saved?.body.flags).toEqual(
    expect.arrayContaining([
      expect.objectContaining({ ...broadRules[0], state: "enable" }),
      expect.objectContaining({ ...broadRules[2], state: "disable" }),
      targetRule,
    ]),
  );
  await page.reload();
  await page.getByRole("button", { name: "Edit flags" }).press("Enter");
  await expect(all).toHaveValue("enable");
  await expect(repository).toHaveValue("disable");
  await expect(architecture).toHaveValue("inherit");
});

test("edits a project Check rule from the keyboard on a narrow viewport", async ({
  page,
}) => {
  const state = await mockFlags(page, [...broadRules, targetRule]);
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto("/repositories/Factory#flags");
  const matrix = page.getByRole("region", {
    name: "Project build flag overrides by target",
  });
  await matrix.focus();
  await expect(matrix).toBeFocused();
  await expect
    .poll(() => matrix.evaluate((el) => el.scrollWidth > el.clientWidth))
    .toBe(true);
  await page.getByRole("button", { name: "Edit flags" }).press("Enter");
  const check = matrix.getByRole("combobox", {
    name: "Check for standard / x86_64",
  });
  await check.press("End");
  await expect(check).toHaveValue("disable");
  await page.getByRole("button", { name: "Save flags" }).press("Enter");
  await expect(page.getByText("Flags saved")).toBeVisible();
  expect(state.writes).toEqual([
    {
      etag: '"projection-1"',
      body: {
        flags: [
          ...broadRules,
          targetRule,
          {
            kind: "check",
            state: "disable",
            repository: "standard",
            arch: "x86_64",
          },
        ],
      },
    },
  ]);
});

test("the first maintenance build rule leaves the other architecture disabled and editable", async ({
  page,
}) => {
  const state = await mockFlags(page, [], "maintenance_release");
  await page.goto("/repositories/Factory");
  const buildCell = (arch: string) =>
    page
      .getByRole("row", { name: new RegExp(`^standard / ${arch}`) })
      .getByRole("cell")
      .first();
  await expect(buildCell("x86_64")).toContainText("Inherit (disabled)");
  await expect(buildCell("aarch64")).toContainText("Inherit (disabled)");
  const edit = page.getByRole("button", { name: "Edit flags" });
  const save = page.getByRole("button", { name: "Save flags" });
  const chooseBuild = (arch: string) =>
    page.getByLabel(`Build for standard / ${arch}`, { exact: true });
  await edit.click();
  await chooseBuild("x86_64").selectOption("disable");
  await expect(chooseBuild("aarch64").locator("option:checked")).toHaveText(
    "Inherit (disabled)",
  );
  await save.click();
  await expect(page.getByText("Flags saved")).toBeVisible();
  const fallback = { kind: "build", state: "disable" };
  expect(state.writes).toEqual([
    { etag: '"projection-1"', body: { flags: [targetRule, fallback] } },
  ]);

  await edit.click();
  await chooseBuild("aarch64").selectOption("enable");
  await save.click();
  await expect(page.getByText("Flags saved")).toBeVisible();
  expect(state.writes[1]).toEqual({
    etag: '"projection-2"',
    body: {
      flags: [
        targetRule,
        fallback,
        { ...targetRule, arch: "aarch64", state: "enable" },
      ],
    },
  });
  await page.reload();
  await expect(buildCell("x86_64")).toContainText(/^Disabled/);
  await expect(buildCell("aarch64")).toContainText(/^Enabled/);
});

test("removing the last maintenance build rule leaves the other architecture enabled", async ({
  page,
}) => {
  const explicit = { ...targetRule, state: "enable" } as const;
  const state = await mockFlags(page, [explicit], "maintenance_release");
  await page.goto("/repositories/Factory");
  const target = page.getByRole("row", { name: /^standard \/ x86_64/ });
  const other = page.getByRole("row", { name: /^standard \/ aarch64/ });
  await expect(other.getByRole("cell").first()).toContainText(
    "Inherit (enabled)",
  );
  await page.getByRole("button", { name: "Edit flags" }).click();
  const build = page.getByLabel("Build for standard / x86_64", { exact: true });
  await expect(
    build.getByRole("option", { name: "Inherit (disabled)" }),
  ).toHaveCount(1);
  await build.selectOption("inherit");
  await page.getByRole("button", { name: "Save flags" }).click();
  await expect(page.getByText("Flags saved")).toBeVisible();
  expect(state.writes).toEqual([
    {
      etag: '"projection-1"',
      body: {
        flags: [
          { kind: "build", state: "disable" },
          { ...explicit, arch: "aarch64" },
        ],
      },
    },
  ]);
  await expect(target.getByRole("cell").first()).toContainText(
    "Inherit (disabled)",
  );
  await expect(other.getByRole("cell").first()).toContainText(/^Enabled/);
});

for (const etag of ['"stale"', 'W/"projection-1"']) {
  test(`does not offer flag editing with an unrelated Meta version ${etag}`, async ({
    page,
  }) => {
    await mockFlags(page, [], "maintenance_release");
    await page.route(metaPath, (route) =>
      route.fulfill({ json: projectMeta(project), headers: { ETag: etag } }),
    );
    await page.goto("/repositories/Factory");
    const error = page.getByRole("alert").filter({ hasText: "same version" });
    await expect(error).toBeVisible();
    await expect(page.getByRole("button", { name: "Edit flags" })).toHaveCount(
      0,
    );
    await page.unroute(metaPath);
    await page.route(metaPath, (route) =>
      route.fulfill({
        json: projectMeta(project, "maintenance_release"),
        headers: { ETag: '"projection-1"' },
      }),
    );
    await error.getByRole("button", { name: "Retry loading flags" }).click();
    await expect(
      page.getByRole("button", { name: "Edit flags" }),
    ).toBeVisible();
    await expect(
      page
        .getByRole("row", { name: /^standard \/ x86_64/ })
        .getByRole("cell")
        .first(),
    ).toContainText("Inherit (disabled)");
  });
}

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
  test(`suggests and edits direct ${scope} roles without dropping other bindings`, async ({
    page,
  }) => {
    const state = await mockProjection<Schema["RoleBindings"]>(
      page,
      path,
      initialRoles,
    );
    const prefix = id.slice(0, 2);
    const lookups: Record<string, string>[] = [];
    await page.route(
      (url) => url.pathname === `${path}/principals`,
      async (route) => {
        const params = new URL(route.request().url()).searchParams;
        lookups.push(Object.fromEntries(params));
        await route.fulfill({
          json: { items: params.get("q") === prefix ? [id] : [] },
        });
      },
    );
    await page.goto(overview);
    await page.getByRole("link", { name: "Users & Roles" }).click();
    await expect(
      page.getByRole("heading", { name: "Users & Roles" }),
    ).toBeVisible();
    await page.getByRole("button", { name: "Edit roles" }).press("Enter");
    const assignTo = page.getByLabel("Assign to");
    await assignTo.selectOption({ label: kind });
    const name = page.getByRole("combobox", {
      name: kind === "Group" ? /Group title/ : /User login/,
    });
    await name.fill(`  ${prefix}  `);
    const option = page.getByRole("option", { name: id, exact: true });
    await expect(option).toBeVisible();
    expect(lookups).toEqual([
      { kind: kind.toLowerCase(), q: prefix, limit: "10" },
    ]);
    await checkA11y(page);
    if (scope === "project") {
      await name.press("ArrowDown");
      await expect(option).toHaveAttribute("aria-selected", "true");
      await name.press("Escape");
      await expect(option).toHaveCount(0);
      await expect(name).toHaveValue(`  ${prefix}  `);
      await name.press("ArrowDown");
      await name.press("Enter");
    } else {
      await option.click();
    }
    await expect(name).toHaveValue(id);
    await expect(name).toBeFocused();
    await expect(page.getByRole("rowheader", { name: id })).toHaveCount(0);
    await page.getByLabel("Role", { exact: true }).selectOption("downloader");
    const add = page.getByRole("button", { name: "Add role" });
    await add.click();
    await expect(name).toHaveValue("");
    await expect(name).toBeFocused();
    await name.fill(id);
    await add.click();
    const duplicate = page.getByText("That role is already assigned", {
      exact: false,
    });
    await expect(duplicate).toBeVisible();
    await expect(name).toBeFocused();
    await expect(page.getByRole("rowheader", { name: id })).toHaveCount(1);
    const otherKind = kind === "Group" ? "User" : "Group";
    await assignTo.selectOption({ label: otherKind });
    await expect(
      page.getByRole("combobox", {
        name: otherKind === "Group" ? /Group title/ : /User login/,
      }),
    ).toHaveValue("");
    await expect(duplicate).toHaveCount(0);
    await expect(page.getByRole("listbox")).toHaveCount(0);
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
  expect(state.writes).toHaveLength(1);
  await expect(page.getByRole("button", { name: "Edit roles" })).toBeFocused();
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

test("shows package roles read-only until reloaded with a strong version", async ({
  page,
}) => {
  let etag = 'W/"projection-1"';
  await page.route(packageRolesPath, (route) =>
    route.fulfill({ json: initialRoles, headers: { ETag: etag } }),
  );
  await page.goto("/package/roles/Factory/hello");
  await expect(
    page.getByRole("rowheader", { name: "release-team" }),
  ).toBeVisible();
  const edit = page.getByRole("button", { name: "Edit roles" });
  await expect(edit).toHaveCount(0);
  etag = '"projection-1"';
  await page
    .getByRole("button", { name: "Reload latest roles" })
    .press("Enter");
  await expect(edit).toBeFocused();
  await expect(page.getByRole("button", { name: "Save roles" })).toHaveCount(0);
});

test("requires a fresh flags version after a 428, even if the draft is cancelled", async ({
  page,
}) => {
  const state = await mockFlags(page, [targetRule]);
  let attempts = 0;
  await page.route(flagsPath, (route) => {
    if (route.request().method() !== "PUT") return route.fallback();
    attempts += 1;
    return route.fulfill({
      status: 428,
      contentType: "application/problem+json",
      json: {
        status: 428,
        type: "about:blank",
        title: "Precondition required",
        code: "precondition_required",
      },
    });
  });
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
  const reload = warning.getByRole("button", { name: "Reload latest flags" });
  await expect(reload).toBeFocused();

  state.replace({ flags: [] });
  await page.route(projectPath, (route) =>
    route.fulfill({
      json: {
        ...project,
        permissions: { ...project.permissions, edit_meta: false },
      },
    }),
  );
  await reload.press("Enter");
  await expect(warning).toHaveCount(0);
  await expect(page.getByText("Flags are read-only")).toBeFocused();
  await expect(page.getByRole("button", { name: "Edit flags" })).toHaveCount(0);
  await expect(
    page
      .getByRole("row", { name: /^standard \/ x86_64/ })
      .getByRole("cell")
      .first(),
  ).toContainText("Inherit (enabled)");
  expect(attempts).toBe(1);
});

test("displays flags and roles read-only for viewers without write access", async ({
  page,
}) => {
  await mockFlags(page, [targetRule]);
  await mockProjection<Schema["RoleBindings"]>(page, rolesPath, initialRoles);
  const lookups: string[] = [];
  await page.route(
    (url) => url.pathname === `${rolesPath}/principals`,
    (route) => {
      lookups.push(route.request().url());
      return route.fulfill({ json: { items: [] } });
    },
  );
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
  await expect(page.getByRole("combobox", { name: /User login/ })).toHaveCount(
    0,
  );
  expect(lookups).toEqual([]);
});
