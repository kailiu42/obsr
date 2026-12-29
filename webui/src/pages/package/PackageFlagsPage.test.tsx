import { QueryClientProvider } from "@tanstack/react-query";
import { createMemoryHistory, RouterProvider } from "@tanstack/react-router";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse } from "msw";
import { expect, test } from "vitest";
import { queryClient, sessionPath, type Schema } from "../../api/client";
import { keys } from "../../api/keys";
import {
  flagBaselineOptions,
  flagsOptions,
  packageFlagsOptions,
} from "../../api/queries/assignments";
import { createAppRouter } from "../../router";
import { authenticated } from "../../test/fixtures";
import {
  flagBaseline,
  matrix,
  meta,
  pkg,
  project,
} from "../../test/fixtures/p1";
import { server } from "../../test/server";

const path = "/package/flags/Factory/hello";
const projectPath = "/ui-api/v1/projects/Factory";
const packagePath = `${projectPath}/packages/hello`;
const flagsPath = `${packagePath}/flags`;
const releaseRules = {
  flags: [{ kind: "build", state: "enable", repository: null, arch: null }],
} satisfies Schema["BuildRules"];
const packageRules = {
  flags: [
    {
      kind: "build",
      state: "disable",
      repository: "standard",
      arch: "aarch64",
    },
  ],
} satisfies Schema["BuildRules"];

function open() {
  server.use(http.get(sessionPath, () => HttpResponse.json(authenticated)));
  const router = createAppRouter(
    createMemoryHistory({ initialEntries: [path] }),
  );
  render(
    <QueryClientProvider client={queryClient}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  );
  return { router, user: userEvent.setup() };
}

test("writes only package rules with the package ETag and falls back to the project", async () => {
  const projectKey = flagsOptions(project.name).queryKey;
  const packageKey = packageFlagsOptions(project.name, pkg.name).queryKey;
  const siblingKey = packageFlagsOptions(project.name, "sibling").queryKey;
  const sibling = { body: { flags: [] }, etag: '"sibling-v1"' };
  const rolesKey = keys.roles(project.name, pkg.name);
  const metaKey = keys.document(project.name, pkg.name, "meta");
  const resultsKey = keys.results(project.name);
  const projectSnapshot = {
    body: {
      ...releaseRules,
      maintenanceRelease: true,
      targets: project.repositories.flatMap(({ name, archs }) =>
        archs.map((arch) => ({ repository: name, arch })),
      ),
    },
    etag: project.meta_etag,
  };
  queryClient.setQueryData(projectKey, projectSnapshot);
  queryClient.setQueryData(siblingKey, sibling);
  queryClient.setQueryData(rolesKey, {
    body: { users: [], groups: [] },
    etag: '"pkg-v1"',
  });
  queryClient.setQueryData(metaKey, { ...meta, etag: '"pkg-v1"' });
  queryClient.setQueryData([...resultsKey, "matrix"], matrix);

  const writes: {
    ifMatch: string | null;
    csrf: string | null;
    body: unknown;
  }[] = [];
  let reads = 0;
  let permissionReads = 0;
  let projectWrites = 0;
  let baseline = flagBaseline;
  const explicitRule = {
    kind: "build",
    state: "disable",
    repository: "standard",
    arch: null,
  };
  const withOverride = { flags: [...packageRules.flags, explicitRule] };
  server.use(
    http.get(projectPath, () =>
      HttpResponse.json({
        ...project,
        permissions: { ...project.permissions, edit_meta: false },
      }),
    ),
    http.get(`${projectPath}/flag-baseline`, () => HttpResponse.json(baseline)),
    http.put(`${projectPath}/flags`, () => {
      projectWrites++;
      return new HttpResponse(null, { status: 500 });
    }),
    http.get(packagePath, () => {
      permissionReads++;
      return HttpResponse.json(pkg);
    }),
    http.get(flagsPath, () => {
      reads++;
      return HttpResponse.json(packageRules, { headers: { ETag: '"pkg-v1"' } });
    }),
    http.put(flagsPath, async ({ request }) => {
      writes.push({
        ifMatch: request.headers.get("If-Match"),
        csrf: request.headers.get("X-CSRF-Token"),
        body: await request.json(),
      });
      return writes.length === 1
        ? HttpResponse.json(withOverride, { headers: { ETag: '"pkg-v2"' } })
        : HttpResponse.json(packageRules, { headers: { ETag: '"pkg-v3"' } });
    }),
  );
  const { user } = open();
  expect(
    await screen.findByRole("heading", { name: "Package Flags" }),
  ).toBeVisible();
  expect(
    within(screen.getByRole("navigation", { name: "Package" })).getByRole(
      "link",
      { name: "Flags", current: "page" },
    ),
  ).toHaveAttribute("href", path);
  expect(
    within(screen.getByRole("navigation", { name: "Breadcrumb" })).getByText(
      "Flags",
    ),
  ).toHaveAttribute("aria-current", "page");
  await screen.findAllByText("Effective: Enabled (Project · All)");
  const x86 = () =>
    within(screen.getByRole("row", { name: /^standard \/ x86_64/ }));
  const arm = within(screen.getByRole("row", { name: /^standard \/ aarch64/ }));
  expect(x86().getByText("Effective: Enabled (Configuration)")).toBeVisible();
  expect(arm.getByText("Effective: Unknown (Unavailable)")).toBeVisible();
  expect(
    screen.getByText("Project inheritance version: baseline-v1"),
  ).toBeVisible();

  const edit = () =>
    screen
      .findByRole("button", { name: "Edit flags" })
      .then((button) => user.click(button));
  const build = () =>
    screen.getByRole("combobox", { name: "Build for Repository standard" });
  const save = () =>
    user.click(screen.getByRole("button", { name: "Save flags" }));
  await edit();
  expect(build()).toHaveValue("inherit");
  await user.selectOptions(build(), "disable");
  expect(
    x86().getByText("Effective: Disabled (Package · Repository standard)"),
  ).toBeVisible();
  await save();
  expect(await screen.findByText("Flags saved")).toBeVisible();
  expect(queryClient.getQueryData(packageKey)).toEqual({
    body: withOverride,
    etag: '"pkg-v2"',
  });
  expect(queryClient.getQueryState(metaKey)?.isInvalidated).toBe(true);
  expect(queryClient.getQueryState(rolesKey)?.isInvalidated).toBe(true);
  expect(
    queryClient.getQueryState([...resultsKey, "matrix"])?.isInvalidated,
  ).toBe(true);
  expect(permissionReads).toBeGreaterThan(1);

  await edit();
  expect(build()).toHaveValue("disable");
  await user.selectOptions(build(), "inherit");
  await save();
  expect(await screen.findByText("Flags saved")).toBeVisible();
  await screen.findAllByText("Effective: Enabled (Project · All)");
  expect(writes).toEqual([
    { ifMatch: '"pkg-v1"', csrf: authenticated.csrf_token, body: withOverride },
    { ifMatch: '"pkg-v2"', csrf: authenticated.csrf_token, body: packageRules },
  ]);
  expect(reads).toBe(1);
  expect(projectWrites).toBe(0);
  expect(queryClient.getQueryData(packageKey)).toEqual({
    body: packageRules,
    etag: '"pkg-v3"',
  });
  expect(queryClient.getQueryData(projectKey)).toBe(projectSnapshot);
  expect(queryClient.getQueryState(projectKey)?.isInvalidated).toBe(false);
  expect(queryClient.getQueryData(siblingKey)).toBe(sibling);
  expect(queryClient.getQueryState(siblingKey)?.isInvalidated).toBe(false);

  await edit();
  const debug = () =>
    screen.getByRole("combobox", { name: "Debuginfo for standard / x86_64" });
  await user.selectOptions(debug(), "enable");
  baseline = {
    version: "baseline-v2",
    targets: baseline.targets.map((entry) => ({
      ...entry,
      build: { ...entry.build, state: "disable" },
      debuginfo:
        entry.arch === "x86_64"
          ? { ...entry.debuginfo, state: "disable" }
          : entry.debuginfo,
    })),
  };
  await queryClient.refetchQueries({
    queryKey: flagBaselineOptions(project.name).queryKey,
  });
  expect(
    await x86().findByText("Effective: Disabled (Project · All)"),
  ).toBeVisible();
  expect(
    x86().getByText("Without override: Disabled (Configuration)"),
  ).toBeVisible();
  expect(
    screen.getByText("Project inheritance version: baseline-v2"),
  ).toBeVisible();
  expect(
    screen.getByText(/^Project flags changed while you were editing\./),
  ).toBeVisible();
  expect(debug()).toHaveValue("enable");
  expect(screen.getByRole("button", { name: "Save flags" })).toBeDisabled();
  expect(writes).toHaveLength(2);
});

test("can remove a draft override for a target removed by a baseline refresh", async () => {
  let baseline = flagBaseline;
  const writes: unknown[] = [];
  server.use(
    http.get(`${projectPath}/flag-baseline`, () => HttpResponse.json(baseline)),
    http.get(flagsPath, () =>
      HttpResponse.json({ flags: [] }, { headers: { ETag: '"pkg-v1"' } }),
    ),
    http.put(flagsPath, async ({ request }) => {
      const body = await request.json();
      writes.push(body);
      return HttpResponse.json(body, { headers: { ETag: '"pkg-v2"' } });
    }),
  );
  const { user } = open();
  await user.click(await screen.findByRole("button", { name: "Edit flags" }));
  const removed = "Build for standard / x86_64";
  const kept = "Publish for standard / aarch64";
  await user.selectOptions(
    screen.getByRole("combobox", { name: removed }),
    "disable",
  );
  await user.selectOptions(
    screen.getByRole("combobox", { name: kept }),
    "disable",
  );

  baseline = {
    version: "baseline-without-x86",
    targets: baseline.targets.filter(({ arch }) => arch !== "x86_64"),
  };
  await queryClient.refetchQueries({
    queryKey: flagBaselineOptions(project.name).queryKey,
  });
  await screen.findByText("Project inheritance version: baseline-without-x86");
  const retired = screen.getByRole("row", { name: /^standard \/ x86_64/ });
  expect(within(retired).getByText("Not configured")).toBeVisible();
  const override = within(retired).getByRole("combobox", { name: removed });
  expect(override).toHaveValue("disable");
  await user.selectOptions(override, "inherit");
  expect(
    screen.queryByRole("combobox", { name: removed }),
  ).not.toBeInTheDocument();
  expect(screen.getByRole("combobox", { name: kept })).toHaveValue("disable");
  const save = screen.getByRole("button", { name: "Save flags" });
  expect(save).toBeDisabled();
  await user.click(
    screen.getByRole("button", { name: "Confirm updated inherited values" }),
  );
  await user.click(save);
  expect(await screen.findByText("Flags saved")).toBeVisible();
  expect(writes).toEqual([
    {
      flags: [
        {
          kind: "publish",
          repository: "standard",
          arch: "aarch64",
          state: "disable",
        },
      ],
    },
  ]);
});

test("shows Check as unavailable and read-only when an older baseline omits it", async () => {
  server.use(
    http.get(`${projectPath}/flag-baseline`, () =>
      HttpResponse.json({
        ...flagBaseline,
        targets: flagBaseline.targets.map((target) => ({
          ...target,
          check: undefined,
        })),
      }),
    ),
    http.get(flagsPath, () =>
      HttpResponse.json({ flags: [] }, { headers: { ETag: '"pkg-v1"' } }),
    ),
  );
  const { user } = open();
  await user.click(await screen.findByRole("button", { name: "Edit flags" }));
  const row = within(screen.getByRole("row", { name: /^standard \/ x86_64/ }));
  expect(row.getByText("Final: Unknown (Unavailable)")).toBeVisible();
  expect(row.queryByRole("combobox", { name: /^Check for / })).toBeNull();
  expect(row.getByRole("combobox", { name: /^Build for / })).toBeEnabled();
});

test.each(["layer", "bitbake"])(
  "redirects a %s package to its overview without loading flags",
  async (role) => {
    let reads = 0;
    let baselineReads = 0;
    server.use(
      http.get(`${projectPath}/yocto`, () => HttpResponse.json({ role })),
      http.get(`${projectPath}/flag-baseline`, () => {
        baselineReads++;
        return HttpResponse.json(flagBaseline);
      }),
      http.get(flagsPath, () => {
        reads++;
        return HttpResponse.json(packageRules, {
          headers: { ETag: '"pkg-v1"' },
        });
      }),
    );
    const { router } = open();
    await waitFor(() =>
      expect(router.state.location.pathname).toBe(
        "/package/show/Factory/hello",
      ),
    );
    const tabs = await screen.findByRole("navigation", { name: "Package" });
    expect(
      within(tabs).queryByRole("link", { name: "Flags" }),
    ).not.toBeInTheDocument();
    expect(reads).toBe(0);
    expect(baselineReads).toBe(0);
  },
);
