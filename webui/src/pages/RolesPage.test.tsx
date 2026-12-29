import { QueryClientProvider } from "@tanstack/react-query";
import { createMemoryHistory, RouterProvider } from "@tanstack/react-router";
import {
  act,
  render,
  renderHook,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse } from "msw";
import { beforeEach, expect, test } from "vitest";
import {
  queryClient,
  sessionOptions,
  sessionPath,
  type Schema,
} from "../api/client";
import {
  flagsOptions,
  rolesOptions,
  useReplaceFlags,
} from "../api/queries/assignments";
import { createAppRouter } from "../router";
import { authenticated } from "../test/fixtures";
import { project } from "../test/fixtures/p1";
import { problemResponse, server } from "../test/server";

const path = "/project/roles/Factory";
const projectPath = "/ui-api/v1/projects/Factory";
const rolesPath = `${projectPath}/roles`;
const packageRolesPath = `${projectPath}/packages/hello/roles`;
const principalsPath = `${rolesPath}/principals`;
const flagsPath = `${projectPath}/flags`;
const roles: Schema["RoleBindings"] = {
  users: [{ login: "alice", role: "maintainer" }],
  groups: [{ title: "release-team", role: "reader" }],
};

beforeEach(() => {
  server.use(
    ...[rolesPath, packageRolesPath].map((scope) =>
      http.get(`${scope}/principals`, () => HttpResponse.json({ items: [] })),
    ),
  );
});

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

async function addUser(user: ReturnType<typeof userEvent.setup>, name: string) {
  await user.click(await screen.findByRole("button", { name: "Edit roles" }));
  await user.type(screen.getByRole("combobox", { name: /User login/ }), name);
  await user.click(screen.getByRole("button", { name: "Add role" }));
}

test("paginates users and groups together and removes only the selected later-page binding", async () => {
  const bindings: Schema["RoleBindings"] = {
    users: Array.from({ length: 49 }, (_, index) => ({
      login: `member-${index + 1}`,
      role: "maintainer",
    })),
    groups: [
      { title: "first-team", role: "reader" },
      { title: "second-team", role: "reader" },
      { title: "third-team", role: "reader" },
    ],
  };
  const requests: Schema["RoleBindings"][] = [];
  server.use(
    http.get(rolesPath, () =>
      HttpResponse.json(bindings, { headers: { ETag: '"v1"' } }),
    ),
    http.put(rolesPath, async ({ request }) => {
      const body = (await request.json()) as Schema["RoleBindings"];
      requests.push(body);
      return HttpResponse.json(body, { headers: { ETag: '"v2"' } });
    }),
  );
  const { user } = open();
  await user.click(await screen.findByRole("button", { name: "Edit roles" }));
  expect(screen.getByRole("rowheader", { name: "member-49" })).toBeVisible();
  expect(screen.getByRole("rowheader", { name: "first-team" })).toBeVisible();
  expect(screen.queryByRole("rowheader", { name: "second-team" })).toBeNull();
  const pager = within(
    screen.getByRole("navigation", { name: "Users & Roles pagination" }),
  );
  await user.click(pager.getByRole("button", { name: "Next" }));
  await user.click(
    screen.getByRole("button", {
      name: "Remove Reader from group second-team",
    }),
  );
  await user.click(screen.getByRole("button", { name: "Save roles" }));
  await waitFor(() =>
    expect(requests).toEqual([
      { ...bindings, groups: bindings.groups.toSpliced(1, 1) },
    ]),
  );
});

test("drops stale role suggestions while typing and when switching principal kind", async () => {
  const requests: Record<string, string>[] = [];
  let release!: () => void;
  const pending = new Promise<void>((resolve) => {
    release = resolve;
  });
  server.use(
    http.get(rolesPath, () =>
      HttpResponse.json(roles, { headers: { ETag: '"v1"' } }),
    ),
    http.get(principalsPath, async ({ request }) => {
      const params = Object.fromEntries(new URL(request.url).searchParams);
      requests.push(params);
      if (params.kind === "user" && params.q === "al") {
        return HttpResponse.json({ items: ["alice"] });
      }
      if (params.kind === "user") {
        await pending;
        return HttpResponse.json({ items: ["alex"] });
      }
      return HttpResponse.json({ items: ["alex-team"] });
    }),
  );
  const { user } = open();
  await user.click(await screen.findByRole("button", { name: "Edit roles" }));
  const login = screen.getByRole("combobox", { name: /User login/ });
  const kind = screen.getByRole("combobox", { name: "Assign to" });
  try {
    await user.type(login, "  al");
    expect(await screen.findByRole("option", { name: "alice" })).toBeVisible();
    await user.keyboard("e");
    expect(screen.queryByRole("option", { name: "alice" })).toBeNull();
    await waitFor(() =>
      expect(requests).toContainEqual({ kind: "user", q: "ale", limit: "10" }),
    );
    await user.selectOptions(kind, "group");
    const title = screen.getByRole("combobox", { name: /Group title/ });
    expect(title).toHaveValue("");
    expect(screen.queryByRole("listbox")).toBeNull();
    await user.type(title, "ale");
    release();
    expect(
      await screen.findByRole("option", { name: "alex-team" }),
    ).toBeVisible();
    expect(screen.queryByRole("option", { name: "alex" })).toBeNull();
    expect(requests).toEqual([
      { kind: "user", q: "al", limit: "10" },
      { kind: "user", q: "ale", limit: "10" },
      { kind: "group", q: "ale", limit: "10" },
    ]);
  } finally {
    release();
  }
});

test.each([
  ["empty", /no matches/i],
  ["failed", /could not load suggestions/i],
] as const)("allows manual entry after a %s lookup", async (state, message) => {
  server.use(
    http.get(rolesPath, () =>
      HttpResponse.json(roles, { headers: { ETag: '"v1"' } }),
    ),
    http.get(principalsPath, () =>
      state === "empty"
        ? HttpResponse.json({ items: [] })
        : problemResponse({
            type: "about:blank",
            title: "Service unavailable",
            status: 503,
            code: "service_unavailable",
          }),
    ),
  );
  const { user } = open();
  await user.click(await screen.findByRole("button", { name: "Edit roles" }));
  const login = screen.getByRole("combobox", { name: /User login/ });
  await user.type(login, "  external-user  ");
  expect(await screen.findByText(message)).toBeVisible();
  expect(screen.queryByRole("listbox")).toBeNull();
  await user.keyboard("{Enter}");
  expect(
    screen.getByRole("rowheader", { name: "external-user" }),
  ).toBeVisible();
  expect(login).toHaveValue("");
  expect(login).toHaveFocus();
});

test("does not reuse role suggestions when the login changes and lookup is forbidden", async () => {
  let forbidden = false;
  let release = () => {};
  const denied = new Promise<void>((resolve) => {
    release = resolve;
  });
  server.use(
    http.get(rolesPath, () =>
      HttpResponse.json(roles, { headers: { ETag: '"v1"' } }),
    ),
    http.get(principalsPath, async () => {
      if (!forbidden) return HttpResponse.json({ items: ["private-user"] });
      await denied;
      return problemResponse({
        type: "about:blank",
        title: "Forbidden",
        status: 403,
        code: "modify_project_no_permission",
      });
    }),
  );
  const { user } = open();
  await user.click(await screen.findByRole("button", { name: "Edit roles" }));
  await user.type(screen.getByRole("combobox", { name: /User login/ }), "priv");
  expect(
    await screen.findByRole("option", { name: "private-user" }),
  ).toBeVisible();
  forbidden = true;
  await act(async () => {
    queryClient.setQueryData(sessionOptions.queryKey, {
      ...authenticated,
      user: { ...authenticated.user!, login: "other-viewer" },
    });
  });
  try {
    expect(await screen.findByText("Searching for suggestions…")).toBeVisible();
    expect(screen.queryByRole("listbox")).toBeNull();
  } finally {
    release();
  }
  expect(await screen.findByText(/could not load suggestions/i)).toBeVisible();
  expect(screen.queryByRole("listbox")).toBeNull();
});

test("a flag write refreshes roles but cannot rebase an open role draft onto the new metadata version", async () => {
  let etag = '"v1"';
  const requests: string[] = [];
  server.use(
    http.get(rolesPath, () =>
      HttpResponse.json(roles, { headers: { ETag: etag } }),
    ),
    http.get(flagsPath, () =>
      HttpResponse.json({ flags: [] }, { headers: { ETag: etag } }),
    ),
    http.put(flagsPath, async ({ request }) => {
      expect(request.headers.get("If-Match")).toBe('"v1"');
      etag = '"v2"';
      return HttpResponse.json(await request.json(), {
        headers: { ETag: etag },
      });
    }),
    http.put(rolesPath, ({ request }) => {
      requests.push(request.headers.get("If-Match") ?? "");
      return problemResponse({
        type: "about:blank",
        status: 412,
        code: "precondition_failed",
        title: "Precondition failed",
      });
    }),
  );
  const { user } = open();
  await addUser(user, "bob");
  const flagWrite = renderHook(() => useReplaceFlags("Factory"), {
    wrapper: ({ children }) => (
      <QueryClientProvider client={queryClient}>{children}</QueryClientProvider>
    ),
  });
  await act(async () => {
    const flags = await queryClient.fetchQuery(flagsOptions("Factory"));
    await flagWrite.result.current.mutateAsync({
      etag: flags.etag!,
      body: { ...flags.body, flags: [{ kind: "build", state: "disable" }] },
    });
  });
  expect(queryClient.getQueryData(rolesOptions("Factory").queryKey)?.etag).toBe(
    '"v2"',
  );
  const save = screen.getByRole("button", { name: "Save roles" });
  await user.click(save);
  expect(await screen.findByRole("alert")).toHaveTextContent(/save conflict/i);
  expect(save).toBeDisabled();
  expect(screen.getByRole("rowheader", { name: "bob" })).toBeVisible();
  expect(requests).toEqual(['"v1"']);
});

test.each([undefined, 'W/"v1"'])(
  "shows bindings without enabling writes for version %s",
  async (etag) => {
    server.use(
      http.get(rolesPath, () =>
        HttpResponse.json(roles, {
          headers: etag ? { ETag: etag } : undefined,
        }),
      ),
    );
    open();
    expect(
      await screen.findByRole("rowheader", { name: "alice" }),
    ).toBeVisible();
    expect(await screen.findByRole("alert")).toHaveTextContent(
      /version is unavailable/i,
    );
    expect(screen.queryByRole("button", { name: "Edit roles" })).toBeNull();
  },
);

test("rechecks edit permission after a rejected save and leaves the role draft readable", async () => {
  let editAllowed = true;
  server.use(
    http.get(rolesPath, () =>
      HttpResponse.json(roles, { headers: { ETag: '"v1"' } }),
    ),
    http.get(projectPath, () =>
      HttpResponse.json({
        ...project,
        permissions: { ...project.permissions, edit_meta: editAllowed },
      }),
    ),
    http.put(rolesPath, () => {
      editAllowed = false;
      return problemResponse({
        type: "about:blank",
        status: 403,
        code: "modify_project_no_permission",
        title: "Forbidden",
      });
    }),
  );
  const { user } = open();
  await addUser(user, "bob");
  await user.click(screen.getByRole("button", { name: "Save roles" }));
  expect(await screen.findByRole("alert")).toHaveTextContent(
    /ask a maintainer/i,
  );
  expect(screen.queryByRole("button", { name: "Save roles" })).toBeNull();
  expect(screen.getByRole("rowheader", { name: "bob" })).toBeVisible();
  expect(screen.getByRole("button", { name: "Add role" })).toBeDisabled();
});

test("a pending project-role save cannot replace the package-role editor after navigation", async () => {
  const packageRoles = {
    users: [{ login: "package-owner", role: "maintainer" }],
    groups: [],
  } satisfies Schema["RoleBindings"];
  let notifyStarted!: () => void;
  const putStarted = new Promise<void>((resolve) => {
    notifyStarted = resolve;
  });
  let release!: () => void;
  const blocked = new Promise<void>((resolve) => {
    release = resolve;
  });
  server.use(
    http.get(rolesPath, () =>
      HttpResponse.json(roles, { headers: { ETag: '"v1"' } }),
    ),
    http.get(packageRolesPath, () =>
      HttpResponse.json(packageRoles, { headers: { ETag: '"pkg"' } }),
    ),
    http.put(rolesPath, async ({ request }) => {
      notifyStarted();
      await blocked;
      return HttpResponse.json(await request.json(), {
        headers: { ETag: '"v2"' },
      });
    }),
  );
  const { router, user } = open();
  await addUser(user, "project-only");
  await user.click(screen.getByRole("button", { name: "Save roles" }));
  await putStarted;
  try {
    await act(async () => {
      await router.navigate({
        to: "/package/roles/$project/$package",
        params: { project: "Factory", package: "hello" },
      });
    });
    await addUser(user, "package-draft");
  } finally {
    release();
  }
  await waitFor(() =>
    expect(
      queryClient.getQueryData(rolesOptions("Factory").queryKey)?.etag,
    ).toBe('"v2"'),
  );
  expect(
    screen.getByRole("rowheader", { name: "package-owner" }),
  ).toBeVisible();
  expect(
    screen.getByRole("rowheader", { name: "package-draft" }),
  ).toBeVisible();
  expect(screen.queryByRole("rowheader", { name: "project-only" })).toBeNull();
  expect(screen.getByRole("button", { name: "Save roles" })).toBeEnabled();
});
