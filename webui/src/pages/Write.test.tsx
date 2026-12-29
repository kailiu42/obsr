import { QueryClientProvider } from "@tanstack/react-query";
import { createMemoryHistory, RouterProvider } from "@tanstack/react-router";
import { act, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse } from "msw";
import { expect, test } from "vitest";
import { queryClient, sessionPath, type Schema } from "../api/client";
import { projectOptions } from "../api/queries/projects";
import { createAppRouter } from "../router";
import { authenticated } from "../test/fixtures";
import { project } from "../test/fixtures/p1";
import { problemResponse, server } from "../test/server";

const projectsPath = "/ui-api/v1/projects";
const projectPath = `${projectsPath}/Factory`;

function open(path: string) {
  const router = createAppRouter(
    createMemoryHistory({ initialEntries: [path] }),
  );
  render(
    <QueryClientProvider client={queryClient}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  );
  return userEvent.setup();
}

function signIn() {
  server.use(http.get(sessionPath, () => HttpResponse.json(authenticated)));
}

test("creates a subproject with its repository only after required fields are complete", async () => {
  signIn();
  const requests: unknown[] = [];
  server.use(
    http.get(projectsPath, () =>
      HttpResponse.json({
        items: [{ name: "Base", title: "Base" }],
        next_cursor: null,
      }),
    ),
    http.get(`${projectsPath}/Base`, () =>
      HttpResponse.json({
        ...project,
        name: "Base",
        repositories: [{ name: "standard", archs: ["x86_64"], paths: [] }],
      }),
    ),
    http.post(projectsPath, async ({ request }) => {
      const body = (await request.json()) as Schema["CreateProject"];
      requests.push(body);
      return HttpResponse.json({ ...project, ...body }, { status: 201 });
    }),
  );
  const user = open("/project/new?namespace=Factory");
  const name = await screen.findByRole("textbox", { name: "Project name" });
  const submit = screen.getByRole("button", { name: "Create Subproject" });
  expect(name).toHaveValue("Factory:");
  await user.click(submit);
  expect(name).toBeInvalid();
  await user.clear(name);
  await user.type(name, "Other:staging");
  await user.click(submit);
  expect(name).toBeInvalid();
  await user.clear(name);
  await user.type(name, "Factory:staging");
  await user.type(screen.getByRole("textbox", { name: "Title" }), "Staging");
  await user.click(screen.getByRole("button", { name: "Add repository" }));
  const repository = screen.getByRole("textbox", { name: "Repository name" });
  await user.click(submit);
  expect(repository).toBeInvalid();
  await user.click(screen.getByRole("button", { name: "Add path" }));
  await user.type(
    screen.getByRole("combobox", { name: "Path project" }),
    "Bas",
  );
  await user.click(await screen.findByRole("option", { name: "Base" }));
  const dependency = screen.getByRole("combobox", { name: "Path repository" });
  await user.click(submit);
  expect(dependency).toBeInvalid();
  expect(requests).toEqual([]);
  await user.click(dependency);
  await user.click(await screen.findByRole("option", { name: "standard" }));
  expect(repository).toHaveValue("standard");
  expect(screen.getByRole("checkbox", { name: "x86_64" })).toBeChecked();
  await user.click(submit);
  expect(
    await screen.findByRole("heading", { name: "Factory:staging", level: 1 }),
  ).toBeVisible();
  expect(requests).toEqual([
    {
      name: "Factory:staging",
      title: "Staging",
      description: "",
      repositories: [
        {
          name: "standard",
          archs: ["x86_64"],
          paths: [{ project: "Base", repository: "standard" }],
        },
      ],
    },
  ]);
});

test("shows a 403 message and keeps the project name when a home suggestion is not authorized", async () => {
  signIn();
  server.use(
    http.post(projectsPath, () =>
      problemResponse({
        type: "about:blank",
        status: 403,
        code: "create_project_no_permission",
        title: "Forbidden",
      }),
    ),
  );
  const user = open("/project/new");
  const name = await screen.findByRole("textbox", { name: "Project name" });
  expect(name).toHaveValue("home:alice");
  await user.click(screen.getByRole("button", { name: "Create Project" }));
  expect(await screen.findByRole("alert")).toHaveTextContent(
    "You do not have permission to create this project. Ask a project maintainer for access.",
  );
  expect(name).toHaveValue("home:alice");
});

test.each([
  [
    "/project/new?namespace=Factory",
    "You don’t have permission to create a subproject here.",
  ],
  [
    "/package/new/Factory",
    "You don’t have permission to create a package in this project.",
  ],
])(
  "hides the write form when the permission flag is missing at %s",
  async (url, notice) => {
    signIn();
    server.use(
      http.get(projectPath, () =>
        HttpResponse.json({
          ...project,
          permissions: { edit_meta: true, edit_prjconf: true },
        }),
      ),
    );
    open(url);
    expect(await screen.findByText(notice)).toBeVisible();
    expect(
      screen.queryByRole("textbox", { name: /^(Project|Package) name$/ }),
    ).toBeNull();
  },
);

test("an anonymous user cannot open a project creation form", async () => {
  open("/project/new");
  expect(await screen.findByText("Sign in to create a project.")).toBeVisible();
  expect(screen.queryByRole("button", { name: "Create Project" })).toBeNull();
});

test("validates the package name and refreshes permissions after a rejected creation", async () => {
  signIn();
  const requests: unknown[] = [];
  server.use(
    http.get(projectPath, () =>
      HttpResponse.json({
        ...project,
        permissions: {
          ...project.permissions,
          create_package: requests.length === 0,
        },
      }),
    ),
    http.post(`${projectPath}/packages`, async ({ request }) => {
      requests.push(await request.json());
      return problemResponse({
        type: "about:blank",
        status: 403,
        code: "create_package_no_permission",
        title: "Forbidden",
      });
    }),
  );
  const user = open("/package/new/Factory");
  const name = await screen.findByRole("textbox", { name: "Package name" });
  const submit = screen.getByRole("button", { name: "Create Package" });
  await user.click(submit);
  expect(name).toBeInvalid();
  await user.type(name, "bad/name");
  await user.click(submit);
  expect(name).toBeInvalid();
  expect(requests).toEqual([]);
  await user.clear(name);
  await user.type(name, "hello");
  await user.click(submit);
  expect(await screen.findByRole("alert")).toHaveTextContent(
    /ask a maintainer for access/i,
  );
  expect(
    await screen.findByText(
      "You don’t have permission to create a package in this project.",
    ),
  ).toBeVisible();
  expect(submit).not.toBeInTheDocument();
  expect(requests).toEqual([{ name: "hello", title: "", description: "" }]);
});

test.each(["anonymous", "missing version", "no edit permission"])(
  "leaves repositories read-only (%s)",
  async (scenario) => {
    if (scenario !== "anonymous") signIn();
    server.use(
      http.get(projectPath, () =>
        HttpResponse.json({
          ...project,
          meta_etag: scenario === "missing version" ? undefined : '"v1"',
          permissions: {
            ...project.permissions,
            edit_meta: scenario !== "no edit permission",
          },
        }),
      ),
    );
    open("/repositories/Factory");
    expect(await screen.findByText("Read-only")).toBeVisible();
    expect(screen.getByRole("rowheader", { name: "standard" })).toBeVisible();
    expect(screen.queryByRole("button", { name: "Edit" })).toBeNull();
  },
);

test("saves a new repository with path defaults after resolving a duplicate name", async () => {
  signIn();
  const requests: unknown[] = [];
  server.use(
    http.get(`${projectsPath}/Base`, () =>
      HttpResponse.json({
        ...project,
        name: "Base",
        repositories: [{ name: "standard", archs: ["aarch64"], paths: [] }],
      }),
    ),
    http.put(`${projectPath}/repositories`, async ({ request }) => {
      const body = (await request.json()) as Schema["ReplaceRepositories"];
      requests.push(body);
      return HttpResponse.json({ ...project, ...body, meta_etag: '"v2"' });
    }),
  );
  const user = open("/repositories/Factory");
  await user.click(await screen.findByRole("button", { name: "Edit" }));
  const existing = screen.getByRole("textbox", { name: /Repository name/ });
  expect(existing).toHaveAttribute("readonly");
  await user.type(existing, "release");
  expect(existing).toHaveValue("standard");
  await user.click(screen.getByRole("button", { name: "Add repository" }));
  const added = screen.getByRole("textbox", { name: "Repository name" });
  const addedRow = within(screen.getByRole("group", { name: "Repository 2" }));
  await user.click(addedRow.getByRole("button", { name: "Add path" }));
  const pathProject = addedRow.getByRole("combobox", { name: "Path project" });
  const pathRepository = addedRow.getByRole("combobox", {
    name: "Path repository",
  });
  await user.type(pathProject, "Base");
  await user.tab();
  expect(pathRepository).toHaveFocus();
  await user.click(await screen.findByRole("option", { name: "standard" }));
  expect(added).toHaveValue("standard");
  expect(added).toHaveAccessibleDescription(
    "Choose a different repository name.",
  );
  const save = screen.getByRole("button", { name: "Save" });
  await user.click(save);
  expect(added).toBeInvalid();
  expect(requests).toEqual([]);
  await user.clear(added);
  await user.type(added, "release");
  await user.click(save);
  expect(
    await screen.findByRole("rowheader", { name: "release" }),
  ).toBeVisible();
  expect(requests).toEqual([
    {
      repositories: [
        ...project.repositories,
        {
          name: "release",
          archs: ["aarch64"],
          paths: [{ project: "Base", repository: "standard" }],
        },
      ],
    },
  ]);
});

test("blocks saving an invalid off-page repository and submits the whole corrected draft", async () => {
  signIn();
  const repositories = Array.from({ length: 50 }, (_, index) => ({
    name: `repo-${index + 1}`,
    archs: [],
    paths: [],
  }));
  const requests: Schema["ReplaceRepositories"][] = [];
  server.use(
    http.get(projectPath, () =>
      HttpResponse.json({ ...project, repositories }),
    ),
    http.put(`${projectPath}/repositories`, async ({ request }) => {
      const body = (await request.json()) as Schema["ReplaceRepositories"];
      requests.push(body);
      return HttpResponse.json({ ...project, ...body, meta_etag: '"v2"' });
    }),
  );
  const user = open("/repositories/Factory");
  await user.click(await screen.findByRole("button", { name: "Edit" }));
  const row = (number: number) =>
    within(screen.getByRole("group", { name: `Repository ${number}` }));
  await user.click(row(50).getByRole("button", { name: "Add path" }));
  await user.click(screen.getByRole("button", { name: "Add repository" }));
  await user.type(
    row(51).getByRole("textbox", { name: "Repository name" }),
    "release",
  );
  const save = screen.getByRole("button", { name: "Save" });
  await user.click(save);
  expect(
    screen.getByText("Repository 50, path 1: enter a project name."),
  ).toBeVisible();
  expect(requests).toEqual([]);

  const pages = within(
    screen.getByRole("navigation", { name: "Repository settings pagination" }),
  );
  await user.click(pages.getByRole("button", { name: "Previous" }));
  await user.type(
    row(50).getByRole("combobox", { name: "Path project" }),
    "Base",
  );
  await user.type(
    row(50).getByRole("combobox", { name: "Path repository" }),
    "standard",
  );
  await user.click(save);
  expect(await screen.findByText("Changes saved")).toBeVisible();
  expect(requests).toEqual([
    {
      repositories: [
        ...repositories.slice(0, 49),
        {
          ...repositories[49],
          paths: [{ project: "Base", repository: "standard" }],
        },
        { name: "release", archs: [], paths: [] },
      ],
    },
  ]);
});

test("a forbidden repository save refreshes edit permission and keeps the draft readable", async () => {
  signIn();
  let canEdit = true;
  server.use(
    http.get(projectPath, () =>
      HttpResponse.json({
        ...project,
        meta_etag: '"v1"',
        permissions: { ...project.permissions, edit_meta: canEdit },
      }),
    ),
    http.put(`${projectPath}/repositories`, () => {
      canEdit = false;
      return problemResponse({
        type: "about:blank",
        status: 403,
        code: "modify_project_no_permission",
        title: "Forbidden",
      });
    }),
  );
  const user = open("/repositories/Factory");
  await user.click(await screen.findByRole("button", { name: "Edit" }));
  const path = screen.getByRole("combobox", { name: "Path repository" });
  await user.clear(path);
  await user.type(path, "draft");
  await user.click(screen.getByRole("button", { name: "Save" }));
  expect(await screen.findByRole("alert")).toHaveTextContent(
    /ask a maintainer for access/i,
  );
  expect(await screen.findByText("Read-only")).toBeVisible();
  expect(path).toHaveValue("draft");
  expect(path).toBeDisabled();
  expect(screen.queryByRole("button", { name: "Save" })).toBeNull();
});

test("a conflicting repository save keeps its original version and edits until Reload latest", async () => {
  signIn();
  let detail: Schema["ProjectDetail"] = { ...project, meta_etag: '"v1"' };
  const requests: { version: string | null; body: unknown }[] = [];
  server.use(
    http.get(projectPath, () => HttpResponse.json(detail)),
    http.get("/ui-api/v1/architectures", () =>
      HttpResponse.json([
        { name: "x86_64", available: true },
        { name: "aarch64", available: true },
      ]),
    ),
    http.put(`${projectPath}/repositories`, async ({ request }) => {
      const body = (await request.json()) as Schema["ReplaceRepositories"];
      const version = request.headers.get("If-Match");
      requests.push({ version, body });
      if (version !== detail.meta_etag) {
        return problemResponse({
          type: "about:blank",
          status: 412,
          code: "precondition_failed",
          title: "Precondition failed",
        });
      }
      detail = { ...detail, ...body, meta_etag: '"v3"' };
      return HttpResponse.json(detail);
    }),
  );
  const user = open("/repositories/Factory");
  await user.click(await screen.findByRole("button", { name: "Edit" }));
  const path = screen.getByRole("combobox", { name: "Path repository" });
  await user.clear(path);
  await user.type(path, "draft");
  const aarch64 = await screen.findByRole("checkbox", { name: "aarch64" });
  await user.click(aarch64);
  detail = {
    ...detail,
    meta_etag: '"v2"',
    repositories: [{ name: "latest", archs: ["aarch64"], paths: [] }],
  };
  await act(async () => {
    await queryClient.fetchQuery({
      ...projectOptions("Factory"),
      staleTime: 0,
    });
  });
  const save = screen.getByRole("button", { name: "Save" });
  await user.click(save);
  expect(await screen.findByRole("alert")).toHaveTextContent(/save conflict/i);
  expect(path).toHaveValue("draft");
  expect(aarch64).not.toBeChecked();
  expect(save).toBeDisabled();
  expect(requests).toEqual([
    {
      version: '"v1"',
      body: {
        repositories: [
          {
            name: "standard",
            archs: ["x86_64"],
            paths: [{ project: "Base", repository: "draft" }],
          },
        ],
      },
    },
  ]);
  await user.click(screen.getByRole("button", { name: "Reload latest" }));
  expect(
    await screen.findByRole("rowheader", { name: "latest" }),
  ).toBeVisible();
  expect(screen.queryByRole("alert")).toBeNull();
  await user.click(screen.getByRole("button", { name: "Edit" }));
  await user.click(screen.getByRole("button", { name: "Remove repository" }));
  await user.click(screen.getByRole("button", { name: "Save" }));
  expect(await screen.findByText("No repositories configured.")).toBeVisible();
  expect(requests[1]).toEqual({
    version: '"v2"',
    body: { repositories: [] },
  });
});
