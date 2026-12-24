import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse } from "msw";
import { useState } from "react";
import { expect, test } from "vitest";
import type { Schema } from "../../api/client";
import { projectOptions } from "../../api/queries/projects";
import { project } from "../../test/fixtures/p1";
import { server } from "../../test/server";
import {
  RepositoriesEditor,
  type RepositoryDraft,
  repositoryDrafts,
  repositoryInputs,
} from "./RepositoriesEditor";

const projectsPath = "/ui-api/v1/projects";

function detail(
  name: string,
  repository: string,
  archs: string[] = ["x86_64"],
): Schema["ProjectDetail"] {
  return {
    ...project,
    name,
    repositories: [{ name: repository, archs, paths: [] }],
  };
}

function open(initial: RepositoryDraft[] = []) {
  const client = new QueryClient();
  const user = userEvent.setup();
  let drafts = initial;
  function Editor() {
    const [repositories, setRepositories] = useState(initial);
    return (
      <RepositoriesEditor
        repositories={repositories}
        onChange={(next) => {
          drafts = next;
          setRepositories(next);
        }}
      />
    );
  }

  render(
    <QueryClientProvider client={client}>
      <Editor />
    </QueryClientProvider>,
  );
  return { client, user, inputs: () => repositoryInputs(drafts) };
}

function pathFields(index: number) {
  const row = within(screen.getByRole("group", { name: `Path ${index}` }));
  return {
    project: row.getByRole("combobox", { name: "Path project" }),
    repository: row.getByRole("combobox", { name: "Path repository" }),
    remove: row.getByRole("button", { name: "Remove path" }),
  };
}

function addPath(user: ReturnType<typeof userEvent.setup>) {
  return user.click(screen.getByRole("button", { name: "Add path" }));
}

async function addRepository(user: ReturnType<typeof userEvent.setup>) {
  await user.click(screen.getByRole("button", { name: "Add repository" }));
  await addPath(user);
  return screen.getByRole("textbox", { name: "Repository name" });
}

test("searches only the current project text and first page, and selects both values by keyboard", async () => {
  const requests: { q: string | null; cursor: string | null }[] = [];
  let detailRequests = 0;
  server.use(
    http.get(projectsPath, ({ request }) => {
      const params = new URL(request.url).searchParams;
      const q = params.get("q");
      const cursor = params.get("cursor");
      requests.push({ q, cursor });
      return HttpResponse.json({
        items: [{ name: q === "Fac" ? "Factory" : "Base", title: "" }],
        next_cursor: cursor ? null : "more",
      });
    }),
    http.get(`${projectsPath}/Base`, () => {
      detailRequests += 1;
      return HttpResponse.json(
        detail("Base", "Standard", ["legacy", "aarch64"]),
      );
    }),
  );
  const { user, inputs } = open();
  const name = await addRepository(user);
  const first = pathFields(1);
  await user.type(first.project, "Fac");
  expect(await screen.findByRole("option", { name: "Factory" })).toBeVisible();
  await user.clear(first.project);
  await user.type(first.project, "Ba");
  expect(screen.queryByRole("option", { name: "Factory" })).toBeNull();
  expect(await screen.findByRole("option", { name: "Base" })).toBeVisible();
  expect(detailRequests).toBe(0);
  await user.keyboard("{ArrowDown}{Enter}");
  expect(first.project).toHaveValue("Base");
  await waitFor(() => expect(detailRequests).toBe(1));
  await user.tab();
  expect(first.repository).toHaveFocus();
  await user.type(first.repository, "stand");
  expect(await screen.findByRole("option", { name: "Standard" })).toBeVisible();
  await user.keyboard("{ArrowDown}{Enter}");
  expect(first.repository).toHaveValue("Standard");
  expect(name).toHaveValue("Standard");
  expect(
    await screen.findByRole("checkbox", {
      name: /^legacy\s*\(not in catalog\)$/,
    }),
  ).toBeChecked();
  expect(requests).toEqual([
    { q: "Fac", cursor: null },
    { q: "Ba", cursor: null },
  ]);
  expect(inputs()).toEqual([
    {
      name: "Standard",
      archs: ["legacy", "aarch64"],
      paths: [{ project: "Base", repository: "Standard" }],
    },
  ]);
});

test.each([false, true])(
  "keeps manual project and repository entry without suggestions (lookup failure: %s)",
  async (failed) => {
    const failure = () => new HttpResponse(null, { status: 503 });
    server.use(
      http.get(projectsPath, () =>
        failed
          ? failure()
          : HttpResponse.json({ items: [], next_cursor: null }),
      ),
      http.get(`${projectsPath}/Custom`, () =>
        failed
          ? failure()
          : HttpResponse.json({ ...project, name: "Custom", repositories: [] }),
      ),
    );
    const { user, inputs } = open();
    const name = await addRepository(user);
    await user.type(name, "custom");
    const first = pathFields(1);
    await user.type(first.project, "Custom");
    const projectStatus = failed
      ? "Could not load projects."
      : "No matching projects.";
    expect(
      await screen.findByText(`${projectStatus} You can enter a project name.`),
    ).toBeVisible();
    await user.tab();
    expect(first.repository).toHaveFocus();
    const repositoryStatus = failed
      ? "Could not load repositories."
      : "No matching repositories.";
    expect(
      await screen.findByText(
        `${repositoryStatus} You can enter a repository name.`,
      ),
    ).toBeVisible();
    await user.type(first.repository, "local");
    await user.tab();
    expect(inputs()).toEqual([
      {
        name: "custom",
        archs: [],
        paths: [{ project: "Custom", repository: "local" }],
      },
    ]);
  },
);

test.each(["name", "architectures"] as const)(
  "a manually cleared %s stays blank while the other field defaults",
  async (touched) => {
    server.use(
      http.get(`${projectsPath}/Base`, () =>
        HttpResponse.json(detail("Base", "standard")),
      ),
    );
    const { user } = open();
    const name = await addRepository(user);
    const arch = await screen.findByRole("checkbox", { name: "x86_64" });
    if (touched === "name") {
      await user.type(name, "draft");
      await user.clear(name);
    } else {
      await user.click(arch);
      await user.click(arch);
    }
    const first = pathFields(1);
    await user.type(first.project, "Base");
    await user.tab();
    await user.type(first.repository, "standard");
    await screen.findByRole("option", { name: "standard" });
    expect(name).toHaveValue("");
    expect(arch).not.toBeChecked();
    await user.tab();
    expect(name).toHaveValue(touched === "name" ? "" : "standard");
    if (touched === "name") expect(arch).toBeChecked();
    else expect(arch).not.toBeChecked();
  },
);

function holdDetail(value: Schema["ProjectDetail"]) {
  let resolve!: (value: Schema["ProjectDetail"]) => void;
  const response = new Promise<Schema["ProjectDetail"]>((done) => {
    resolve = done;
  });
  return { response, release: () => resolve(value), value };
}

test("ignores results for replaced or removed paths and defaults the surviving path only once", async () => {
  const stale = holdDetail(detail("Old", "late", ["aarch64"]));
  const removed = holdDetail(detail("Gone", "deleted", ["aarch64"]));
  server.use(
    http.get(`${projectsPath}/Old`, async () =>
      HttpResponse.json(await stale.response),
    ),
    http.get(`${projectsPath}/Gone`, async () =>
      HttpResponse.json(await removed.response),
    ),
    http.get(`${projectsPath}/Base`, () =>
      HttpResponse.json(detail("Base", "standard", [])),
    ),
    http.get(`${projectsPath}/Later`, () =>
      HttpResponse.json(detail("Later", "later", ["aarch64"])),
    ),
  );
  const { client, user, inputs } = open();
  const name = await addRepository(user);
  const first = pathFields(1);
  await user.type(first.project, "Old");
  await user.tab();
  await user.type(first.repository, "late");
  await user.tab();
  await user.clear(first.project);
  await user.type(first.project, "Gone");
  expect(first.repository).toHaveValue("");
  await user.tab();
  await user.type(first.repository, "deleted");
  await addPath(user);
  const survivor = pathFields(2);
  await user.type(survivor.project, "Base");
  await user.tab();
  await screen.findByRole("option", { name: "standard" });
  await act(async () => {
    stale.release();
    // Shared observers can publish these results even after this row cancels.
    client.setQueryData(projectOptions("Old").queryKey, stale.value);
  });
  expect(name).toHaveValue("");
  expect(first.repository).toHaveValue("deleted");
  await user.click(first.remove);
  await act(async () => {
    removed.release();
    client.setQueryData(projectOptions("Gone").queryKey, removed.value);
  });
  expect(name).toHaveValue("");
  expect(pathFields(1).repository).toBe(survivor.repository);
  expect(survivor.project).toHaveValue("Base");
  await user.click(survivor.repository);
  await user.click(screen.getByRole("option", { name: "standard" }));
  expect(name).toHaveValue("standard");

  // The first target had no architectures. Refreshing it and replacing it
  // with another path must both leave that untouched field blank.
  await act(async () => {
    client.setQueryData(
      projectOptions("Base").queryKey,
      detail("Base", "standard", ["aarch64"]),
    );
  });
  expect(screen.getByRole("checkbox", { name: "aarch64" })).not.toBeChecked();
  await user.click(pathFields(1).remove);
  await addPath(user);
  const later = pathFields(1);
  await user.type(later.project, "Later");
  await user.tab();
  await user.click(await screen.findByRole("option", { name: "later" }));
  expect(inputs()).toEqual([
    {
      name: "standard",
      archs: [],
      paths: [{ project: "Later", repository: "later" }],
    },
  ]);
});

test("reconfirming an existing path preserves the repository, read-only name, and unlisted architectures", async () => {
  server.use(
    http.get(`${projectsPath}/Base`, () =>
      HttpResponse.json(detail("Base", "standard")),
    ),
  );
  const existing = [
    {
      name: "unchanged",
      archs: ["legacy"],
      paths: [{ project: "Base", repository: "standard" }],
    },
  ];
  const { user, inputs } = open(repositoryDrafts(existing));
  const first = pathFields(1);
  await user.click(first.project);
  await user.tab();
  expect(first.repository).toHaveValue("standard");
  await user.click(await screen.findByRole("option", { name: "standard" }));
  expect(
    screen.getByRole("textbox", { name: /Repository name/ }),
  ).toHaveAttribute("readonly");
  expect(
    await screen.findByRole("checkbox", {
      name: /^legacy\s*\(not in catalog\)$/,
    }),
  ).toBeChecked();
  expect(inputs()).toEqual(existing);
});
