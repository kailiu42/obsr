import type { Page } from "@playwright/test";
import { anonymous, authenticated } from "../src/test/fixtures";
import { pkg } from "../src/test/fixtures/p1";
import { checkA11y, expect, test } from "./support/mockApi";

const home = "home:alice";
const homeOverview = `/project/show/${home}`;
const packageOverview = `/package/show/${home}/hello`;
const sourcePath = `/projects/${home}/packages/hello/files`;
const repository = "openSUSE_Tumbleweed";
const factoryPackage = "/package/show/Factory/hello";
const factoryTarget = { repository: "standard", arch: "x86_64" };
const otherFactoryTarget = { ...factoryTarget, arch: "aarch64" };
const acceptedControl =
  "Request accepted. The operation may still be in progress.";

function factoryResult(page: Page, arch: string) {
  return page.getByRole("definition").filter({
    has: page.getByRole("link", { name: `Binaries: standard ${arch}` }),
  });
}

async function expectPath(page: Page, path: string) {
  await expect(page).toHaveURL(
    (url) => decodeURIComponent(url.pathname) === path,
  );
}

async function expectRevision(page: Page, rev: number, comment: string) {
  await page.getByRole("link", { name: "Revisions", exact: true }).click();
  const list = page.getByRole("listitem").filter({
    has: page.getByRole("link", { name: `Revision ${rev}`, exact: true }),
  });
  await expect(list.getByText(comment, { exact: true })).toBeVisible();
  await expect(list.getByText("alice", { exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: /^Revision \d+$/ })).toHaveCount(
    rev,
  );
}

test("creates a project and package, checks in source changes and rebuilds the package", async ({
  page,
}) => {
  await page.goto("/project");
  await expect(
    page
      .getByRole("banner")
      .getByRole("button", { name: "alice", exact: true }),
  ).toBeVisible();
  await page.getByRole("link", { name: "Create Project", exact: true }).click();
  await expectPath(page, "/project/new");
  await expect(page.getByRole("textbox", { name: "Project name" })).toHaveValue(
    home,
  );
  await page
    .getByRole("textbox", { name: "Title", exact: true })
    .fill("Alice Builds");
  await page
    .getByRole("textbox", { name: "Description" })
    .fill("My personal build project");
  await page.getByRole("button", { name: "Add repository" }).click();
  await page.getByRole("button", { name: "Add path" }).click();
  const pathProject = page.getByRole("combobox", { name: "Path project" });
  await pathProject.fill("Fact");
  const factoryOption = page.getByRole("option", { name: "Factory" });
  await expect(factoryOption).toBeInViewport({ ratio: 1 });
  await expect(pathProject).toBeInViewport({ ratio: 1 });
  await factoryOption.click();
  await expect(pathProject).toHaveValue("Factory");
  const pathRepository = page.getByRole("combobox", {
    name: "Path repository",
  });
  await pathProject.press("Tab");
  await expect(pathRepository).toBeFocused();
  await expect(page.getByRole("option", { name: "standard" })).toBeVisible();
  await checkA11y(page);
  await pathRepository.press("ArrowDown");
  await pathRepository.press("Enter");
  const repositoryName = page.getByRole("textbox", { name: "Repository name" });
  await expect(repositoryName).toHaveValue("standard");
  await expect(page.getByRole("checkbox", { name: "x86_64" })).toBeChecked();
  await expect(page.getByRole("checkbox", { name: "aarch64" })).toBeChecked();
  await repositoryName.fill(repository);
  await page
    .getByRole("button", { name: "Create Project", exact: true })
    .click();

  await expectPath(page, homeOverview);
  await expect(
    page.getByRole("heading", { name: "Alice Builds" }),
  ).toBeVisible();
  await page
    .getByRole("link", { name: "Repositories & Flags", exact: true })
    .click();
  const configured = page
    .getByRole("table", { name: `Repositories for ${home}` })
    .getByRole("row")
    .filter({ hasText: repository });
  await expect(configured.getByRole("cell", { name: /x86_64/ })).toBeVisible();
  await expect(configured.getByRole("cell", { name: /aarch64/ })).toBeVisible();
  await expect(
    configured.getByRole("link", { name: "Factory/standard" }),
  ).toBeVisible();
  await page.getByRole("link", { name: "Overview", exact: true }).click();
  await page.getByRole("link", { name: "Create Package", exact: true }).click();
  await expectPath(page, `/package/new/${home}`);
  await page.getByRole("textbox", { name: "Package name" }).fill("hello");
  await page
    .getByRole("textbox", { name: "Title", exact: true })
    .fill("Hello world");
  await checkA11y(page);
  await page
    .getByRole("button", { name: "Create Package", exact: true })
    .click();
  await expectPath(page, packageOverview);

  await page.getByRole("link", { name: "Add File", exact: true }).click();
  await expectPath(page, `${sourcePath}/new`);
  await page.getByLabel("Files", { exact: true }).setInputFiles([
    {
      name: "hello.spec",
      mimeType: "text/plain",
      buffer: Buffer.from("Name: hello"),
    },
    {
      name: "hello.c",
      mimeType: "text/plain",
      buffer: Buffer.from("int main(void) { return 0; }\n"),
    },
  ]);
  await page
    .getByRole("textbox", { name: "Commit message" })
    .fill("Initial sources");
  await checkA11y(page);
  await page.getByRole("button", { name: "Commit files" }).click();
  await expectPath(page, packageOverview);
  const spec = page.getByRole("link", { name: "hello.spec", exact: true });
  const source = page.getByRole("link", { name: "hello.c", exact: true });
  await expect(spec).toBeVisible();
  await expect(source).toBeVisible();
  await expectRevision(page, 1, "Initial sources");

  await page.getByRole("link", { name: "Overview", exact: true }).click();
  await spec.click();
  await expectPath(page, `${sourcePath}/hello.spec`);
  const editor = page.getByRole("textbox", { name: "hello.spec", exact: true });
  await expect(editor).toHaveText("Name: hello");
  await page.getByRole("button", { name: "Edit", exact: true }).click();
  await editor.press("ControlOrMeta+a");
  await page.keyboard.insertText("Name: hello-world");
  await page
    .getByRole("textbox", { name: "Commit message" })
    .fill("Rename the spec package");
  await checkA11y(page);
  await page.getByRole("button", { name: "Save", exact: true }).click();
  await expect(page.getByText("Changes saved")).toBeVisible();
  await expect(editor).toHaveText("Name: hello-world");
  await expectRevision(page, 2, "Rename the spec package");

  await page.getByRole("link", { name: "Overview", exact: true }).click();
  await page
    .getByRole("button", { name: "Delete hello.c", exact: true })
    .click();
  const deletion = page.getByRole("dialog", { name: "Delete file?" });
  await deletion
    .getByRole("textbox", { name: "Commit message" })
    .fill("Drop the example program");
  await checkA11y(page);
  await deletion
    .getByRole("button", { name: "Delete file", exact: true })
    .click();
  await expect(deletion).toBeHidden();
  await expect(source).toHaveCount(0);
  await expect(spec).toBeVisible();
  await expectRevision(page, 3, "Drop the example program");
  await page.getByRole("link", { name: "Revision 1", exact: true }).click();
  await expect(source).toBeVisible();

  await page.getByRole("link", { name: "View latest files" }).click();
  await expect(
    page.getByRole("heading", { name: "Build Results" }),
  ).toBeVisible();
  await expect(
    page.getByRole("link", {
      name: `succeeded: hello ${repository} x86_64 build log`,
    }),
  ).toBeVisible();
  const rebuild = page.getByRole("button", { name: "Trigger Rebuild" });
  await rebuild.click();
  const dialog = page.getByRole("dialog", { name: "Trigger Rebuild" });
  await expect(dialog.getByLabel("Repository")).toBeFocused();
  await page.keyboard.press("Escape");
  await expect(dialog).toBeHidden();
  await expect(rebuild).toBeFocused();
  await rebuild.press("Enter");
  await dialog.getByLabel("Repository").selectOption(repository);
  await dialog.getByLabel("Architecture").selectOption("x86_64");
  await checkA11y(page);
  const [request] = await Promise.all([
    page.waitForRequest(
      (request) =>
        request.method() === "POST" &&
        new URL(request.url()).pathname.endsWith("/rebuild"),
    ),
    dialog.getByRole("button", { name: "Trigger Rebuild" }).click(),
  ]);
  expect(request.postDataJSON()).toEqual({
    repository,
    arch: "x86_64",
    packages: ["hello"],
  });
  await expect(page.getByText("Rebuild accepted.")).toBeVisible();
  await expect(
    page.getByRole("link", {
      name: `scheduled: hello ${repository} x86_64 build log`,
    }),
  ).toBeVisible();
  await expect(
    page.getByRole("link", {
      name: `succeeded: hello ${repository} aarch64 build log`,
    }),
  ).toBeVisible();
});

for (const [project, name] of [
  ["Factory", "other"],
  ["Base", "hello"],
] as const) {
  test(`Back discards the deletion draft from linked package ${project}/${name}`, async ({
    page,
  }) => {
    // Both packages have hello.spec at revision 2, so base_rev alone cannot
    // protect the original package from a confirmation opened on the link.
    await page.route("/ui-api/v1/projects/Factory/packages/hello", (route) =>
      route.fulfill({
        json: {
          ...pkg,
          linkinfo: { project, package: name, rev: null, error: null },
        },
      }),
    );
    await page.route(
      `/ui-api/v1/projects/${project}/packages/${name}`,
      (route) => route.fulfill({ json: { ...pkg, name } }),
    );
    const commits: string[] = [];
    page.on("request", (request) => {
      if (
        request.method() === "POST" &&
        new URL(request.url()).pathname.endsWith("/commits")
      )
        commits.push(request.url());
    });

    const original = "/package/show/Factory/hello";
    await page.goto(original);
    const link = page.getByRole("link", { name: `${project}/${name}` });
    await link.click();
    await expect(page).toHaveURL(`/package/show/${project}/${name}`);
    await expect(link).toHaveCount(0);
    const remove = page.getByRole("button", { name: "Delete hello.spec" });
    const dialog = page.getByRole("dialog", { name: "Delete file?" });
    const message = dialog.getByLabel("Commit message");
    await remove.click();
    await message.fill("Remove from linked package only");

    await page.goBack();
    await expect(page).toHaveURL(original);
    await expect(dialog).toHaveCount(0);
    await expect(link).toBeVisible();
    await remove.click();
    await expect(message).toHaveValue("");
    expect(commits).toEqual([]);
  });
}

test("a project rebuild defaults to all targets", async ({ page, writes }) => {
  writes.seedFactory();
  await page.goto("/project/show/Factory");
  for (const arch of ["x86_64", "aarch64"]) {
    await expect(
      page.getByRole("link", { name: `Succeeded: 1, standard / ${arch}` }),
    ).toBeVisible();
  }
  await page.getByRole("button", { name: "Trigger Rebuild" }).click();
  const dialog = page.getByRole("dialog", { name: "Trigger Rebuild" });
  await dialog.getByRole("button", { name: "Trigger Rebuild" }).click();
  await expect(page.getByText("Rebuild accepted.")).toBeVisible();
  for (const arch of ["x86_64", "aarch64"]) {
    await expect(
      page.getByRole("link", { name: `Scheduled: 1, standard / ${arch}` }),
    ).toBeVisible();
  }
});

test("prefills a subproject namespace and creates the child", async ({
  page,
  writes,
}) => {
  writes.seedFactory();
  await page.goto("/project/show/Factory");
  await page.getByRole("link", { name: "Create Subproject" }).click();
  await expect(page).toHaveURL(
    (url) => url.searchParams.get("namespace") === "Factory",
  );
  const name = page.getByRole("textbox", { name: "Project name" });
  await expect(name).toHaveValue("Factory:");
  await name.fill("Factory:Staging");
  await page.getByRole("button", { name: "Create Subproject" }).click();
  await expectPath(page, "/project/show/Factory:Staging");
  await expect(
    page.getByRole("heading", { name: "Factory:Staging" }),
  ).toBeVisible();
});

test("a concurrent repository edit must be reloaded before saving", async ({
  page,
  writes,
}) => {
  writes.seedFactory();
  await page.goto("/repositories/Factory");
  await page.getByRole("button", { name: "Edit", exact: true }).click();
  const path = page.getByRole("combobox", { name: "Path repository" });
  await expect(path).toHaveValue("standard");
  await path.fill("my-draft");

  writes.replaceRepositories("Factory", [
    {
      name: "standard",
      archs: ["x86_64"],
      paths: [{ project: "Base", repository: "mirror" }],
    },
  ]);
  const save = page.getByRole("button", { name: "Save", exact: true });
  await save.click();
  const reload = page.getByRole("button", { name: "Reload latest" });
  await expect(reload).toBeVisible();
  await expect(path).toHaveValue("my-draft");
  await reload.click();
  await expect(page.getByRole("link", { name: "Base/mirror" })).toBeVisible();
  await page.getByRole("button", { name: "Edit", exact: true }).click();
  await expect(path).toHaveValue("mirror");
  await path.fill("updated");
  await save.click();
  await expect(page.getByRole("link", { name: "Base/updated" })).toBeVisible();
});

for (const visitor of ["anonymous", "read-only"] as const) {
  test(`${visitor} visitors cannot access project or package write actions`, async ({
    page,
    writes,
  }) => {
    writes.seedFactory(false);
    const session =
      visitor === "anonymous"
        ? anonymous
        : {
            ...authenticated,
            user: {
              ...authenticated.user,
              login: "viewer",
              home_project: "home:viewer",
            },
          };
    await page.route("/ui-api/v1/session", (route) =>
      route.fulfill({ json: session }),
    );
    const banner = page.getByRole("banner");
    await page.goto("/project");
    if (visitor === "anonymous") {
      await expect(banner.getByRole("link", { name: "Log In" })).toBeVisible();
      await expect(
        page.getByRole("link", { name: "Create Project" }),
      ).toHaveCount(0);
    } else {
      await expect(
        banner.getByRole("button", { name: "viewer", exact: true }),
      ).toBeVisible();
    }

    await page.getByRole("link", { name: "Factory", exact: true }).click();
    await expect(
      page.getByRole("heading", { name: "Factory distribution" }),
    ).toBeVisible();
    await expect(
      page.getByRole("link", { name: "Create Subproject" }),
    ).toHaveCount(0);
    await expect(
      page.getByRole("link", { name: "Create Package" }),
    ).toHaveCount(0);
    await expect(
      page.getByRole("button", { name: "Trigger Rebuild" }),
    ).toHaveCount(0);
    await page
      .getByRole("link", { name: "Repositories & Flags", exact: true })
      .click();
    await expect(
      page.getByRole("table", { name: "Repositories for Factory" }),
    ).toBeVisible();
    await expect(
      page.getByRole("button", { name: "Edit", exact: true }),
    ).toHaveCount(0);
    await page.getByRole("link", { name: "Overview", exact: true }).click();
    await page.getByRole("link", { name: "hello", exact: true }).click();
    await expect(
      page.getByRole("heading", { name: "Hello world" }),
    ).toBeVisible();
    await expect(
      page.getByRole("link", { name: "Add File", exact: true }),
    ).toHaveCount(0);
    await expect(page.getByRole("button", { name: /^Delete / })).toHaveCount(0);
    await expect(
      page.getByRole("button", { name: "Wipe binaries" }),
    ).toHaveCount(0);
    await expect(
      page.getByRole("button", { name: "Trigger Rebuild" }),
    ).toHaveCount(0);
    await page.getByRole("link", { name: "hello.spec", exact: true }).click();
    await expect(page.getByRole("link", { name: "Download" })).toBeVisible();
    await expect(
      page.getByRole("button", { name: "Edit", exact: true }),
    ).toHaveCount(0);

    await page.goto("/package/new/Factory");
    await expect(
      page.getByText(
        "You don’t have permission to create a package in this project.",
      ),
    ).toBeVisible();
    await expect(
      page.getByRole("textbox", { name: "Package name" }),
    ).toHaveCount(0);
    await page.goto("/projects/Factory/packages/hello/files/new");
    await expect(
      page.getByText(
        "You do not have permission to change this package’s sources.",
      ),
    ).toBeVisible();
    await expect(
      page.getByRole("button", { name: "Commit files" }),
    ).toHaveCount(0);
  });
}

test("shows a friendly explanation if the server denies project creation", async ({
  page,
  writes,
}) => {
  writes.denyProjectCreation();
  await page.goto("/project");
  await page.getByRole("link", { name: "Create Project", exact: true }).click();
  const name = page.getByRole("textbox", { name: "Project name" });
  await name.fill("Denied");
  await page
    .getByRole("button", { name: "Create Project", exact: true })
    .click();
  await expect(
    page.getByText(
      "You do not have permission to create this project. Ask a project maintainer for access.",
      { exact: true },
    ),
  ).toBeVisible();
  await expect(name).toHaveValue("Denied");
  await expectPath(page, "/project/new");
});

test("aborts only the running package target after confirmation and submits once", async ({
  page,
  writes,
}) => {
  writes.seedFactory();
  writes.seedBuild("Factory", "hello", factoryTarget, "building");
  writes.seedBuild("Factory", "hello", otherFactoryTarget, "scheduled");
  const endpoint = "/ui-api/v1/projects/Factory/packages/hello/abortbuild";
  let release!: () => void;
  const pending = new Promise<void>((resolve) => {
    release = resolve;
  });
  await page.route(endpoint, async (route) => {
    await pending;
    await route.fallback();
  });
  await page.goto(factoryPackage);
  const running = factoryResult(page, "x86_64");
  const queued = factoryResult(page, "aarch64");
  const abort = running.getByRole("button", { name: "Abort build" });
  const dialog = page.getByRole("dialog", { name: "Abort build" });
  const cancel = dialog.getByRole("button", { name: "Cancel" });
  const confirm = dialog.getByRole("button", { name: "Abort build" });
  await expect(queued.getByRole("link", { name: /^scheduled:/ })).toBeVisible();
  await expect(queued.getByRole("button", { name: "Abort build" })).toHaveCount(
    0,
  );
  await expect(
    queued.getByRole("button", { name: "Restart build" }),
  ).toHaveCount(0);

  await abort.click();
  await expect(dialog).toContainText("hello in Factory for standard / x86_64");
  await expect(cancel).toBeFocused();
  await cancel.click();
  await expect(dialog).toBeHidden();
  await expect(abort).toBeFocused();
  await abort.click();
  await page.keyboard.press("Escape");
  await expect(dialog).toBeHidden();
  await expect(abort).toBeFocused();
  expect(writes.buildRequests).toEqual([]);

  await abort.click();
  const request = page.waitForRequest(
    (req) => new URL(req.url()).pathname === endpoint,
  );
  try {
    // Double activation in the same task, before React can rerender.
    await confirm.evaluate((button: HTMLButtonElement) => {
      button.click();
      button.click();
    });
    await request;
    await expect(confirm).toBeDisabled();
    await expect(dialog.getByText("Sending request…")).toBeVisible();
    await expect(running.getByText(acceptedControl)).toHaveCount(0);
  } finally {
    release();
  }
  await expect(dialog).toBeHidden();
  await expect(
    running.getByRole("status").filter({ hasText: acceptedControl }),
  ).toBeVisible();
  await expect(running.getByRole("link", { name: /^failed:/ })).toBeVisible();
  await expect(abort).toHaveCount(0);
  await expect(queued.getByRole("link", { name: /^scheduled:/ })).toBeVisible();
  expect(writes.buildRequests).toEqual([
    {
      project: "Factory",
      packageName: "hello",
      action: "abortbuild",
      body: factoryTarget,
      csrf: authenticated.csrf_token,
    },
  ]);
});

for (const scope of ["target", "package"] as const) {
  test(`wipes ${scope} binaries without retaining cached artifacts`, async ({
    page,
    writes,
  }) => {
    writes.seedFactory();
    for (const target of [factoryTarget, otherFactoryTarget]) {
      writes.seedBuild(
        "Factory",
        "hello",
        target,
        scope === "target" && target === factoryTarget
          ? "building"
          : "succeeded",
        [
          {
            filename: `hello.${target.arch}.rpm`,
            size: 1024,
            mtime: 1_700_000_000,
          },
        ],
      );
    }
    await page.goto(factoryPackage);
    const binariesLink = (arch: string) =>
      page.getByRole("link", { name: `Binaries: standard ${arch}` });
    const artifact = (arch: string) =>
      page.getByRole("rowheader", { name: `hello.${arch}.rpm` });
    for (const arch of ["x86_64", "aarch64"]) {
      await binariesLink(arch).click();
      await expect(artifact(arch)).toBeVisible();
      await page.goBack();
    }
    const area =
      scope === "target"
        ? factoryResult(page, "x86_64")
        : page.locator(".core-toolbar");
    await area.getByRole("button", { name: "Wipe binaries" }).click();
    const dialog = page.getByRole("dialog", { name: "Wipe binaries" });
    await expect(dialog).toContainText(
      scope === "target"
        ? "hello in Factory for standard / x86_64"
        : "hello in Factory across all repositories and architectures",
    );
    await dialog.getByRole("button", { name: "Wipe binaries" }).click();
    await expect(area.getByText(acceptedControl)).toBeVisible();
    if (scope === "target") {
      await expect(
        area.getByRole("link", { name: /^building:/ }),
      ).toBeVisible();
    }
    expect(writes.buildRequests).toEqual([
      {
        project: "Factory",
        packageName: "hello",
        action: "wipebinaries",
        body: scope === "target" ? factoryTarget : {},
        csrf: authenticated.csrf_token,
      },
    ]);
    for (const arch of ["x86_64", "aarch64"]) {
      await binariesLink(arch).click();
      if (scope === "package" || arch === "x86_64") {
        await expect(
          page.getByText("No binaries are available for this build target."),
        ).toBeVisible();
        await expect(artifact(arch)).toHaveCount(0);
      } else {
        await expect(artifact(arch)).toBeVisible();
      }
      await page.goBack();
    }
  });
}
