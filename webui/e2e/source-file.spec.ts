import type { Locator } from "@playwright/test";
import { expectHighlight } from "./support/editor";
import { expect, test } from "./support/mockApi";
import type { Schema } from "../src/api/client";
import { files } from "../src/test/fixtures/p1";

const pkg = "/projects/Factory/packages/hello";
const api = `/ui-api/v1${pkg}`;
const file = `${pkg}/files/hello.spec`;
const overview = "/package/show/Factory/hello";

for (const [filename, content, token] of [
  ["hello.spec", "Name: hello", "Name:"],
  ["build.sh", "if true; then exit; fi", "if"],
  ["build.yaml", "build: hello", "build"],
  ["build.json", '{"count": 3}', "3"],
  ["_service", "<services/>", "services"],
] as const) {
  test(`${filename} stays highlighted when editing`, async ({ page }) => {
    await page.route(`${api}/files?*`, (route) =>
      route.fulfill({
        json: {
          ...files,
          files: [{ ...files.files[0], name: filename }],
        },
      }),
    );
    await page.route(`${api}/files/${filename}?*`, (route) =>
      route.fulfill({
        body: Buffer.from(content),
        contentType: "application/octet-stream",
      }),
    );
    await page.goto(`${pkg}/files/${filename}`);
    const editor = page.getByRole("textbox", { name: filename });
    await expect(editor).toHaveText(content);
    await expect(editor).toHaveAttribute("aria-readonly", "true");
    await expectHighlight(editor, token);
    await page.getByRole("button", { name: "Edit", exact: true }).click();
    await expect(editor).toBeEditable();
    await expectHighlight(editor, token);
  });
}

for (const width of [390, 1365]) {
  test(`contains long source lines inside the editor at ${width}px`, async ({
    page,
  }) => {
    const line = `Name: ${"a".repeat(300)}`;
    await page.setViewportSize({ width, height: 900 });
    await page.route(`${api}/files/hello.spec?*`, (route) =>
      route.fulfill({ body: line, contentType: "application/octet-stream" }),
    );
    await page.goto(file);
    const editor = page.getByRole("textbox", { name: "hello.spec" });
    const scroller = page.locator(".cm-scroller");

    for (const mode of ["read-only", "editing"]) {
      await test.step(mode, async () => {
        if (mode === "editing") {
          await page.getByRole("button", { name: "Edit", exact: true }).click();
          await expect(editor).toBeEditable();
        } else {
          await expect(editor).toHaveAttribute("aria-readonly", "true");
        }
        await expect(editor).toHaveText(line);
        expect(
          await page.evaluate(
            () => document.documentElement.scrollWidth - window.innerWidth,
          ),
        ).toBeLessThanOrEqual(0);
        expect(
          await scroller.evaluate((element) => {
            element.scrollLeft = element.scrollWidth;
            return element.scrollLeft;
          }),
        ).toBeGreaterThan(0);
      });
    }
  });
}

test("creates an empty file named new and opens it for editing", async ({
  page,
  writes,
}) => {
  writes.seedFactory();
  await page.goto(`${pkg}/files/new`);
  await page.getByLabel("Filename", { exact: true }).fill("new");
  await page.getByLabel("Commit message").fill("Start a new file");
  await page.getByRole("button", { name: "Commit files" }).click();
  await page.getByRole("link", { name: "new", exact: true }).click();
  await page.getByRole("button", { name: "Edit", exact: true }).click();
  await expect(
    page.getByRole("textbox", { name: "new", exact: true }),
  ).toHaveText("");
});

function editorContrast(editor: Locator) {
  return editor.evaluate((content) => {
    const canvas = document.createElement("canvas");
    canvas.width = canvas.height = 1;
    const context = canvas.getContext("2d", { willReadFrequently: true })!;
    function luminance(color: string) {
      context.fillStyle = color;
      context.fillRect(0, 0, 1, 1);
      const rgba = context.getImageData(0, 0, 1, 1).data;
      function linearize(byte: number) {
        const channel = byte / 255;
        return channel <= 0.04045
          ? channel / 12.92
          : ((channel + 0.055) / 1.055) ** 2.4;
      }
      return (
        0.2126 * linearize(rgba[0]!) +
        0.7152 * linearize(rgba[1]!) +
        0.0722 * linearize(rgba[2]!)
      );
    }
    function ratio(foreground: string, background: string) {
      const a = luminance(foreground);
      const b = luminance(background);
      return (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
    }
    const frame = content.closest(".cm-editor")!;
    const gutter = getComputedStyle(frame.querySelector(".cm-gutters")!);
    const background = getComputedStyle(frame).backgroundColor;
    const token = getComputedStyle(
      content.querySelector(".tok-heading")!,
    ).color;
    return {
      background,
      token,
      minimum: Math.min(
        ratio(getComputedStyle(content).color, background),
        ratio(token, background),
        ratio(gutter.color, gutter.backgroundColor),
      ),
    };
  });
}

test("a live theme change keeps editor contrast, draft, selection and undo", async ({
  page,
  writes,
}) => {
  writes.seedFactory();
  await page.emulateMedia({ colorScheme: "light" });
  await page.goto(file);
  await page.getByRole("button", { name: "Edit", exact: true }).click();

  const editor = page.getByRole("textbox", { name: "hello.spec" });
  const comment = page.getByLabel("Commit message");
  await comment.fill("Keep the draft");
  await editor.press("End");
  await page.keyboard.insertText(" draft");
  await expect(editor).toHaveText("Name: hello draft");
  await editor.press("Home");
  await editor.press("Shift+ArrowRight");
  const light = await editorContrast(editor);
  expect(light.minimum).toBeGreaterThanOrEqual(4.5);

  await page.emulateMedia({ colorScheme: "dark" });
  await expect(page.locator("html")).toHaveClass(/\bdark\b/);
  await expect(editor).toBeFocused();
  await expect(editor).toHaveText("Name: hello draft");
  await expect(comment).toHaveValue("Keep the draft");
  const dark = await editorContrast(editor);
  expect(dark.background).not.toBe(light.background);
  expect(dark.token).not.toBe(light.token);
  expect(dark.minimum).toBeGreaterThanOrEqual(4.5);

  await page.keyboard.insertText("n");
  await expect(editor).toHaveText("name: hello draft");
  await editor.press("ControlOrMeta+z");
  await expect(editor).toHaveText("Name: hello draft");
  await editor.press("ControlOrMeta+z");
  await expect(editor).toHaveText("Name: hello");
});

for (const reason of ["oversized", "invalid UTF-8"]) {
  test(`${reason} sources are download-only`, async ({ page, writes }) => {
    writes.seedFactory();
    const oversized = reason === "oversized";
    await page.route(`${api}/files?*`, (route) =>
      route.fulfill({
        json: {
          ...files,
          files: files.files.map((entry) => ({
            ...entry,
            size: oversized ? 2 * 1024 * 1024 + 1 : 1,
          })),
        },
      }),
    );
    let reads = 0;
    await page.route(`${api}/files/hello.spec?*`, (route) => {
      reads++;
      return route.fulfill({
        body: Buffer.from([0xff]),
        contentType: "application/octet-stream",
      });
    });
    await page.goto(file);
    await expect(
      page.getByText(/cannot be opened in the editor/),
    ).toBeVisible();
    await expect(page.getByRole("link", { name: "Download" })).toHaveAttribute(
      "href",
      `${api}/files/hello.spec?rev=2&expand=false`,
    );
    await expect(
      page.getByRole("button", { name: "Edit", exact: true }),
    ).toHaveCount(0);
    expect(reads).toBe(oversized ? 0 : 1);
  });
}

for (const [label, content] of [
  ["CRLF and LF", "a\r\nb\nc"],
  ["LF and CRLF", "a\nb\r\nc"],
  ["CR and CRLF", "a\rb\r\nc"],
] as const) {
  test(`${label} mixed sources remain readable and downloadable but not editable`, async ({
    page,
    writes,
  }) => {
    writes.seedFactory();
    await page.route(`${api}/files/hello.spec?*`, (route) =>
      route.fulfill({
        contentType: "application/octet-stream",
        body: Buffer.from(content),
      }),
    );
    await page.goto(file);
    await expect(page.getByText(/mixed line endings/)).toBeVisible();
    await expect(
      page.getByRole("textbox", { name: "hello.spec" }),
    ).toHaveAttribute("aria-readonly", "true");
    await expect(
      page.getByRole("button", { name: "Edit", exact: true }),
    ).toHaveCount(0);
    await expect(page.getByRole("link", { name: "Download" })).toHaveAttribute(
      "href",
      `${api}/files/hello.spec?rev=2&expand=false`,
    );
  });
}

test("editing the first character preserves CRLF including the final newline", async ({
  page,
  writes,
}) => {
  writes.seedFactory();
  await page.route(`${api}/files/hello.spec?rev=2&expand=false`, (route) =>
    route.fulfill({
      contentType: "application/octet-stream",
      body: Buffer.from("a\r\nb\r\nc\r\n"),
    }),
  );
  await page.goto(file);
  await page.getByRole("button", { name: "Edit", exact: true }).click();
  const editor = page.getByRole("textbox", { name: "hello.spec" });
  await editor.press("Control+Home");
  await editor.press("Shift+ArrowRight");
  await page.keyboard.insertText("A");
  await page.getByLabel("Commit message").fill("Capitalize first letter");
  const upload = page.waitForRequest(`${api}/blobs/hello.spec`);
  await page.getByRole("button", { name: "Save", exact: true }).click();
  await expect(page.getByText("Changes saved")).toBeVisible();
  expect((await upload).postDataBuffer()).toEqual(
    Buffer.from("A\r\nb\r\nc\r\n"),
  );
});

for (const code of ["stale_revision", "upload_pending"]) {
  test(`${code} keeps the draft and offers only applicable recovery`, async ({
    page,
    writes,
  }) => {
    writes.seedFactory();
    await page.route(`${api}/commits`, (route) =>
      route.fulfill({
        status: 409,
        contentType: "application/problem+json",
        json: { type: "about:blank", code, status: 409, title: "Conflict" },
      }),
    );
    await page.goto(file);
    await page.getByRole("button", { name: "Edit", exact: true }).click();
    const editor = page.getByRole("textbox", { name: "hello.spec" });
    await editor.press("ControlOrMeta+a");
    await page.keyboard.insertText("Name: draft");
    const comment = page.getByLabel("Commit message");
    await comment.fill("Keep my changes");
    await page.getByRole("button", { name: "Save", exact: true }).click();
    const stale = code === "stale_revision";
    await expect(page.getByRole("alert")).toContainText(
      stale
        ? "newer revision"
        : /commit or discard.*OBSR Rust CLI \(osc\).*try again/i,
    );
    await expect(editor).toHaveText("Name: draft");
    await expect(comment).toHaveValue("Keep my changes");
    const reload = page.getByRole("button", { name: "Reload latest" });
    if (stale) {
      await reload.click();
      await expect(editor).toHaveText("Name: hello");
    } else {
      await expect(reload).toHaveCount(0);
    }
  });
}

test("Escape and Cancel discard a source deletion draft and restore focus", async ({
  page,
  writes,
}) => {
  writes.seedFactory();
  const mutations: string[] = [];
  page.on("request", (request) => {
    const { pathname } = new URL(request.url());
    if (
      (request.method() === "POST" && pathname === `${api}/commits`) ||
      (request.method() === "DELETE" && pathname.startsWith(`${api}/`))
    ) {
      mutations.push(pathname);
    }
  });

  await page.goto(overview);
  const trigger = page.getByRole("button", {
    name: "Delete hello.spec",
    exact: true,
  });
  const dialog = page.getByRole("dialog", { name: "Delete file?" });
  const cancel = dialog.getByRole("button", { name: "Cancel" });
  const comment = dialog.getByRole("textbox", { name: "Commit message" });

  await trigger.press("Enter");
  await expect(cancel).toBeFocused();
  await comment.fill("Remove obsolete spec");
  await page.mouse.click(1, 1);
  await expect(comment).toHaveValue("Remove obsolete spec");
  await comment.press("Escape");
  await expect(dialog).toBeHidden();
  await expect(trigger).toBeFocused();

  await page.keyboard.press("Enter");
  await expect(comment).toHaveValue("");
  await comment.fill("Discard this draft too");
  await page.keyboard.press("Tab");
  await expect(cancel).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(dialog).toBeHidden();
  await expect(trigger).toBeFocused();
  await expect(page.getByRole("link", { name: "hello.spec" })).toBeVisible();
  expect(mutations).toEqual([]);
});

test("source deletion requires a reload after a conflict and submits once while pending", async ({
  page,
  writes,
}) => {
  writes.seedFactory();
  await page.goto(overview);
  await page.getByRole("button", { name: "Delete hello.spec" }).click();
  const dialog = page.getByRole("dialog", { name: "Delete file?" });
  const comment = dialog.getByRole("textbox", { name: "Commit message" });
  const submit = dialog.getByRole("button", {
    name: "Delete file",
    exact: true,
  });
  await expect(dialog).toHaveAccessibleDescription(/revision 2/);
  await comment.fill("  Remove obsolete spec  ");

  // Advance the mock server's head without changing the open dialog.
  const concurrentStatus = await page.evaluate(async (api) => {
    const upload = await fetch(`${api}/blobs/README`, {
      method: "PUT",
      headers: { "Content-Type": "application/octet-stream" },
      body: "Concurrent change",
    });
    if (!upload.ok) return upload.status;
    const { md5 } = await upload.json();
    const commit = await fetch(`${api}/commits`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        base_rev: 2,
        comment: "Add README",
        delete: [],
        upsert: [{ name: "README", md5 }],
      }),
    });
    return commit.status;
  }, api);
  expect(concurrentStatus).toBe(200);

  const commits: Schema["SourceCommit"][] = [];
  let release!: () => void;
  const pending = new Promise<void>((resolve) => {
    release = resolve;
  });
  await page.route(`${api}/commits`, async (route) => {
    const body = route.request().postDataJSON() as Schema["SourceCommit"];
    commits.push(body);
    if (body.base_rev === 3) await pending;
    await route.fallback();
  });

  try {
    await submit.click();
    await expect(dialog.getByRole("alert")).toContainText("newer revision");
    await expect(submit).toBeDisabled();
    await expect(comment).toHaveValue("  Remove obsolete spec  ");
    await dialog.getByRole("button", { name: "Reload latest" }).click();
    await expect(dialog).toHaveAccessibleDescription(/revision 3/);
    await expect(dialog.getByRole("alert")).toHaveCount(0);
    await expect(comment).toHaveValue("  Remove obsolete spec  ");

    await submit.click();
    await expect(
      dialog.getByRole("button", { name: "Deleting…" }),
    ).toBeDisabled();
    await expect(dialog.getByRole("button", { name: "Cancel" })).toBeDisabled();
    await expect(comment).toBeDisabled();
    await page.keyboard.press("Enter");
    await page.keyboard.press("Escape");
    await expect(dialog).toBeVisible();
  } finally {
    release();
  }

  await expect(dialog).toBeHidden();
  await expect(page.getByRole("link", { name: "hello.spec" })).toHaveCount(0);
  await expect(page.getByRole("link", { name: "README" })).toBeVisible();
  const deletion = {
    comment: "Remove obsolete spec",
    delete: ["hello.spec"],
    upsert: [],
  };
  expect(commits).toEqual([
    { ...deletion, base_rev: 2 },
    { ...deletion, base_rev: 3 },
  ]);
});
