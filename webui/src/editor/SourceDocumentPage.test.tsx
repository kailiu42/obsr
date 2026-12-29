import { EditorView } from "@codemirror/view";
import { QueryClientProvider } from "@tanstack/react-query";
import { createMemoryHistory, RouterProvider } from "@tanstack/react-router";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse } from "msw";
import { afterEach, beforeAll, expect, test, vi } from "vitest";
import { queryClient, sessionPath } from "../api/client";
import { keys } from "../api/keys";
import { documentOptions } from "../api/queries/meta";
import { createAppRouter } from "../router";
import { authenticated } from "../test/fixtures";
import { meta, project } from "../test/fixtures/p1";
import { problemResponse, server } from "../test/server";

const projectPath = "/ui-api/v1/projects/Factory";
const metaPath = `${projectPath}/meta`;
const projectMeta = documentOptions("Factory", undefined, "meta");
const newContent =
  '<project name="Factory"><title>Factory staging</title></project>';

// jsdom advertises Apple's vendor but doesn't implement Safari's selection
// workaround. Report unsupported commands as a browser would.
beforeAll(() => {
  if (typeof document.execCommand === "function") return;
  Object.assign(document, { execCommand: () => false });
  return () => {
    Reflect.deleteProperty(document, "execCommand");
  };
});

// CodeMirror measures text ranges; jsdom only provides layout on elements.
beforeAll(() => {
  if (typeof Range.prototype.getClientRects === "function") return;
  Object.assign(Range.prototype, {
    getClientRects: () => [],
    getBoundingClientRect: () => new DOMRect(),
  });
  return () => {
    Reflect.deleteProperty(Range.prototype, "getClientRects");
    Reflect.deleteProperty(Range.prototype, "getBoundingClientRect");
  };
});
afterEach(() => {
  vi.restoreAllMocks();
});

async function openDocument(path = "/projects/Factory/meta") {
  server.use(http.get(sessionPath, () => HttpResponse.json(authenticated)));
  const router = createAppRouter(
    createMemoryHistory({ initialEntries: [path] }),
  );
  await router.load();
  render(
    <QueryClientProvider client={queryClient}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  );
  await screen.findByText("Read-only");
  return userEvent.setup();
}

function editor() {
  const textbox = document
    .querySelector(".source-editor")!
    .shadowRoot!.querySelector<HTMLElement>('[role="textbox"]')!;
  return EditorView.findFromDOM(textbox)!;
}

async function startEditing(path: string, content: string) {
  const user = await openDocument(path);
  await user.click(screen.getByRole("button", { name: "Edit" }));
  const view = editor();
  view.dispatch({
    changes: { from: 0, to: view.state.doc.length, insert: content },
  });
  return user;
}

test("project metadata is read-only without edit_meta, even with edit_prjconf", async () => {
  server.use(
    http.get(projectPath, () =>
      HttpResponse.json({
        ...project,
        permissions: { edit_meta: false, edit_prjconf: true },
      }),
    ),
  );
  await openDocument();
  expect(screen.queryByRole("button", { name: "Edit" })).toBeNull();
  expect(editor().state.readOnly).toBe(true);
  expect(editor().contentDOM).toHaveAttribute("contenteditable", "false");
  expect(editor().state.sliceDoc()).toBe(meta.content);
});

test("a rejected save rolls back the optimistic document but preserves the invalid draft and detail", async () => {
  const detail = "Missing closing tag for project.";
  const invalid = "<project>";
  let optimistic;
  server.use(
    http.put(metaPath, () => {
      optimistic = queryClient.getQueryData(projectMeta.queryKey);
      return problemResponse({
        type: "about:blank",
        status: 400,
        code: "invalid_meta",
        title: "Invalid XML",
        detail,
      });
    }),
  );
  const user = await startEditing("/projects/Factory/meta", invalid);
  await user.click(screen.getByRole("button", { name: "Save" }));
  expect(await screen.findByRole("alert")).toHaveTextContent(detail);
  expect(optimistic).toEqual({ content: invalid, etag: '"v1"' });
  expect(queryClient.getQueryData(projectMeta.queryKey)).toEqual({
    ...meta,
    etag: '"v1"',
  });
  expect(editor().state.sliceDoc()).toBe(invalid);
  expect(editor().state.readOnly).toBe(false);
  expect(editor().contentDOM).toHaveAttribute("aria-invalid", "true");
  await user.click(screen.getByRole("button", { name: "Cancel" }));
  expect(editor().state.sliceDoc()).toBe(meta.content);
});

test("save checks the original ETag after a background refresh; only Reload latest replaces the conflicting draft", async () => {
  const user = await startEditing("/projects/Factory/meta", newContent);
  const latest = {
    content: '<project name="Factory"><title>Updated</title></project>',
  };
  let ifMatch;
  server.use(
    http.get(metaPath, () =>
      HttpResponse.json(latest, { headers: { ETag: '"v2"' } }),
    ),
    http.put(metaPath, ({ request }) => {
      ifMatch = request.headers.get("If-Match");
      return problemResponse({
        type: "about:blank",
        status: 412,
        code: "precondition_failed",
        title: "Precondition failed",
      });
    }),
  );
  await queryClient.fetchQuery({ ...projectMeta, staleTime: 0 });
  await user.click(screen.getByRole("button", { name: "Save" }));
  expect(await screen.findByRole("alert")).toHaveTextContent(/conflict/i);
  expect(ifMatch).toBe('"v1"');
  expect(editor().state.sliceDoc()).toBe(newContent);
  await user.click(screen.getByRole("button", { name: "Reload latest" }));
  await screen.findByText("Read-only");
  expect(editor().state.sliceDoc()).toBe(latest.content);
  expect(screen.queryByRole("alert")).toBeNull();
});

test.each([
  {
    path: "/projects/Factory/meta",
    content: newContent,
    invalidates: [
      keys.document("Factory", undefined, "meta"),
      keys.project("Factory"),
      keys.flags("Factory"),
      keys.flagBaseline("Factory"),
      keys.roles("Factory"),
      keys.results("Factory"),
    ],
  },
  {
    path: "/projects/Factory/prjconf",
    content: "Prefer: hello",
    invalidates: [
      keys.document("Factory", undefined, "prjconf"),
      keys.flagBaseline("Factory"),
    ],
  },
  {
    path: "/projects/Factory/packages/hello/meta",
    content: '<package name="hello"/>',
    invalidates: [
      keys.package("Factory", "hello"),
      keys.scmsync("Factory", "hello"),
      keys.roles("Factory", "hello"),
      keys.packageFlags("Factory", "hello"),
    ],
  },
])(
  "saves $path with If-Match and CSRF, refreshing only affected views",
  async ({ path, content, invalidates }) => {
    const user = await startEditing(path, content);
    const invalidate = vi.spyOn(queryClient, "invalidateQueries");
    const saved = { content };
    let headers: Headers | undefined;
    let body: unknown;
    server.use(
      http.put(`/ui-api/v1${path}`, async ({ request }) => {
        headers = request.headers;
        body = await request.json();
        return HttpResponse.json(saved, { headers: { ETag: '"v2"' } });
      }),
      http.get(`/ui-api/v1${path}`, () =>
        HttpResponse.json(saved, { headers: { ETag: '"v2"' } }),
      ),
    );
    await user.click(screen.getByRole("button", { name: "Save" }));
    await screen.findByText("Changes saved");
    expect(editor().state.sliceDoc()).toBe(content);
    expect(editor().state.readOnly).toBe(true);
    expect(body).toEqual(saved);
    expect(headers?.get("If-Match")).toBe('"v1"');
    expect(headers?.get("X-CSRF-Token")).toBe(authenticated.csrf_token);
    const refreshed = invalidate.mock.calls.map(
      ([filters]) => filters?.queryKey,
    );
    expect(refreshed).toHaveLength(invalidates.length);
    for (const key of invalidates) expect(refreshed).toContainEqual(key);
  },
);
