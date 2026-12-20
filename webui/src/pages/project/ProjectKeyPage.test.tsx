import { QueryClientProvider } from "@tanstack/react-query";
import { RouterProvider, createMemoryHistory } from "@tanstack/react-router";
import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse } from "msw";
import { expect, test } from "vitest";
import { queryClient, sessionPath, type Schema } from "../../api/client";
import { projectKeyOptions } from "../../api/queries/keys";
import { createAppRouter } from "../../router";
import { authenticated } from "../../test/fixtures";
import { server } from "../../test/server";

const project = "Factory";
const keyPath = `/ui-api/v1/projects/${project}/key`;
const empty = {
  key: null,
  permissions: { create: true, extend: false, delete: false },
} satisfies Schema["ProjectKeyResponse"];
const own = {
  key: {
    source: "project",
    source_project: project,
    fingerprint: "0123456789abcdef0123456789abcdef01234567",
    algorithm: "rsa",
    expires_at: null,
    armored: "-----BEGIN PGP PUBLIC KEY BLOCK-----",
  },
  permissions: { create: true, extend: true, delete: true },
} satisfies Schema["ProjectKeyResponse"];

function openKeyPage() {
  const user = userEvent.setup();
  const history = createMemoryHistory({
    initialEntries: [`/project/key/${project}`],
  });
  render(
    <QueryClientProvider client={queryClient}>
      <RouterProvider router={createAppRouter(history)} />
    </QueryClientProvider>,
  );
  return user;
}

test("an open generation confirmation cannot replace a key discovered by a refresh", async () => {
  let readback = Promise.resolve<Schema["ProjectKeyResponse"]>(empty);
  let posts = 0;
  server.use(
    http.get(sessionPath, () => HttpResponse.json(authenticated)),
    http.get(keyPath, async () => HttpResponse.json(await readback)),
    http.post(keyPath, () => {
      posts++;
      return new HttpResponse(null, { status: 204 });
    }),
  );
  const user = openKeyPage();

  const generateLabel = "Generate signing key";
  await user.click(await screen.findByRole("button", { name: generateLabel }));
  const dialog = await screen.findByRole("alertdialog", {
    name: generateLabel,
  });
  const submit = within(dialog).getByRole("button", { name: generateLabel });
  expect(submit).toBeEnabled();
  expect(posts).toBe(0);

  let finishRefresh!: () => void;
  readback = new Promise((resolve) => {
    finishRefresh = () => resolve(own);
  });
  let refresh!: Promise<void>;
  await act(async () => {
    refresh = queryClient.invalidateQueries({
      queryKey: projectKeyOptions(project).queryKey,
    });
  });
  try {
    await waitFor(() => expect(submit).toBeDisabled());
  } finally {
    await act(async () => {
      finishRefresh();
      await refresh;
    });
  }

  expect(await within(dialog).findByRole("alert")).toHaveTextContent(
    /signing key or your permissions have changed/i,
  );
  expect(submit).toBeDisabled();
  await user.click(within(dialog).getByRole("button", { name: "Cancel" }));
  expect(screen.getByText(own.key.fingerprint)).toBeVisible();
  expect(
    await screen.findByRole("button", { name: "Replace signing key" }),
  ).toBeEnabled();
  expect(posts).toBe(0);
});

test("checks delete permission again before writing even when the key is unchanged", async () => {
  let canDelete = true;
  let deletes = 0;
  server.use(
    http.get(sessionPath, () => HttpResponse.json(authenticated)),
    http.get(keyPath, () =>
      HttpResponse.json({
        key: own.key,
        permissions: { ...own.permissions, delete: canDelete },
      } satisfies Schema["ProjectKeyResponse"]),
    ),
    http.delete(keyPath, () => {
      deletes++;
      return new HttpResponse(null, { status: 204 });
    }),
  );
  const user = openKeyPage();
  const name = "Delete signing key";
  await user.click(await screen.findByRole("button", { name }));
  const dialog = await screen.findByRole("alertdialog", { name });
  const submit = within(dialog).getByRole("button", { name });
  await waitFor(() =>
    expect(
      within(dialog).getByRole("button", { name: "Cancel" }),
    ).toHaveFocus(),
  );

  canDelete = false;
  await user.click(submit);
  expect(await within(dialog).findByRole("alert")).toHaveTextContent(
    /signing key or your permissions have changed/i,
  );
  expect(submit).toBeDisabled();
  expect(deletes).toBe(0);
});
