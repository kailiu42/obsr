import { QueryClientProvider, useQuery } from "@tanstack/react-query";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse } from "msw";
import type { ReactNode } from "react";
import { expect, test } from "vitest";
import { queryClient, sessionOptions, type Schema } from "../api/client";
import { resultsOptions } from "../api/queries/results";
import { authenticated } from "../test/fixtures";
import { matrix, project } from "../test/fixtures/p1";
import { problemResponse, server } from "../test/server";
import { RebuildButton } from "./RebuildButton";

const projectPath = "/ui-api/v1/projects/Factory";
const rebuildPath = `${projectPath}/rebuild`;
const rebuildName = "Trigger Rebuild";

async function openRebuild(pkg?: string, results?: ReactNode) {
  queryClient.setQueryData(sessionOptions.queryKey, authenticated);
  const user = userEvent.setup();
  const view = (canRebuild: boolean) => (
    <QueryClientProvider client={queryClient}>
      <RebuildButton project="Factory" pkg={pkg} canRebuild={canRebuild} />
      {results}
    </QueryClientProvider>
  );
  const { rerender } = render(view(true));
  await user.click(screen.getByRole("button", { name: rebuildName }));
  const dialog = within(
    await screen.findByRole("dialog", { name: rebuildName }),
  );
  await waitFor(() =>
    expect(dialog.getByRole("button", { name: rebuildName })).toBeEnabled(),
  );
  return { user, dialog, revokePermission: () => rerender(view(false)) };
}

function PackageBuildStatus() {
  const { data } = useQuery(resultsOptions("Factory", "hello"));
  const row = data && "rows" in data ? data.rows[0] : undefined;
  return <div>Build status: {row?.codes[0]}</div>;
}

test("cancels a rebuild and returns focus to the page action", async () => {
  const { user, dialog } = await openRebuild();
  await user.click(dialog.getByRole("button", { name: "Cancel" }));

  await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
  expect(screen.getByRole("button", { name: rebuildName })).toHaveFocus();
});

test("accepts an empty 202 for a package-only rebuild and refreshes its results", async () => {
  let csrf: string | null = null;
  let body: unknown;
  let accepted = false;
  server.use(
    http.post(rebuildPath, async ({ request }) => {
      csrf = request.headers.get("X-CSRF-Token");
      body = await request.json();
      accepted = true;
      return new HttpResponse(null, { status: 202 });
    }),
    http.get(`${projectPath}/results`, () =>
      HttpResponse.json({
        cursor: accepted ? "after" : "before",
        targets: matrix.targets.slice(0, 1),
        rows: [
          {
            package: "hello",
            codes: [accepted ? "scheduled" : "succeeded"],
            details: {},
          },
        ],
      } satisfies Schema["ResultMatrix"]),
    ),
  );

  const { user, dialog } = await openRebuild("hello", <PackageBuildStatus />);
  await screen.findByText("Build status: succeeded");
  await user.click(dialog.getByRole("button", { name: rebuildName }));

  expect(await screen.findByText("Rebuild accepted.")).toBeVisible();
  expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  expect(body).toEqual({ packages: ["hello"] });
  expect(csrf).toBe(authenticated.csrf_token);
  expect(await screen.findByText("Build status: scheduled")).toBeVisible();
});

test("submits project scope with filters valid for the selected repository", async () => {
  let body: unknown;
  server.use(
    http.get(projectPath, () =>
      HttpResponse.json({
        ...project,
        repositories: [
          ...project.repositories,
          { name: "testing", archs: ["ppc64le"], paths: [] },
        ],
      }),
    ),
    http.post(rebuildPath, async ({ request }) => {
      body = await request.json();
      return new HttpResponse(null, { status: 202 });
    }),
  );

  const { user, dialog } = await openRebuild();
  const arch = dialog.getByLabelText("Architecture");
  await user.selectOptions(arch, "aarch64");
  await user.selectOptions(dialog.getByLabelText("Repository"), "testing");
  expect(arch).toHaveValue("");
  expect(within(arch).queryByRole("option", { name: "aarch64" })).toBeNull();
  await user.selectOptions(arch, "ppc64le");
  await user.click(dialog.getByRole("button", { name: rebuildName }));

  await screen.findByText("Rebuild accepted.");
  expect(body).toEqual({ repository: "testing", arch: "ppc64le" });
});

test("shows actionable permission feedback and does not report a rejected rebuild as accepted", async () => {
  server.use(
    http.post(rebuildPath, () =>
      problemResponse({
        type: "about:blank",
        title: "Forbidden",
        status: 403,
        code: "forbidden",
      }),
    ),
  );

  const { user, dialog, revokePermission } = await openRebuild("hello");
  await user.click(dialog.getByRole("button", { name: rebuildName }));

  await dialog.findByRole("alert");
  revokePermission();
  expect(dialog.getByRole("alert")).toHaveTextContent(
    "You do not have permission to perform this action. Ask a maintainer for access.",
  );
  expect(dialog.getByRole("button", { name: rebuildName })).toBeDisabled();
  expect(screen.queryByText("Rebuild accepted.")).not.toBeInTheDocument();
  await user.click(dialog.getByRole("button", { name: "Cancel" }));
  expect(screen.queryByRole("button", { name: rebuildName })).toBeNull();
});
