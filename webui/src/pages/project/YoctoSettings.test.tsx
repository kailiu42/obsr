import { QueryClientProvider } from "@tanstack/react-query";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse } from "msw";
import { expect, test, vi } from "vitest";
import { queryClient, sessionPath, type Schema } from "../../api/client";
import { authenticated } from "../../test/fixtures";
import { server } from "../../test/server";
import { YoctoSettings } from "./YoctoSettings";

const project = "Regular";
const path = `/ui-api/v1/projects/${project}/yocto`;

function open(canEdit: boolean, role: Schema["YoctoRoleView"]["role"]) {
  server.use(
    http.get(sessionPath, () => HttpResponse.json(authenticated)),
    http.get(path, () =>
      HttpResponse.json({ role } satisfies Schema["YoctoRoleView"]),
    ),
  );
  render(
    <QueryClientProvider client={queryClient}>
      <YoctoSettings project={project} canEdit={canEdit} />
    </QueryClientProvider>,
  );
  return userEvent.setup();
}

test("an unset role requires explicit confirmation and is immutable after installation", async () => {
  const put = vi.fn();
  server.use(
    http.put(path, async ({ request }) => {
      put(await request.json(), request.headers.get("X-CSRF-Token"));
      return HttpResponse.json({
        role: "composition",
      } satisfies Schema["YoctoRoleView"]);
    }),
  );
  const user = open(true, null);
  await user.click(await screen.findByRole("radio", { name: "Composition" }));
  await user.click(screen.getByRole("button", { name: "Set Yocto role" }));
  const dialog = await screen.findByRole("alertdialog", {
    name: "Set Yocto role?",
  });
  expect(dialog).toHaveTextContent(/composition.*permanent/i);
  expect(put).not.toHaveBeenCalled();
  await user.click(
    within(dialog).getByRole("button", { name: "Set Yocto role" }),
  );

  expect(await screen.findByText("Yocto role set.")).toBeVisible();
  expect(screen.getByText("Composition")).toBeVisible();
  expect(screen.queryByRole("radio")).not.toBeInTheDocument();
  expect(put).toHaveBeenCalledExactlyOnceWith(
    { role: "composition" },
    authenticated.csrf_token,
  );
});

test.each([
  { canEdit: false, role: null, label: "Not set" },
  { canEdit: true, role: "layer" as const, label: "Layer" },
])(
  "does not let a user change a role without permission or after installation",
  async ({ canEdit, role, label }) => {
    open(canEdit, role);
    expect(await screen.findByText(label, { exact: true })).toBeVisible();
    expect(
      screen.queryByRole("button", { name: "Set Yocto role" }),
    ).not.toBeInTheDocument();
  },
);
