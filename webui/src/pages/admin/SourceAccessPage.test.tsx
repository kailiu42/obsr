import { QueryClientProvider } from "@tanstack/react-query";
import { createMemoryHistory, RouterProvider } from "@tanstack/react-router";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse } from "msw";
import { expect, test } from "vitest";
import { queryClient, sessionPath, type Schema } from "../../api/client";
import { domainsPath } from "../../api/queries/sourceAdmin";
import { createAppRouter } from "../../router";
import { authenticated } from "../../test/fixtures";
import { server } from "../../test/server";

test("trust domain pages do not limit the parent domain choices", async () => {
  const domains: Schema["TrustDomain"][] = Array.from(
    { length: 51 },
    (_, index) => ({
      name: `domain-${index + 1}`,
      parent: null,
      quota_bytes: Number.MAX_SAFE_INTEGER + 1,
      active_project_count: 0,
      archived_project_count: 0,
    }),
  );
  server.use(
    http.get(sessionPath, () =>
      HttpResponse.json({
        ...authenticated,
        user: { ...authenticated.user, is_admin: true },
      }),
    ),
    http.get(domainsPath, () => HttpResponse.json(domains)),
  );
  const user = userEvent.setup();
  const router = createAppRouter(
    createMemoryHistory({ initialEntries: ["/admin/sources"] }),
  );
  render(
    <QueryClientProvider client={queryClient}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  );

  const pages = within(
    await screen.findByRole("navigation", { name: "Trust domains pagination" }),
  );
  const form = within(
    screen.getByRole("form", { name: "Create a trust domain" }),
  );
  expect(
    within(form.getByLabelText("Parent domain")).getByRole("option", {
      name: "domain-51",
    }),
  ).toBeInTheDocument();
  expect(screen.queryByRole("heading", { name: "domain-51" })).toBeNull();

  await user.click(pages.getByRole("button", { name: "Next" }));
  expect(screen.getByRole("heading", { name: "domain-51" })).toBeVisible();
  expect(screen.queryByRole("heading", { name: "domain-1" })).toBeNull();
});
