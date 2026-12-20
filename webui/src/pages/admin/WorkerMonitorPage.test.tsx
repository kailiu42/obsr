import { QueryClientProvider } from "@tanstack/react-query";
import { createMemoryHistory, RouterProvider } from "@tanstack/react-router";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse } from "msw";
import { expect, test } from "vitest";
import { queryClient, type Schema, sessionPath } from "../../api/client";
import { createAppRouter } from "../../router";
import { authenticated } from "../../test/fixtures";
import { problemResponse, server } from "../../test/server";

test("keeps a stale snapshot after service failure but removes it on authorization failure", async () => {
  const snapshot = {
    workers: {
      online: 2,
      building: 1,
      available: 2,
      down: 0,
      dead: 0,
      away: 0,
    },
    waiting: [{ arch: "x86_64", jobs: 7 }],
    blocked: [],
    schedulers: [],
    building_job_count: 0,
    building_jobs: [],
  } satisfies Schema["WorkerOverview"];
  let problem: 503 | 403 | undefined;
  server.use(
    http.get(sessionPath, () =>
      HttpResponse.json({
        ...authenticated,
        user: { ...authenticated.user, is_admin: true },
      }),
    ),
    http.get("/ui-api/v1/workerstatus", () => {
      if (!problem) return HttpResponse.json(snapshot);
      return problemResponse({
        type: "about:blank",
        title:
          problem === 503 ? "Unavailable" : "Administrator access required",
        code: problem === 503 ? "service_unavailable" : "admin_required",
        status: problem,
      });
    }),
  );
  const router = createAppRouter(
    createMemoryHistory({ initialEntries: ["/admin/workers"] }),
  );
  const user = userEvent.setup();
  render(
    <QueryClientProvider client={queryClient}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  );

  const queues = await screen.findByRole("table", {
    name: "Jobs by architecture",
  });
  const updated = screen.getByText(/Last updated:/).textContent;
  const refresh = screen.getByRole("button", { name: "Refresh" });
  problem = 503;
  await user.click(refresh);
  expect(await screen.findByRole("alert")).toHaveTextContent(
    "Showing a stale snapshot.",
  );
  expect(queues).toBeVisible();
  expect(screen.getByText(/Last updated:/).textContent).toBe(updated);

  problem = 403;
  await user.click(refresh);
  expect(
    await screen.findByText(/Only site administrators can access this page/),
  ).toBeVisible();
  expect(queues).not.toBeInTheDocument();
  expect(
    screen.queryByRole("region", { name: "Worker counts" }),
  ).not.toBeInTheDocument();
  expect(screen.queryByText(/Last updated:/)).not.toBeInTheDocument();
  expect(screen.queryByText(/stale snapshot/)).not.toBeInTheDocument();
});
