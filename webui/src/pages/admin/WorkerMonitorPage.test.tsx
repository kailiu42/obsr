import { QueryClientProvider } from "@tanstack/react-query";
import { createMemoryHistory, RouterProvider } from "@tanstack/react-router";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse } from "msw";
import { expect, test } from "vitest";
import { queryClient, type Schema, sessionPath } from "../../api/client";
import { createAppRouter } from "../../router";
import { authenticated } from "../../test/fixtures";
import { problemResponse, server } from "../../test/server";

test("keeps stale worker data only until the API denies access", async () => {
  let snapshot = {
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
    building_job_count: 1,
    building_jobs: [
      {
        worker_id: "old-worker",
        host_arch: "x86_64",
        arch: "x86_64",
        start_time: 1790000000,
        target: null,
      },
    ],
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
  expect(screen.getByText("old-worker")).toBeVisible();
  const updated = screen.getByText(/Last updated:/).textContent;
  const refresh = screen.getByRole("button", { name: "Refresh" });
  problem = 503;
  await user.click(refresh);
  expect(await screen.findByRole("alert")).toHaveTextContent(
    "Showing a stale snapshot.",
  );
  expect(queues).toBeVisible();
  expect(screen.getByText("old-worker")).toBeVisible();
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

  problem = 503;
  await user.click(refresh);
  await waitFor(() => {
    expect(screen.getByRole("alert")).toHaveTextContent(
      "Could not load worker status.",
    );
    expect(screen.getByRole("alert")).not.toHaveTextContent(
      "Only site administrators can access this page.",
    );
  });
  expect(
    screen.queryByRole("table", { name: "Jobs by architecture" }),
  ).not.toBeInTheDocument();
  expect(
    screen.queryByRole("heading", { name: /Current jobs/ }),
  ).not.toBeInTheDocument();
  expect(screen.queryByText("old-worker")).not.toBeInTheDocument();
  expect(screen.queryByText(/Last updated:/)).not.toBeInTheDocument();

  problem = undefined;
  snapshot = {
    ...snapshot,
    waiting: [{ arch: "aarch64", jobs: 3 }],
    building_jobs: snapshot.building_jobs.map((job) => ({
      ...job,
      worker_id: "new-worker",
      host_arch: "aarch64",
      arch: "aarch64",
    })),
  };
  await user.click(refresh);
  expect(await screen.findByText("new-worker")).toBeVisible();
  expect(screen.queryByText("old-worker")).not.toBeInTheDocument();
  expect(screen.queryByText("x86_64")).not.toBeInTheDocument();
  expect(screen.getByText(/Last updated:/)).toBeVisible();
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();
});
