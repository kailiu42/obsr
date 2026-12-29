import { QueryClientProvider } from "@tanstack/react-query";
import { createMemoryHistory, RouterProvider } from "@tanstack/react-router";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse } from "msw";
import { expect, test } from "vitest";
import { queryClient, type Schema, sessionPath } from "../../api/client";
import { createAppRouter } from "../../router";
import { authenticated } from "../../test/fixtures";
import { problemResponse, server } from "../../test/server";

test("keeps stale worker data only until the API denies access", async () => {
  const noWorkers = { online: 0, available: 0, building: 0, offline: 0 };
  let snapshot: Schema["WorkerOverview"] = {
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
    architecture_readiness: [
      {
        arch: "aarch64",
        readiness: "no_workers",
        scheduler_state: "running",
        workers: noWorkers,
      },
      {
        arch: "x86_64",
        readiness: "ready",
        scheduler_state: "running",
        workers: { online: 2, available: 2, building: 1, offline: 0 },
      },
      {
        arch: "ppc64le",
        readiness: "no_scheduler",
        scheduler_state: "missing",
        workers: noWorkers,
      },
      {
        arch: "s390x",
        readiness: "offline",
        scheduler_state: "dead",
        workers: { ...noWorkers, offline: 1 },
      },
      {
        arch: "riscv64",
        readiness: "unknown",
        scheduler_state: "unknown",
        workers: { online: null, available: null, building: 0, offline: null },
      },
    ],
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
  };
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
  const readiness = screen.getByRole("region", {
    name: "Architecture readiness",
  });
  const table = within(readiness).getByRole("table", {
    name: "Readiness by architecture",
  });
  expect(
    within(table)
      .getAllByRole("columnheader")
      .map((cell) => cell.textContent),
  ).toEqual([
    "Architecture",
    "Readiness",
    "Reason",
    "Scheduler",
    "Online",
    "Available",
    "Building",
    "Offline",
  ]);
  const cellsFor = (arch: string) =>
    within(table)
      .getAllByRole("row")
      .filter((row) => within(row).queryByRole("rowheader", { name: arch }))
      .flatMap((row) => within(row).getAllByRole("cell"))
      .map((cell) => cell.textContent);
  // Staging has a running aarch64 scheduler but only x86_64 workers.
  expect(cellsFor("aarch64")).toEqual([
    "No workers",
    "The scheduler can calculate dependencies, but no eligible workers are online to run builds.",
    "Running",
    "0",
    "0",
    "0",
    "0",
  ]);
  expect(cellsFor("x86_64")[0]).toBe("Ready");
  expect(cellsFor("ppc64le")[0]).toBe("No scheduler");
  expect(cellsFor("s390x")[0]).toBe("Offline / Degraded");
  expect(cellsFor("riscv64")).toEqual([
    "Unknown",
    "Scheduler or worker status could not be established.",
    "Unknown",
    "Unknown",
    "Unknown",
    "0",
    "Unknown",
  ]);
  expect(screen.getByText("old-worker")).toBeVisible();
  const updated = screen.getByText(/Last updated:/).textContent;
  const refresh = screen.getByRole("button", { name: "Refresh" });
  problem = 503;
  await user.click(refresh);
  expect(await screen.findByRole("alert")).toHaveTextContent(
    "Showing a stale snapshot.",
  );
  expect(queues).toBeVisible();
  expect(readiness).toBeVisible();
  expect(screen.getByText("old-worker")).toBeVisible();
  expect(screen.getByText(/Last updated:/).textContent).toBe(updated);

  problem = 403;
  await user.click(refresh);
  expect(
    await screen.findByText(/Only site administrators can access this page/),
  ).toBeVisible();
  expect(queues).not.toBeInTheDocument();
  expect(readiness).not.toBeInTheDocument();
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
  expect(
    screen.queryByRole("region", { name: "Architecture readiness" }),
  ).not.toBeInTheDocument();
  expect(screen.queryByText(/Last updated:/)).not.toBeInTheDocument();

  problem = undefined;
  snapshot = {
    ...snapshot,
    architecture_readiness: null,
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
  const refreshedReadiness = screen.getByRole("region", {
    name: "Architecture readiness",
  });
  expect(
    within(refreshedReadiness).getByText(
      "Architecture readiness is unavailable.",
    ),
  ).toBeVisible();
  expect(screen.getByText(/Last updated:/)).toBeVisible();
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();

  snapshot = { ...snapshot, architecture_readiness: [] };
  await user.click(refresh);
  expect(
    await within(refreshedReadiness).findByText("No architectures were found."),
  ).toBeVisible();
  expect(
    within(refreshedReadiness).queryByRole("table"),
  ).not.toBeInTheDocument();

  delete snapshot.architecture_readiness;
  await user.click(refresh);
  expect(
    await within(refreshedReadiness).findByText(
      "Architecture readiness is unavailable.",
    ),
  ).toBeVisible();
});

test("pages current jobs without treating a worker as a unique assignment", async () => {
  const jobs = Array.from({ length: 51 }, (_, index) => ({
    worker_id: index < 49 ? `worker-${index + 1}` : "shared-worker",
    host_arch: "x86_64",
    arch: "x86_64",
    start_time: 1790000000,
    target: {
      project: "Factory",
      package: `package-${index + 1}`,
      repository: "standard",
    },
  }));
  const snapshot: Schema["WorkerOverview"] = {
    workers: {
      online: 50,
      building: 50,
      available: 0,
      down: 0,
      dead: 0,
      away: 0,
    },
    building_job_count: jobs.length,
    building_jobs: jobs,
    waiting: [{ arch: "x86_64", jobs: 7 }],
    blocked: [],
    schedulers: [],
    architecture_readiness: null,
  };
  server.use(
    http.get(sessionPath, () =>
      HttpResponse.json({
        ...authenticated,
        user: { ...authenticated.user, is_admin: true },
      }),
    ),
    http.get("/ui-api/v1/workerstatus", () => HttpResponse.json(snapshot)),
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

  const table = within(
    await screen.findByRole("table", { name: "Current build jobs" }),
  );
  const pages = within(
    screen.getByRole("navigation", { name: "Current build jobs pagination" }),
  );
  expect(
    table.getByRole("link", { name: "Factory / package-50" }),
  ).toBeVisible();
  expect(
    table.queryByRole("link", { name: "Factory / package-51" }),
  ).toBeNull();

  await user.click(pages.getByRole("button", { name: "Next" }));
  expect(
    table.getByRole("link", { name: "Factory / package-51" }),
  ).toBeVisible();
  expect(
    table.queryByRole("link", { name: "Factory / package-50" }),
  ).toBeNull();
  expect(
    screen.getByRole("heading", { name: "Current jobs (51)" }),
  ).toBeVisible();
  expect(
    within(
      screen.getByRole("table", { name: "Jobs by architecture" }),
    ).getByRole("rowheader", { name: "x86_64" }),
  ).toBeVisible();
});
