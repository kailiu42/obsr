import { QueryClientProvider } from "@tanstack/react-query";
import { RouterProvider, createMemoryHistory } from "@tanstack/react-router";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse } from "msw";
import { expect, test } from "vitest";
import { queryClient, type Schema } from "../api/client";
import { createAppRouter } from "../router";
import { problemResponse, server } from "../test/server";

declare const __OBSR_VERSION__: string;
declare const __OBSR_GIT_COMMIT__: string;

const componentsPath = "/ui-api/v1/components";
const inventory = { name: "Component inventory" };
const apiVersion = "2.4.1";
const apiCommit = "0123456789ab";
const noBuild = { version: null, git_commit: null, crates: [], reason: null };
const api: Schema["Component"] = {
  id: "api",
  name: "API",
  role: "api",
  status: "running",
  version: apiVersion,
  git_commit: apiCommit,
  crates: [{ name: "obsr-api", version: "2.4.0" }],
  reason: null,
};
const worker: Schema["Component"] = {
  ...noBuild,
  id: "worker-1",
  name: "Worker",
  role: "worker",
  status: "online",
  crates: [{ name: "obsr-worker", version: "3.1.0" }],
  host_arch: "aarch64",
  slots: 7,
  last_seen_at: "2026-01-02T06:34:56Z",
};

function snapshot(
  components: Schema["Component"][],
  errors: Schema["ComponentGroupError"][] = [],
  architecture_readiness?: Schema["ComponentStatusResponse"]["architecture_readiness"],
) {
  return HttpResponse.json({
    components,
    errors,
    architecture_readiness,
  } satisfies Schema["ComponentStatusResponse"]);
}

function openComponents() {
  const router = createAppRouter(
    createMemoryHistory({ initialEntries: ["/components"] }),
  );
  render(
    <QueryClientProvider client={queryClient}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  );
  return router;
}

function componentRow(id: string) {
  const table = within(screen.getByRole("table", inventory));
  const row = table.getByText(id).closest("tr");
  if (!row) throw new Error(`Missing component row for ${id}`);
  return within(row);
}

function frontendRow() {
  return componentRow("obsr-webui");
}

const refreshButton = () => screen.getByRole("button", { name: "Refresh" });

test("counts the browser in inventory pages without moving the readiness page", async () => {
  const workers = Array.from({ length: 50 }, (_, index) => ({
    ...worker,
    id: `worker-${index + 1}`,
  }));
  const architectures: Schema["ArchitectureReadiness"][] = Array.from(
    { length: 51 },
    (_, index) => ({
      arch: `arch-${index + 1}`,
      readiness: "ready",
      scheduler_state: "running",
      workers: { online: 1, available: 1, building: 0, offline: 0 },
    }),
  );
  server.use(
    http.get(componentsPath, () => snapshot(workers, [], architectures)),
  );
  const user = userEvent.setup();
  openComponents();
  const table = within(await screen.findByRole("table", inventory));
  const pages = within(
    screen.getByRole("navigation", { name: "Components pagination" }),
  );
  expect(await table.findByText("worker-49")).toBeVisible();
  expect(table.getByText("obsr-webui")).toBeVisible();
  expect(table.queryByText("worker-50")).toBeNull();

  await user.click(pages.getByRole("button", { name: "Next" }));
  expect(table.getByText("worker-50")).toBeVisible();
  expect(table.queryByText("obsr-webui")).toBeNull();
  const readiness = within(
    screen.getByRole("table", { name: "Readiness by architecture" }),
  );
  expect(readiness.getByRole("rowheader", { name: "arch-50" })).toBeVisible();
  expect(readiness.queryByRole("rowheader", { name: "arch-51" })).toBeNull();
});

test("shows readiness from the public snapshot even when component collection is incomplete", async () => {
  const cases = [
    ["x86_64", "running", "ready", "Ready"],
    ["aarch64", "running", "no_workers", "No workers"],
    ["ppc64le", "missing", "no_scheduler", "No scheduler"],
    ["s390x", "dead", "offline", "Offline / Degraded"],
    ["riscv64", "unknown", "unknown", "Unknown"],
  ] as const;
  let architectures: Schema["ComponentStatusResponse"]["architecture_readiness"] =
    cases.map(([arch, scheduler_state, readiness]) => {
      const online =
        readiness === "unknown" ? null : readiness === "no_workers" ? 0 : 1;
      return {
        arch,
        scheduler_state,
        readiness,
        workers: {
          online,
          available: online,
          building: online === null ? null : 0,
          offline: online === null ? null : 0,
        },
      };
    });
  server.use(
    http.get(componentsPath, () =>
      snapshot([api], ["control_plane_unconfigured"], architectures),
    ),
  );
  openComponents();
  const user = userEvent.setup();
  const summary = within(
    await screen.findByRole("region", { name: "Architecture readiness" }),
  );
  for (const [arch, , , label] of cases) {
    const row = summary.getByRole("row", { name: new RegExp(arch) });
    expect(within(row).getByText(label)).toBeVisible();
  }
  expect(summary.queryByRole("columnheader", { name: "Online" })).toBeNull();
  expect(componentRow("api").getByText("Running")).toBeVisible();

  architectures = [];
  await user.click(refreshButton());
  expect(await summary.findByText(/no architectures/i)).toBeVisible();
  expect(summary.queryByRole("rowheader", { name: "aarch64" })).toBeNull();

  architectures = null;
  await user.click(refreshButton());
  expect(await summary.findByText(/readiness is unavailable/i)).toBeVisible();
});

const failures = [
  ["timeout", "Timed out"],
  ["unavailable", "Unavailable"],
  ["invalid_response", "Invalid response"],
] as const;

test("an anonymous visitor can open the full public component inventory directly", async () => {
  server.use(
    http.get(componentsPath, () =>
      snapshot([
        api,
        {
          ...noBuild,
          id: "backend",
          name: "Backend",
          role: "control_plane",
          status: "healthy",
        },
        {
          ...noBuild,
          id: "publisher",
          name: "Publisher",
          role: "control_plane",
          status: "degraded",
        },
        ...failures.map(([reason], index): Schema["Component"] => ({
          ...noBuild,
          id: `scheduler-${index + 1}`,
          name: "Scheduler",
          role: "control_plane",
          status: "unreachable",
          reason,
        })),
        worker,
        {
          ...worker,
          ...noBuild,
          id: "worker-2",
          status: "offline",
          host_arch: null,
          slots: 0,
          last_seen_at: null,
        },
        {
          ...noBuild,
          id: "worker-3",
          name: "Worker",
          role: "worker",
          status: "unknown",
        },
      ]),
    ),
  );
  const router = openComponents();
  const user = userEvent.setup();
  expect(
    await screen.findByRole("heading", { name: "Components" }),
  ).toBeVisible();
  expect(await screen.findByRole("link", { name: "Log In" })).toBeVisible();
  expect(router.state.location.pathname).toBe("/components");
  await within(await screen.findByRole("table", inventory)).findByText(
    apiCommit,
  );

  const frontend = frontendRow();
  for (const label of [
    "Browser",
    "Page loaded",
    __OBSR_VERSION__,
    __OBSR_GIT_COMMIT__,
  ]) {
    expect(frontend.getByText(label)).toBeVisible();
  }
  await user.click(frontend.getByText("Details"));
  expect(frontend.getByText("Not applicable")).toBeVisible();

  const apiRow = componentRow("api");
  expect(apiRow.getByRole("rowheader", { name: /API/ })).toBeVisible();
  for (const label of ["Running", apiVersion, apiCommit]) {
    expect(apiRow.getByText(label)).toBeVisible();
  }
  const details = apiRow.getByText("Details");
  expect(details).toHaveAccessibleName(/Details/);
  expect(apiRow.getByText("obsr-api")).not.toBeVisible();
  await user.click(details);
  expect(apiRow.getByText("obsr-api")).toBeVisible();
  expect(apiRow.getByText("2.4.0")).toBeVisible();
  await user.click(details);
  expect(apiRow.getByText("obsr-api")).not.toBeVisible();

  const backend = componentRow("backend");
  expect(backend.getByText("Healthy")).toBeVisible();
  expect(backend.getByText("Control plane")).toBeVisible();
  expect(componentRow("publisher").getByText("Degraded")).toBeVisible();
  for (const [index, [, label]] of failures.entries()) {
    const scheduler = componentRow(`scheduler-${index + 1}`);
    expect(scheduler.getByText("Unreachable")).toBeVisible();
    await user.click(scheduler.getByText("Details"));
    expect(scheduler.getByText(label, { exact: false })).toBeVisible();
    const missing = scheduler.getAllByText("Not reported");
    expect(missing).toHaveLength(3);
    for (const field of missing) expect(field).toBeVisible();
  }

  const online = componentRow("worker-1");
  expect(online.getByText("Online")).toBeVisible();
  await user.click(online.getByText("Details"));
  expect(online.getByText(/aarch64/)).toBeVisible();
  expect(online.getByText("Slots: 7")).toBeVisible();
  expect(online.getByText(/14:34:56.*UTC\+8/)).toBeVisible();
  const offline = componentRow("worker-2");
  expect(offline.getByText("Offline")).toBeVisible();
  await user.click(offline.getByText("Details"));
  expect(offline.getByText("Slots: 0")).toBeVisible();
  expect(componentRow("worker-3").getByText("Unknown")).toBeVisible();
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();
});

test("shows both group warnings without hiding the reported API and frontend", async () => {
  server.use(
    http.get(componentsPath, () =>
      snapshot([api], ["control_plane_unconfigured", "workers_unavailable"]),
    ),
  );
  openComponents();

  expect(
    await screen.findByText("Control plane status is not configured."),
  ).toBeVisible();
  expect(screen.getByText("Worker status is unavailable.")).toBeVisible();
  expect(componentRow("api").getByText("Running")).toBeVisible();
  expect(frontendRow().getByText("Page loaded")).toBeVisible();
});

test("keeps the frontend on first load failure and the previous snapshot on refresh failure", async () => {
  let response: Schema["Component"] | undefined;
  server.use(
    http.get(componentsPath, () =>
      response
        ? snapshot([response])
        : problemResponse({
            type: "about:blank",
            title: "Service unavailable",
            code: "service_unavailable",
            status: 503,
          }),
    ),
  );
  openComponents();
  const user = userEvent.setup();

  expect(await screen.findByRole("alert")).toHaveTextContent(
    "Could not load component status.",
  );
  expect(frontendRow().getByText("Page loaded")).toBeVisible();
  expect(screen.queryByText("Running")).not.toBeInTheDocument();

  response = api;
  await user.click(refreshButton());
  expect(await screen.findByText(apiCommit)).toBeVisible();
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();

  response = undefined;
  await user.click(refreshButton());
  expect(await screen.findByRole("alert")).toHaveTextContent(
    "Could not refresh component status. Showing the previous snapshot.",
  );
  expect(componentRow("api").getByText(apiCommit)).toBeVisible();
  expect(frontendRow().getByText("Page loaded")).toBeVisible();

  response = { ...api, git_commit: "fedcba987654" };
  await user.click(refreshButton());
  expect(await screen.findByText("fedcba987654")).toBeVisible();
  expect(screen.queryByText(apiCommit)).not.toBeInTheDocument();
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();
});

test("does not start overlapping refreshes and closes worker details for a new snapshot with the same ID", async () => {
  let reads = 0;
  let release!: () => void;
  const pending = new Promise<void>((resolve) => {
    release = resolve;
  });
  server.use(
    http.get(componentsPath, async () => {
      if (++reads === 1) return snapshot([api, worker]);
      await pending;
      return snapshot([
        api,
        {
          ...worker,
          status: "offline",
          crates: [{ name: "obsr-worker", version: "3.2.0" }],
        },
      ]);
    }),
  );
  openComponents();
  const user = userEvent.setup();

  await within(await screen.findByRole("table", inventory)).findByText(
    "Online",
  );
  await user.click(componentRow("worker-1").getByText("Details"));
  expect(componentRow("worker-1").getByText(/3\.1\.0/)).toBeVisible();

  const refresh = refreshButton();
  try {
    await user.click(refresh);
    await waitFor(() => expect(reads).toBe(2));
    expect(refresh).toBeDisabled();
    await user.click(refresh);
    await user.click(refresh);
    expect(reads).toBe(2);
    expect(componentRow("worker-1").getByText(/3\.1\.0/)).toBeVisible();
  } finally {
    release();
  }

  expect(await screen.findByText("Offline")).toBeVisible();
  expect(refreshButton()).toBeEnabled();
  expect(reads).toBe(2);
  const updated = componentRow("worker-1");
  expect(updated.getByText("3.2.0")).not.toBeVisible();
  await user.click(updated.getByText("Details"));
  expect(updated.getByText(/3\.2\.0/)).toBeVisible();
  expect(updated.queryByText(/3\.1\.0/)).not.toBeInTheDocument();
});
