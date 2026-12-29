import { QueryClientProvider } from "@tanstack/react-query";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse } from "msw";
import { expect, test, vi } from "vitest";
import { queryClient, sessionPath, type Schema } from "../../api/client";
import { authenticated } from "../../test/fixtures";
import { problemResponse, server } from "../../test/server";
import { ResourceSizingPage } from "./ResourceSizingPage";

const poolPath = "/ui-api/v1/resource-pools";
const statisticsPath = "/ui-api/v1/resource-statistics";
const capacity = {
  cpu_millis: 4000,
  memory_bytes: 2 ** 31,
  disk_bytes: 2 ** 32,
};
const charged = { cpu_millis: 5000, memory_bytes: 2 ** 30, disk_bytes: 0 };
const noJobs = {
  charged: { cpu_millis: 0, memory_bytes: 0, disk_bytes: 0 },
  priced_jobs: 0,
  unpriced_jobs: 0,
};
const busyPool: Schema["ResourcePool"] = {
  pool: "busy",
  online: {
    workers: 2,
    workers_without_capacity: 0,
    capacity,
    in_flight: { charged, priced_jobs: 3, unpriced_jobs: 0 },
    utilization: { cpu: 1.25, memory: 0.5, disk: 0 },
  },
  offline: {
    workers: 1,
    in_flight: { charged, priced_jobs: 2, unpriced_jobs: 1 },
  },
};
const emptyPool: Schema["ResourcePool"] = {
  pool: "empty",
  online: {
    workers: 0,
    workers_without_capacity: 0,
    capacity: null,
    in_flight: noJobs,
    utilization: null,
  },
  offline: { workers: 1, in_flight: noJobs },
};
const poolSnapshot: Schema["ResourcePools"] = {
  pools: [
    busyPool,
    emptyPool,
    {
      ...busyPool,
      pool: "partial",
      online: {
        ...busyPool.online,
        workers_without_capacity: 1,
        utilization: null,
        in_flight: { charged: null, priced_jobs: 0, unpriced_jobs: 2 },
      },
    },
  ],
};
const shadow: Schema["ModeStatistics"] = {
  mode: "shadow",
  samples: 500,
  span_seconds: 604800,
  first_finished_at: 1_700_000_000,
  last_finished_at: 1_700_604_800,
  memory_coverage: { covered: 98, known: 100, rate: 0.98 },
  memory_ratio_median: 1.6,
  first_attempts: { total: 500, oom_strong: 0, oom_weak: 0, oom_rate: 0 },
  replay_makespan_reduction: null,
  shadow: {
    samples: 50,
    recommended: charged,
    actual: capacity,
    ratio: { cpu: 1.25, memory: 0.5, disk: 0 },
  },
};
const enforce: Schema["ModeStatistics"] = {
  ...shadow,
  mode: "enforce",
  memory_coverage: null,
  memory_ratio_median: null,
  first_attempts: { total: 500, oom_strong: 10, oom_weak: 6, oom_rate: 0.032 },
};
const statisticsSnapshot: Schema["ResourceStatistics"] = {
  window: { start: 1_699_800_000, end: 1_701_009_600 },
  thresholds: {
    min_samples: 500,
    min_span_seconds: 604800,
    min_memory_coverage: 0.99,
    max_memory_ratio_median: 1.6,
    min_replay_makespan_reduction: 0.15,
    max_first_attempt_oom_rate: 0.01,
    rollback_first_attempt_oom_rate: 0.03,
  },
  pools: [
    { pool: "busy", latest_observed_mode: "enforce", modes: [enforce, shadow] },
    {
      pool: "historical",
      latest_observed_mode: "off",
      modes: [{ ...shadow, mode: "off", shadow: null, first_attempts: null }],
    },
  ],
};

function start(admin = true) {
  server.use(
    http.get(sessionPath, () =>
      HttpResponse.json({
        ...authenticated,
        user: { ...authenticated.user, is_admin: admin },
      }),
    ),
  );
  render(
    <QueryClientProvider client={queryClient}>
      <ResourceSizingPage />
    </QueryClientProvider>,
  );
}

function cells(table: HTMLElement, row: string) {
  return within(
    within(table).getByRole("rowheader", { name: row }).closest("tr")!,
  )
    .getAllByRole("cell")
    .map((cell) => cell.textContent);
}

function failedSnapshot(status: 403 | 503) {
  return problemResponse({
    type: "about:blank",
    title: status === 403 ? "Forbidden" : "Unavailable",
    status,
    code: status === 403 ? "forbidden" : "unavailable",
  });
}

test("joins live capacity and rollout groups by pool without combining modes", async () => {
  server.use(
    http.get(poolPath, () => HttpResponse.json(poolSnapshot)),
    http.get(statisticsPath, () => HttpResponse.json(statisticsSnapshot)),
  );
  start();

  const busy = within(await screen.findByRole("region", { name: "Pool busy" }));
  const rollout = await busy.findByRole("table", {
    name: "shadow rollout metrics",
  });
  const live = await busy.findByRole("table", {
    name: "Capacity and in-flight jobs",
  });
  expect(cells(live, "CPU")).toEqual(["4 cores", "5 cores", "125%", "5 cores"]);
  expect(cells(live, "Disk")).toEqual(["4 GiB", "0 B", "0%", "0 B"]);
  expect(busy.getByText("2 priced, 1 unpriced")).toBeVisible();
  expect(busy.getByText(/Latest observed mode:/)).toHaveTextContent(
    "enforce. This is the dispatch mode of the latest completed attempt, not the current configuration.",
  );
  expect(busy.getByText(/Failed KVM builds/)).toBeVisible();
  expect(cells(rollout, "Samples")).toEqual(["500", "≥ 500", "Met"]);
  expect(cells(rollout, "Sample span")).toEqual(["168 h", "≥ 168 h", "Met"]);
  expect(cells(rollout, "Memory coverage")).toEqual([
    "98%100 / 500 known",
    "≥ 99%",
    "Not met",
  ]);
  expect(
    cells(rollout, "Median recommended memory / working-set peak"),
  ).toEqual(["1.6×", "≤ 1.6×", "Met"]);
  expect(cells(rollout, "Replay makespan reduction")).toEqual([
    "No dataProvided by the offline simulator.",
    "≥ 15%",
    "No data",
  ]);
  expect(cells(rollout, "First-attempt OOM rate").slice(1)).toEqual(["—", "—"]);
  expect(
    within(rollout).queryByRole("rowheader", { name: /rollback line/ }),
  ).not.toBeInTheDocument();

  const enforced = busy.getByRole("table", { name: "enforce rollout metrics" });
  expect(cells(enforced, "Samples")).toEqual(["500", "—", "—"]);
  expect(cells(enforced, "First-attempt OOM rate")).toEqual([
    "3.2%10 strong, 6 weak / 500 first attempts",
    "≤ 1%",
    "Not met",
  ]);
  expect(cells(enforced, "First-attempt OOM rollback line")).toEqual([
    "3.2%",
    "> 3%",
    "Rollback line exceeded",
  ]);
  const recommendation = busy.getByRole("table", {
    name: "shadow grant comparison",
  });
  expect(
    within(recommendation).getByRole("columnheader", {
      name: "Actual (static sizing)",
    }),
  ).toBeVisible();
  expect(cells(recommendation, "Memory")).toEqual(["1 GiB", "2 GiB", "50%"]);
  expect(cells(recommendation, "Disk")).toEqual(["0 B", "4 GiB", "0%"]);
  const enforcedGrants = busy.getByRole("table", {
    name: "enforce grant comparison",
  });
  expect(
    within(enforcedGrants).getByRole("columnheader", { name: "Actual" }),
  ).toBeVisible();

  const historical = within(
    screen.getByRole("region", { name: "Pool historical" }),
  );
  expect(
    historical.getByText("No registered workers in this pool."),
  ).toBeVisible();
  expect(
    cells(
      historical.getByRole("table", { name: "off rollout metrics" }),
      "First-attempt OOM rate",
    ),
  ).toEqual(["No data", "—", "—"]);

  const empty = within(screen.getByRole("region", { name: "Pool empty" }));
  expect(empty.getByText("No samples in this window.")).toBeVisible();
  expect(
    empty.getByText("Utilization: No data. No online workers."),
  ).toBeVisible();
  const partial = within(screen.getByRole("region", { name: "Pool partial" }));
  expect(
    partial.getByText(/Capacity is unknown for 1 online worker/),
  ).toHaveTextContent(/unpriced/);
});

test.each(["Pools", "Rollout statistics"])(
  "%s failure does not hide the other snapshot",
  async (name) => {
    server.use(
      http.get(poolPath, () =>
        name === "Pools"
          ? failedSnapshot(503)
          : HttpResponse.json(poolSnapshot),
      ),
      http.get(statisticsPath, () =>
        name === "Rollout statistics"
          ? failedSnapshot(503)
          : HttpResponse.json(statisticsSnapshot),
      ),
    );
    start();
    const failed = within(await screen.findByRole("region", { name }));
    expect(await failed.findByRole("alert")).toHaveTextContent(
      `Could not load ${name.toLowerCase()}.`,
    );
    const busy = within(
      await screen.findByRole("region", { name: "Pool busy" }),
    );
    expect(
      await busy.findByRole("table", {
        name:
          name === "Pools"
            ? "shadow rollout metrics"
            : "Capacity and in-flight jobs",
      }),
    ).toBeVisible();
    expect(
      screen.queryByText("No samples in this window."),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByText("No registered workers in this pool."),
    ).not.toBeInTheDocument();
  },
);

test("keeps a stale rollout snapshot on service failure but drops it on denial", async () => {
  let failure: 403 | 503 | undefined;
  const getPools = vi.fn(() => HttpResponse.json(poolSnapshot));
  server.use(
    http.get(poolPath, getPools),
    http.get(statisticsPath, () =>
      failure ? failedSnapshot(failure) : HttpResponse.json(statisticsSnapshot),
    ),
  );
  const user = userEvent.setup();
  start();
  const table = await screen.findByRole("table", {
    name: "shadow rollout metrics",
  });
  const panel = within(
    screen.getByRole("region", { name: "Rollout statistics" }),
  );
  const refresh = panel.getByRole("button", {
    name: "Refresh rollout statistics",
  });
  const updated = panel.getByText(/Last updated:/).textContent;

  failure = 503;
  await user.click(refresh);
  expect(await panel.findByText(/Showing a stale snapshot/)).toBeVisible();
  expect(table).toBeVisible();
  expect(panel.getByText(/Last updated:/).textContent).toBe(updated);

  failure = 403;
  await user.click(refresh);
  expect(await panel.findByText(/Only site administrators/)).toBeVisible();
  expect(table).not.toBeInTheDocument();
  expect(panel.queryByText(/Last updated:/)).not.toBeInTheDocument();

  failure = 503;
  await user.click(refresh);
  expect(
    await panel.findByText(/Could not load rollout statistics.*unavailable/i),
  ).toBeVisible();
  expect(table).not.toBeInTheDocument();
  expect(getPools).toHaveBeenCalledTimes(1);
});

test("keeps live data while changing the statistics window and distinguishes pending from empty", async () => {
  const getPools = vi.fn(() => HttpResponse.json(poolSnapshot));
  let release = () => {};
  const response = new Promise<void>((resolve) => {
    release = resolve;
  });
  server.use(
    http.get(poolPath, getPools),
    http.get(statisticsPath, async ({ request }) => {
      const days = new URL(request.url).searchParams.get("days");
      if (days === "14") return HttpResponse.json(statisticsSnapshot);
      if (days !== "30") return HttpResponse.error();
      await response;
      return HttpResponse.json({ ...statisticsSnapshot, pools: [] });
    }),
  );
  const user = userEvent.setup();
  start();
  await screen.findByRole("table", { name: "shadow rollout metrics" });
  const pool = within(await screen.findByRole("region", { name: "Pool busy" }));

  try {
    await user.selectOptions(screen.getByLabelText("Statistics window"), "30");
    expect(screen.getByText("Loading rollout statistics…")).toBeVisible();
    expect(
      await pool.findByRole("table", { name: "Capacity and in-flight jobs" }),
    ).toBeVisible();
    expect(
      pool.queryByText("No samples in this window."),
    ).not.toBeInTheDocument();
    expect(
      pool.queryByRole("table", { name: "shadow rollout metrics" }),
    ).not.toBeInTheDocument();
  } finally {
    release();
  }

  expect(await pool.findByText("No samples in this window.")).toBeVisible();
  expect(getPools).toHaveBeenCalledTimes(1);
});

test("does not ask for either snapshot for a signed-in non-admin", async () => {
  const getPools = vi.fn(() => HttpResponse.json(poolSnapshot));
  const getStatistics = vi.fn(() => HttpResponse.json(statisticsSnapshot));
  server.use(
    http.get(poolPath, getPools),
    http.get(statisticsPath, getStatistics),
  );
  start(false);
  expect(
    await screen.findByText("Only site administrators can access this page."),
  ).toBeVisible();
  expect(getPools).not.toHaveBeenCalled();
  expect(getStatistics).not.toHaveBeenCalled();
});

test("changing the statistics window resets the page of merged pools", async () => {
  const names = Array.from(
    { length: 51 },
    (_, index) => `pool-${String(index + 1).padStart(2, "0")}`,
  );
  server.use(
    http.get(poolPath, () =>
      HttpResponse.json({
        pools: names.map((pool) => ({ ...emptyPool, pool })),
      }),
    ),
    http.get(statisticsPath, ({ request }) => {
      const pools =
        new URL(request.url).searchParams.get("days") === "30"
          ? [
              {
                pool: "pool-01",
                latest_observed_mode: "shadow",
                modes: [shadow],
              },
            ]
          : [];
      return HttpResponse.json({ ...statisticsSnapshot, pools });
    }),
  );
  const user = userEvent.setup();
  start();
  const pages = within(
    await screen.findByRole("navigation", { name: "Pools pagination" }),
  );

  await user.click(pages.getByRole("button", { name: "Next" }));
  expect(screen.getByRole("region", { name: "Pool pool-51" })).toBeVisible();
  expect(screen.queryByRole("region", { name: "Pool pool-01" })).toBeNull();

  await user.selectOptions(screen.getByLabelText("Statistics window"), "30");
  const first = within(screen.getByRole("region", { name: "Pool pool-01" }));
  expect(
    await first.findByRole("table", { name: "shadow rollout metrics" }),
  ).toBeVisible();
  expect(
    first.getByRole("table", { name: "Capacity and in-flight jobs" }),
  ).toBeVisible();
  expect(screen.queryByRole("region", { name: "Pool pool-51" })).toBeNull();
});
