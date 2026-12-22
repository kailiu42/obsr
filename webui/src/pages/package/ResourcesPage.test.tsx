import { QueryClientProvider, useQuery } from "@tanstack/react-query";
import { RouterProvider, createMemoryHistory } from "@tanstack/react-router";
import { act, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse } from "msw";
import { expect, test } from "vitest";
import { queryClient, recordLogout, type Schema } from "../../api/client";
import { buildResourcesOptions } from "../../api/queries/resources";
import { createAppRouter } from "../../router";
import { anonymous, authenticated } from "../../test/fixtures";
import { server } from "../../test/server";

const route = "/package/resources/Factory/hello";
const api = "/ui-api/v1/projects/Factory/packages/hello";
const repositoryApi = `${api}/repositories/standard`;
const x86Target = {
  project: "Factory",
  package: "hello",
  repository: "standard",
  arch: "x86_64",
};

const policy = {
  policy: null,
  project_policy: null,
  effective: {
    isolation_policy: "any",
    worker_pool: null,
    capabilities: [],
    max_jobs: null,
    cap_cpu: null,
    cap_memory: null,
    cap_disk: null,
  },
  updated_at: null,
  updated_by: null,
  permissions: { edit: false, admin_fields: false, allowed_isolation: [] },
} satisfies Schema["ResourcePolicyDocument"];

function attempt(outcome: string): Schema["CompletedAttempt"] {
  return {
    job_id: 123,
    attempt: 1,
    grant: null,
    shadow_grant: null,
    reasons: null,
    finished_at: Date.parse("2026-12-20T14:00:00Z") / 1000,
    outcome,
    failure_class: null,
    main_wall_ms: null,
    main_cpu_ms: null,
    setup_ms: null,
    post_ms: null,
    working_set_peak: null,
    memory_peak: null,
    disk_peak: null,
    oom_kills: null,
    quality: null,
  };
}

function resources(
  build: Schema["CompletedAttempt"],
): Schema["BuildResources"] {
  return { current: null, profile: null, builds: [build] };
}

function RetainX86Request() {
  // Keep an observer on the first target so the response really reaches its
  // cache after navigation, rather than only exercising request cancellation.
  useQuery(buildResourcesOptions(x86Target, null));
  return null;
}

function openResources(retainX86Request = false) {
  server.use(
    http.get(`${api}/resource-policy`, () =>
      HttpResponse.json(policy, { headers: { ETag: '"v1"' } }),
    ),
  );
  const history = createMemoryHistory({
    initialEntries: [`${route}?repository=standard&arch=x86_64`],
  });
  render(
    <QueryClientProvider client={queryClient}>
      {retainX86Request && <RetainX86Request />}
      <RouterProvider router={createAppRouter(history)} />
    </QueryClientProvider>,
  );
  return history;
}

test("tracks the URL build target without showing a late response from the previous target", async () => {
  let release!: () => void;
  const blocked = new Promise<void>((resolve) => {
    release = resolve;
  });
  server.use(
    http.get(`${repositoryApi}/x86_64/resources`, async () => {
      await blocked;
      return HttpResponse.json(resources(attempt("x86-only outcome")));
    }),
    http.get(`${repositoryApi}/aarch64/resources`, () =>
      HttpResponse.json(resources(attempt("arm-only outcome"))),
    ),
  );
  const history = openResources(true);
  try {
    const select = await screen.findByRole("combobox", {
      name: "Build target",
    });
    expect(select).toHaveDisplayValue("standard / x86_64");

    const late = queryClient.fetchQuery(buildResourcesOptions(x86Target, null));
    await act(async () =>
      history.push(`${route}?repository=standard&arch=aarch64`),
    );
    expect(await screen.findByText("arm-only outcome")).toBeVisible();
    expect(select).toHaveDisplayValue("standard / aarch64");

    await act(async () => {
      release();
      await late;
    });
    expect(screen.getByText("arm-only outcome")).toBeVisible();
    expect(screen.queryByText("x86-only outcome")).not.toBeInTheDocument();

    await act(async () => history.back());
    expect(await screen.findByText("x86-only outcome")).toBeVisible();
    expect(select).toHaveDisplayValue("standard / x86_64");
  } finally {
    release();
  }
});

test("signing out removes administrator data and reset access even while anonymous telemetry is pending", async () => {
  let admin = true;
  let release!: () => void;
  const blocked = new Promise<void>((resolve) => {
    release = resolve;
  });
  const base = attempt("failed");
  server.use(
    http.get("/ui-api/v1/session", () =>
      HttpResponse.json(
        admin
          ? {
              ...authenticated,
              user: { ...authenticated.user, is_admin: true },
            }
          : anonymous,
      ),
    ),
    http.get(`${repositoryApi}/x86_64/resources`, async () => {
      if (admin) {
        return HttpResponse.json(
          resources({
            ...base,
            worker_id: "private-worker",
            inputs: { snapshot: "private-input" },
          }),
        );
      }
      await blocked;
      return HttpResponse.json(
        resources({ ...base, outcome: "anonymous outcome" }),
      );
    }),
  );
  openResources();
  try {
    const detail = await screen.findByText("Details", { selector: "summary" });
    await userEvent.click(detail);
    expect(screen.getByText("private-worker")).toBeVisible();
    expect(screen.getByText(/private-input/)).toBeVisible();
    expect(screen.getByRole("button", { name: "Reset profile" })).toBeVisible();

    admin = false;
    await act(recordLogout);
    expect(await screen.findByText("Loading build resources…")).toBeVisible();
    expect(screen.queryByText("private-worker")).not.toBeInTheDocument();
    expect(screen.queryByText(/private-input/)).not.toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "Reset profile" }),
    ).not.toBeInTheDocument();

    release();
    expect(await screen.findByText("anonymous outcome")).toBeVisible();
    expect(screen.queryByText("private-worker")).not.toBeInTheDocument();
    expect(screen.queryByText(/private-input/)).not.toBeInTheDocument();
  } finally {
    release();
  }
});
