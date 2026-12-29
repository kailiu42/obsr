import { QueryClientProvider, QueryObserver } from "@tanstack/react-query";
import { createMemoryHistory, RouterProvider } from "@tanstack/react-router";
import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse } from "msw";
import { expect, test, vi } from "vitest";
import { queryClient, sessionOptions, type Schema } from "../../api/client";
import { compositionCheckOptions } from "../../api/queries/assignments";
import {
  yoctoPlanOptions,
  yoctoPlansOptions,
  yoctoUnitsOptions,
} from "../../api/queries/yoctoPlans";
import { createAppRouter } from "../../router";
import { authenticated } from "../../test/fixtures";
import { project } from "../../test/fixtures/p1";
import { problemResponse, server } from "../../test/server";

vi.mock("../../build/useYoctoBuildStream", () => ({
  useYoctoBuildStream: () => ({ status: "connecting", refresh: () => {} }),
}));

const plans = "/ui-api/v1/projects/Factory/yocto/plans";
const plan = `${plans}/standard/x86_64`;
const units = `${plan}/units`;
const chooserUrl = "/projects/Factory/yocto-builds";
const targetUrl = `${chooserUrl}/standard/x86_64`;
const scope = { repository: "standard", arch: "x86_64" };
const created_at = "2026-12-21T00:00:00Z";
const sessionKey = JSON.stringify([
  authenticated.user?.login,
  authenticated.expires_at,
]);
const options = yoctoPlansOptions("Factory", sessionKey);
const installed = (generation: number) => ({
  id: generation,
  generation,
  created_at,
});
const target = (generation: number): Schema["YoctoTargetPlan"] => ({
  ...scope,
  installed: installed(generation),
  requested_generation: generation,
  phase: "idle",
});
const detail = (generation: number): Schema["YoctoPlanDetail"] => ({
  ...installed(generation),
  context: {
    digest: "context",
    release: "kirkstone",
    executor_image: "worker",
    bitbake: { project: "BitBake", commit: "bitbake-commit" },
    layers: [
      { project: "Zulu", commit: "zulu-commit" },
      { project: "Alpha", commit: "alpha-commit" },
    ],
    machine: "qemux86-64",
    distro: "poky",
    targets: ["image"],
    config_rev: 4,
    autorev: {},
  },
  root_groups: [],
  waves: [],
});

function browse(url = targetUrl, session: Schema["Session"] = authenticated) {
  queryClient.setQueryData(sessionOptions.queryKey, session);
  const router = createAppRouter(
    createMemoryHistory({ initialEntries: [url] }),
  );
  render(
    <QueryClientProvider client={queryClient}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  );
  return { router, user: userEvent.setup() };
}

function unit(unitName: string, status: string): Schema["YoctoPlanUnit"] {
  return { unit: unitName, pn: "hello", layer: "Zulu", status };
}

test("follows the server cursor through a filtered-empty page and keeps variants distinct", async () => {
  const cursors: (string | null)[] = [];
  server.use(
    http.get(plans, () => HttpResponse.json([target(4)])),
    http.get(plan, () => HttpResponse.json(detail(4))),
    http.get(units, ({ request }) => {
      const cursor = new URL(request.url).searchParams.get("cursor");
      cursors.push(cursor);
      return HttpResponse.json({
        units: cursor
          ? [unit("hello:native", "failed"), unit("hello:target", "failed")]
          : [unit("hello:sdk", "succeeded")],
        next_cursor: cursor ? null : "next&safe",
      } satisfies Schema["YoctoUnitPage"]);
    }),
  );
  const { user } = browse();
  await screen.findByText(
    "No units with a root cause or a failure on this page.",
  );
  const layers = screen
    .getAllByRole("listitem")
    .filter((item) => item.textContent?.includes("-commit"));
  expect(layers.map((item) => item.textContent)).toEqual([
    "Zulu zulu-commit",
    "Alpha alpha-commit",
  ]);
  const next = screen.getByRole("button", { name: "Next" });
  expect(next).toBeEnabled();
  await user.click(next);
  const table = within(
    await screen.findByRole("table", { name: "Build units" }),
  );
  for (const variant of ["native", "target"]) {
    const name = `hello:${variant}`;
    const href = table.getByRole("link", { name }).getAttribute("href");
    expect(decodeURIComponent(href ?? "")).toBe(`${targetUrl}/units/${name}`);
  }
  const provider = within(table.getByRole("row", { name: /hello:native/ }));
  expect(provider.getByRole("cell", { name: "hello" })).toBeVisible();
  expect(provider.getByRole("cell", { name: "Zulu" })).toBeVisible();
  expect(cursors).toEqual([null, "next&safe"]);
  await user.click(screen.getByRole("button", { name: "Previous" }));
  await user.click(screen.getByRole("checkbox", { name: "Show all units" }));
  expect(await screen.findByRole("link", { name: "hello:sdk" })).toBeVisible();
});

const projectPath = "/ui-api/v1/projects/Factory";
const checkPath = `${projectPath}/yocto/packages/departed-mother/flags`;
const baselinePath = `${projectPath}/flag-baseline`;
const disabledCheck = { kind: "check", state: "disable" } as const;

async function openDepartedCheck(session?: Schema["Session"]) {
  const { user } = browse(targetUrl, session);
  await user.type(
    await screen.findByRole("textbox", { name: "Logical mother package name" }),
    "departed-mother",
  );
  await user.click(screen.getByRole("button", { name: "Open Check rules" }));
  return user;
}

test("sends a departed mother's rule removal only after reviewing new inheritance and preserves conflicts", async () => {
  const writes: { etag: string | null; body: unknown }[] = [];
  let version = "baseline-v1";
  server.use(
    http.get(plans, () =>
      HttpResponse.json([{ ...target(4), installed: null }]),
    ),
    http.get(projectPath, () =>
      HttpResponse.json({
        ...project,
        permissions: { ...project.permissions, rebuild: false },
      }),
    ),
    http.get(baselinePath, () => HttpResponse.json({ version, targets: [] })),
    http.get(checkPath, () =>
      HttpResponse.json(
        { flags: [disabledCheck] },
        {
          headers: {
            ETag: '"check-v1"',
            "X-OBSR-Check-Unmatched": "true",
          },
        },
      ),
    ),
    http.put(checkPath, async ({ request }) => {
      writes.push({
        etag: request.headers.get("If-Match"),
        body: await request.json(),
      });
      return problemResponse({
        type: "about:blank",
        status: 412,
        code: "precondition_failed",
        title: "Checks changed",
      });
    }),
  );
  const user = await openDepartedCheck();
  expect(
    await screen.findByText(/no longer maps to a unique package/),
  ).toBeVisible();
  await user.click(await screen.findByRole("button", { name: "Edit flags" }));
  const direct = screen.getByRole("combobox", { name: "Check for All" });
  expect(direct).toHaveValue("disable");
  expect(
    within(direct).queryByRole("option", { name: "Enabled" }),
  ).not.toBeInTheDocument();
  await user.selectOptions(direct, "inherit");
  version = "baseline-v2";
  await user.click(screen.getByRole("button", { name: "Save flags" }));
  const confirm = await screen.findByRole("button", {
    name: "Confirm updated inherited values",
  });
  expect(writes).toEqual([]);
  await user.click(confirm);
  await user.click(screen.getByRole("button", { name: "Save flags" }));
  expect(await screen.findByText(/Save conflict/)).toBeVisible();
  expect(screen.getByRole("button", { name: "Save flags" })).toBeDisabled();
  expect(writes).toEqual([{ etag: '"check-v1"', body: { flags: [] } }]);
  expect(
    within(
      screen.getByRole("region", { name: "Composition package Check" }),
    ).queryByText("Disabled", { exact: true }),
  ).not.toBeInTheDocument();
  expect(
    screen.getByRole("button", { name: "Cancel flags edits" }),
  ).toBeVisible();
});

test.each(["permission", "baseline", "weak ETag", "write session"] as const)(
  "keeps composition Check rules read-only without a valid %s",
  async (missing) => {
    server.use(
      http.get(plans, () =>
        HttpResponse.json([{ ...target(4), installed: null }]),
      ),
      http.get(projectPath, () =>
        HttpResponse.json({
          ...project,
          permissions: {
            ...project.permissions,
            edit_meta: missing !== "permission",
          },
        }),
      ),
      http.get(baselinePath, () =>
        missing === "baseline"
          ? problemResponse({
              type: "about:blank",
              status: 503,
              code: "service_unavailable",
              title: "Baseline unavailable",
            })
          : HttpResponse.json({ version: "baseline-v1", targets: [] }),
      ),
      http.get(checkPath, () =>
        HttpResponse.json(
          { flags: [disabledCheck] },
          {
            headers: {
              ETag: missing === "weak ETag" ? 'W/"weak"' : '"check-v1"',
              "X-OBSR-Check-Unmatched": "true",
            },
          },
        ),
      ),
    );
    await openDepartedCheck(
      missing === "write session"
        ? { ...authenticated, csrf_token: null }
        : undefined,
    );
    expect(
      await screen.findByText(/no longer maps to a unique package/),
    ).toBeVisible();
    if (missing === "baseline")
      expect(
        await screen.findByText(/Project Check inheritance is unavailable/),
      ).toBeVisible();
    else expect(await screen.findByText("Flags are read-only")).toBeVisible();
    expect(
      screen.queryByRole("button", { name: "Edit flags" }),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByRole("combobox", { name: /^Check for / }),
    ).not.toBeInTheDocument();
  },
);

test("a late Check save does not replace another mother's draft", async () => {
  let release!: () => void;
  const pending = new Promise<void>((resolve) => {
    release = resolve;
  });
  let sent = false;
  const currentPath = `${projectPath}/yocto/packages/current-mother/flags`;
  server.use(
    http.get(plans, () =>
      HttpResponse.json([{ ...target(4), installed: null }]),
    ),
    http.get(baselinePath, () =>
      HttpResponse.json({ version: "baseline-v1", targets: [] }),
    ),
    http.get(checkPath, () =>
      HttpResponse.json(
        { flags: [disabledCheck] },
        {
          headers: {
            ETag: '"old-v1"',
            "X-OBSR-Check-Unmatched": "true",
          },
        },
      ),
    ),
    http.put(checkPath, async () => {
      sent = true;
      await pending;
      return HttpResponse.json(
        { flags: [] },
        { headers: { ETag: '"old-v2"' } },
      );
    }),
    http.get(currentPath, () =>
      HttpResponse.json({ flags: [] }, { headers: { ETag: '"current-v1"' } }),
    ),
  );
  const user = await openDepartedCheck();
  const edit = () => screen.findByRole("button", { name: "Edit flags" });
  const check = () => screen.getByRole("combobox", { name: "Check for All" });
  try {
    await user.click(await edit());
    await user.selectOptions(check(), "inherit");
    await user.click(screen.getByRole("button", { name: "Save flags" }));
    await waitFor(() => expect(sent).toBe(true));
    const name = screen.getByRole("textbox", {
      name: "Logical mother package name",
    });
    await user.clear(name);
    await user.type(name, "current-mother");
    await user.click(screen.getByRole("button", { name: "Open Check rules" }));
    await user.click(await edit());
    await user.selectOptions(check(), "enable");
    release();
    const oldQuery = compositionCheckOptions("Factory", "departed-mother");
    await waitFor(() =>
      expect(queryClient.getQueryData(oldQuery.queryKey)?.etag).toBe(
        '"old-v2"',
      ),
    );
    expect(
      screen.getByRole("heading", { name: "Check rules for current-mother" }),
    ).toBeVisible();
    expect(check()).toHaveValue("enable");
  } finally {
    release();
  }
});

test("waits for an installed generation at least as new as the accepted request", async () => {
  let current = target(4);
  const requests: unknown[] = [];
  server.use(
    http.get(plans, () => HttpResponse.json([current])),
    http.get(plan, ({ request }) => {
      const planId = new URL(request.url).searchParams.get("plan");
      return HttpResponse.json(detail(Number(planId ?? current.installed?.id)));
    }),
    http.get(units, () => HttpResponse.json({ units: [] })),
    http.post(plans, async ({ request }) => {
      requests.push(await request.json());
      current = { ...current, requested_generation: 5, phase: "planning" };
      return HttpResponse.json([{ ...scope, generation: 5 }], { status: 202 });
    }),
  );
  const { user } = browse();
  const build = await screen.findByRole("button", { name: "Build target" });
  await user.click(build);
  expect(
    await screen.findByText("Request accepted. Waiting for generation 5."),
  ).toBeVisible();
  expect(build).toBeDisabled();
  await user.click(build);
  expect(requests).toEqual([scope]);
  current = target(6);
  await act(() =>
    queryClient.invalidateQueries({ queryKey: options.queryKey, exact: true }),
  );
  expect(await screen.findByText("Plan generation 6 installed.")).toBeVisible();
  expect(build).toBeEnabled();
});

test("fences units read through an old cursor and hides cached units after access is lost", async () => {
  let current = target(4);
  let forbidden = false;
  const cursors: (string | null)[] = [];
  const fenceStarted = vi.fn();
  let finishFence!: () => void;
  const fenceResponse = new Promise<void>((resolve) => {
    finishFence = resolve;
  });
  server.use(
    http.get(plans, async () => {
      if (forbidden) {
        return problemResponse({
          type: "about:blank",
          title: "Forbidden",
          status: 403,
          code: "forbidden",
        });
      }
      if (current.installed?.id === 5) {
        fenceStarted();
        await fenceResponse;
      }
      return HttpResponse.json([current]);
    }),
    http.get(plan, ({ request }) => {
      const planId = new URL(request.url).searchParams.get("plan");
      return HttpResponse.json(detail(Number(planId ?? current.installed?.id)));
    }),
    http.get(units, ({ request }) => {
      const cursor = new URL(request.url).searchParams.get("cursor");
      cursors.push(cursor);
      if (cursor) {
        current = target(5);
        return HttpResponse.json({
          units: [unit("generation-5:wrong-page", "failed")],
        });
      }
      return HttpResponse.json({
        units: [
          unit(`generation-${current.installed?.generation}:target`, "failed"),
        ],
        next_cursor: current.installed?.generation === 4 ? "old-cursor" : null,
      });
    }),
  );
  const { user } = browse();
  try {
    await screen.findByRole("link", { name: "generation-4:target" });
    await user.click(screen.getByRole("button", { name: "Next" }));
    await waitFor(() => expect(fenceStarted).toHaveBeenCalled());
    expect(
      screen.queryByRole("link", { name: "generation-5:wrong-page" }),
    ).not.toBeInTheDocument();
    finishFence();
    expect(
      await screen.findByRole("link", { name: "generation-5:target" }),
    ).toBeVisible();
    expect(cursors).toEqual([null, "old-cursor", null]);
    expect(
      screen.getByRole("heading", { name: "Installed plan #5" }),
    ).toBeVisible();
    expect(
      screen.queryByRole("heading", { name: "Installed plan #4" }),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByRole("link", { name: /^generation-(4|5:wrong-page)/ }),
    ).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Previous" })).toBeDisabled();

    forbidden = true;
    await act(() =>
      queryClient.invalidateQueries({
        queryKey: options.queryKey,
        exact: true,
      }),
    );
    await waitFor(() =>
      expect(
        screen.queryByRole("table", { name: "Build units" }),
      ).not.toBeInTheDocument(),
    );
    expect(screen.getByRole("alert")).toBeVisible();
  } finally {
    finishFence();
  }
});

test.each([
  { page: "chooser", status: 403 },
  { page: "chooser", status: 404 },
  { page: "target", status: 403 },
  { page: "target", status: 404 },
])(
  "hides cached $page data and actions on same-session return with $status",
  async ({ page, status }) => {
    const chooser = page === "chooser";
    const title = status === 403 ? "Forbidden" : "Not found";
    const action = chooser ? "Request plan" : "Build target";
    let refuse = false;
    const refusalStarted = vi.fn();
    let finishRefusal!: () => void;
    const refusalResponse = new Promise<void>((resolve) => {
      finishRefusal = resolve;
    });
    server.use(
      http.get(plans, async () => {
        if (!refuse) return HttpResponse.json([target(4)]);
        refusalStarted();
        await refusalResponse;
        return problemResponse({
          type: "about:blank",
          title,
          status,
          code: status === 403 ? "forbidden" : "not_found",
        });
      }),
      http.get(plan, () => HttpResponse.json(detail(4))),
      http.get(units, () =>
        HttpResponse.json({ units: [unit("hello:target", "failed")] }),
      ),
    );
    const { router } = browse(chooser ? chooserUrl : targetUrl);
    const keepCached = [
      new QueryObserver(queryClient, { ...options, enabled: false }).subscribe(
        () => {},
      ),
    ];
    const routeTarget = { project: "Factory", ...scope };
    const detailOptions = yoctoPlanOptions(routeTarget, sessionKey, 4);
    const unitsOptions = yoctoUnitsOptions(
      routeTarget,
      sessionKey,
      4,
      undefined,
      50,
    );
    if (!chooser) {
      keepCached.push(
        new QueryObserver(queryClient, {
          ...detailOptions,
          enabled: false,
        }).subscribe(() => {}),
        new QueryObserver(queryClient, {
          ...unitsOptions,
          enabled: false,
        }).subscribe(() => {}),
      );
    }
    const expectHidden = () => {
      expect(
        screen.queryByText(/Installed generation 4/),
      ).not.toBeInTheDocument();
      expect(
        screen.queryByRole("button", { name: action }),
      ).not.toBeInTheDocument();
      if (chooser) {
        expect(
          screen.queryByRole("link", { name: "standard / x86_64" }),
        ).not.toBeInTheDocument();
      } else {
        expect(
          screen.queryByRole("heading", { name: "Installed plan #4" }),
        ).not.toBeInTheDocument();
        expect(
          screen.queryByRole("link", { name: "hello:target" }),
        ).not.toBeInTheDocument();
        expect(
          screen.queryByRole("button", { name: "Rebuild unit" }),
        ).not.toBeInTheDocument();
      }
    };
    try {
      expect(await screen.findByText(/Installed generation 4/)).toBeVisible();
      expect(await screen.findByRole("button", { name: action })).toBeEnabled();
      if (chooser) {
        expect(
          screen.getByRole("link", { name: "standard / x86_64" }),
        ).toBeVisible();
      } else {
        expect(
          await screen.findByRole("link", { name: "hello:target" }),
        ).toBeVisible();
        expect(
          screen.getByRole("button", { name: "Rebuild unit" }),
        ).toBeVisible();
      }
      await act(() => router.navigate({ to: "/" }));
      expectHidden();
      expect(queryClient.getQueryData(options.queryKey)).toEqual([target(4)]);
      if (!chooser) {
        expect(queryClient.getQueryData(detailOptions.queryKey)).toEqual(
          detail(4),
        );
        expect(queryClient.getQueryData(unitsOptions.queryKey)).toMatchObject({
          units: [unit("hello:target", "failed")],
        });
      }

      refuse = true;
      await act(() =>
        chooser
          ? router.navigate({
              to: "/projects/$project/yocto-builds",
              params: { project: "Factory" },
            })
          : router.navigate({
              to: "/projects/$project/yocto-builds/$repository/$arch",
              params: { project: "Factory", ...scope },
            }),
      );
      await waitFor(() => expect(refusalStarted).toHaveBeenCalled());
      expectHidden();
      expect(screen.queryByRole("alert")).not.toBeInTheDocument();

      finishRefusal();
      expect(await screen.findByRole("alert")).toBeVisible();
      expectHidden();
    } finally {
      finishRefusal();
      keepCached.forEach((unsubscribe) => unsubscribe());
    }
  },
);
