import { QueryClientProvider, QueryObserver } from "@tanstack/react-query";
import { createMemoryHistory, RouterProvider } from "@tanstack/react-router";
import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse } from "msw";
import { expect, test, vi } from "vitest";
import { queryClient, sessionOptions, type Schema } from "../../api/client";
import {
  yoctoPlanOptions,
  yoctoPlansOptions,
  yoctoUnitsOptions,
} from "../../api/queries/yoctoPlans";
import { createAppRouter } from "../../router";
import { authenticated } from "../../test/fixtures";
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

function browse(url = targetUrl) {
  queryClient.setQueryData(sessionOptions.queryKey, authenticated);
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
  const next = screen.getByRole("button", { name: "Next page" });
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
  expect(cursors).toEqual([null, "next&safe"]);
  await user.click(screen.getByRole("button", { name: "Previous page" }));
  await user.click(screen.getByRole("checkbox", { name: "Show all units" }));
  expect(await screen.findByRole("link", { name: "hello:sdk" })).toBeVisible();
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
    await user.click(screen.getByRole("button", { name: "Next page" }));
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
    expect(
      screen.getByRole("button", { name: "Previous page" }),
    ).toBeDisabled();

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
