import { QueryClientProvider } from "@tanstack/react-query";
import { createMemoryHistory, RouterProvider } from "@tanstack/react-router";
import { act, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse } from "msw";
import { expect, test } from "vitest";
import { queryClient, sessionOptions, type Schema } from "../../api/client";
import { createAppRouter } from "../../router";
import { anonymous, authenticated } from "../../test/fixtures";
import { problemResponse, server } from "../../test/server";

const unit = "hello:target";
const variant = "hello:native";
const dependency = "zlib:target";
const plansPath = "/ui-api/v1/projects/Factory/yocto/plans";
const unitPath = `${plansPath}/images/aarch64/units/:unit`;
const graphPath = `${unitPath}/graph`;
const diffPath = `${unitPath}/sigdiff/do_compile`;

const detail: Schema["YoctoUnitDetail"] = {
  unit,
  pn: "hello",
  layer: "recipes",
  recipe_path: "recipes-core/hello/hello.bb",
  commit: "recipe-commit",
  signature: "current-signature",
  last_success_signature: "previous-signature",
  reason: {
    direct: [{ kind: "variable", name: "CFLAGS" }],
    root_unit: variant,
  },
  appends: [
    { layer: "product", path: "hello.bbappend", commit: "append-commit" },
  ],
  reverse_dependencies: { count: 1, units: ["image:target"] },
  sigdiff_tasks: ["do_compile"],
};
const graph: Schema["YoctoGraph"] = {
  nodes: [unit, variant],
  edges: [{ from: unit, to: variant }],
  truncated: false,
};

function targets(generation: number): Schema["YoctoTargetPlan"][] {
  return [
    {
      repository: "images",
      arch: "aarch64",
      requested_generation: generation,
      installed: {
        id: generation,
        generation,
        created_at: "2026-08-15T00:00:00Z",
      },
      phase: "idle",
    },
  ];
}

function open() {
  queryClient.setQueryData(sessionOptions.queryKey, authenticated);
  const history = createMemoryHistory({
    initialEntries: [
      `/projects/Factory/yocto-builds/images/aarch64/units/${encodeURIComponent(unit)}`,
    ],
  });
  render(
    <QueryClientProvider client={queryClient}>
      <RouterProvider router={createAppRouter(history)} />
    </QueryClientProvider>,
  );
  return userEvent.setup();
}

function graphTable() {
  return screen.findByRole("table", { name: "Dependency graph units" });
}

test("expands one direction with the keyboard and keeps cyclic edges and PN variants distinct", async () => {
  const requests: string[][] = [];
  let diffRequests = 0;
  server.use(
    http.get(plansPath, () => HttpResponse.json(targets(1))),
    http.get(unitPath, () => HttpResponse.json(detail)),
    http.get(graphPath, ({ params, request }) => {
      const query = new URL(request.url).searchParams;
      requests.push([
        String(params.unit),
        query.get("direction") ?? "",
        query.get("depth") ?? "",
      ]);
      return HttpResponse.json(
        params.unit === unit
          ? graph
          : {
              nodes: [variant, unit, dependency],
              edges: [
                ...graph.edges,
                { from: variant, to: unit },
                { from: variant, to: dependency },
              ],
              truncated: true,
            },
      );
    }),
    http.get(diffPath, () => {
      diffRequests++;
      return HttpResponse.json({
        text: "CFLAGS changed",
        bytes: 20,
        truncated: true,
      });
    }),
  );
  const user = open();
  const inGraph = within(await graphTable());
  expect(requests).toEqual([[unit, "both", "1"]]);
  expect(screen.getByText("append-commit")).toBeVisible();
  expect(screen.getByText("previous-signature")).toBeVisible();
  expect(screen.getByRole("link", { name: "image:target" })).toBeVisible();
  expect(diffRequests).toBe(0);

  const expand = inGraph.getByRole("button", {
    name: `Expand dependencies of ${variant}`,
  });
  expand.focus();
  await user.keyboard("{Enter}");
  expect(
    await inGraph.findByRole("rowheader", { name: dependency }),
  ).toBeVisible();
  expect(requests).toEqual([
    [unit, "both", "1"],
    [variant, "deps", "1"],
  ]);
  expect(screen.getByText("Graph results were truncated.")).toBeVisible();
  expect(inGraph.getAllByRole("rowheader", { name: variant })).toHaveLength(1);
  expect(inGraph.getAllByRole("rowheader", { name: unit })).toHaveLength(1);
  expect(inGraph.getAllByRole("link", { name: variant })).toHaveLength(2);
  expect(inGraph.getByRole("link", { name: unit })).toBeVisible();

  await user.click(
    screen.getByRole("button", {
      name: "Show signature difference for do_compile",
    }),
  );
  expect(await screen.findByText("CFLAGS changed")).toBeVisible();
  expect(screen.getByText(/signature difference truncated/i)).toBeVisible();
});

test("discards late graph expansions when the installed plan changes", async () => {
  let generation = 1;
  let release!: () => void;
  const hold = new Promise<void>((resolve) => {
    release = resolve;
  });
  let markStarted!: () => void;
  const started = new Promise<void>((resolve) => {
    markStarted = resolve;
  });
  server.use(
    http.get(plansPath, () => HttpResponse.json(targets(generation))),
    http.get(unitPath, () =>
      HttpResponse.json({
        ...detail,
        signature: `signature-${generation}`,
      }),
    ),
    http.get(graphPath, async ({ params }) => {
      if (params.unit !== unit) {
        markStarted();
        await hold;
        return HttpResponse.json({
          nodes: ["obsolete:target"],
          edges: [],
          truncated: true,
        });
      }
      return HttpResponse.json(
        generation === 1
          ? graph
          : {
              nodes: [unit, "installed:target"],
              edges: [{ from: unit, to: "installed:target" }],
              truncated: false,
            },
      );
    }),
  );
  const user = open();
  await user.click(
    within(await graphTable()).getByRole("button", {
      name: `Expand reverse dependencies of ${variant}`,
    }),
  );
  await started;
  generation = 2;
  release();

  expect(await screen.findByText("signature-2")).toBeVisible();
  expect(
    await within(await graphTable()).findByRole("rowheader", {
      name: "installed:target",
    }),
  ).toBeVisible();
  expect(screen.queryByText("obsolete:target")).not.toBeInTheDocument();
  expect(
    screen.queryByText("Graph results were truncated."),
  ).not.toBeInTheDocument();
  expect(screen.queryByText("signature-1")).not.toBeInTheDocument();
});

test("withdrawn unit access clears the attribution and graph", async () => {
  server.use(
    http.get(plansPath, () => HttpResponse.json(targets(1))),
    http.get(unitPath, () => HttpResponse.json(detail)),
    http.get(graphPath, () => HttpResponse.json(graph)),
    http.get(diffPath, () =>
      problemResponse({
        type: "about:blank",
        code: "source_access",
        title: "Access denied",
        status: 403,
      }),
    ),
  );
  const user = open();
  await graphTable();
  await user.click(
    screen.getByRole("button", {
      name: "Show signature difference for do_compile",
    }),
  );
  expect(await screen.findByText(/unit unavailable:/i)).toBeVisible();
  expect(
    screen.queryByRole("table", { name: "Dependency graph units" }),
  ).not.toBeInTheDocument();
  expect(screen.queryByText("current-signature")).not.toBeInTheDocument();
});

test("a signed-out session does not reuse attribution from the previous session", async () => {
  server.use(
    http.get(plansPath, () =>
      HttpResponse.json(
        queryClient.getQueryData(sessionOptions.queryKey)?.user
          ? targets(1)
          : [],
      ),
    ),
    http.get(unitPath, () => HttpResponse.json(detail)),
    http.get(graphPath, () => HttpResponse.json(graph)),
  );
  open();
  await graphTable();
  act(() => {
    queryClient.setQueryData(sessionOptions.queryKey, anonymous);
  });
  expect(
    await screen.findByText("No visible installed plan for this target."),
  ).toBeVisible();
  expect(screen.queryByText("current-signature")).not.toBeInTheDocument();
});
