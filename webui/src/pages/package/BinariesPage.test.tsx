import { QueryClientProvider } from "@tanstack/react-query";
import { RouterProvider, createMemoryHistory } from "@tanstack/react-router";
import { act, render, screen } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { expect, test } from "vitest";
import { queryClient, type Schema } from "../../api/client";
import { binariesOptions } from "../../api/queries/binaries";
import { createAppRouter } from "../../router";
import { server } from "../../test/server";

test("switching targets never displays the late result from another architecture", async () => {
  const target = {
    project: "Factory",
    package: "hello",
    repository: "standard",
    arch: "x86_64",
  };
  const route = "/package/binaries/Factory/hello/standard";
  const api =
    "/ui-api/v1/projects/Factory/packages/hello/repositories/standard";
  let signalRequested!: () => void;
  const requested = new Promise<void>((resolve) => {
    signalRequested = resolve;
  });
  let release!: () => void;
  const blocked = new Promise<void>((resolve) => {
    release = resolve;
  });
  const x86 = { filename: "hello.x86_64.rpm", size: 48, mtime: 0 };
  const arm = { filename: "hello.aarch64.rpm", size: 60, mtime: 0 };
  server.use(
    http.get(`${api}/x86_64/binaries`, async () => {
      signalRequested();
      await blocked;
      return HttpResponse.json([x86] satisfies Schema["BuildBinary"][]);
    }),
    http.get(`${api}/aarch64/binaries`, () =>
      HttpResponse.json([arm] satisfies Schema["BuildBinary"][]),
    ),
  );

  const history = createMemoryHistory({ initialEntries: [`${route}/x86_64`] });
  render(
    <QueryClientProvider client={queryClient}>
      <RouterProvider router={createAppRouter(history)} />
    </QueryClientProvider>,
  );
  try {
    await requested;
    const lateResponse = queryClient.fetchQuery(binariesOptions(target));
    await act(async () => history.push(`${route}/aarch64`));
    expect(
      await screen.findByRole("rowheader", { name: arm.filename }),
    ).toBeVisible();
    expect(screen.getByText("aarch64", { exact: true })).toBeVisible();
    await act(async () => {
      release();
      await lateResponse;
    });
    expect(screen.getByText("aarch64", { exact: true })).toBeVisible();
    expect(screen.getByRole("rowheader", { name: arm.filename })).toBeVisible();
    expect(
      screen.queryByRole("rowheader", { name: x86.filename }),
    ).not.toBeInTheDocument();
  } finally {
    release();
  }
});
