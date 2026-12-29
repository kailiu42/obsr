import { QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse } from "msw";
import { useState } from "react";
import { expect, test, vi } from "vitest";
import { queryClient } from "../api/client";
import type { HistorySearch } from "../api/queries/history";
import { server } from "../test/server";
import { HistoryView } from "./HistoryTable";

const builds = "/ui-api/v1/projects/Factory/packages/hello/build-history";
const jobs = "/ui-api/v1/projects/Factory/job-history";

function open(initial: HistorySearch = {}, packageName?: string) {
  const onSearch = vi.fn<(search: HistorySearch) => void>();
  function RoutedHistory() {
    const [search, setSearch] = useState(initial);
    return (
      <HistoryView
        project="Factory"
        packageName={packageName}
        search={search}
        onSearch={(next) => {
          onSearch(next);
          setSearch(next);
        }}
      />
    );
  }
  render(
    <QueryClientProvider client={queryClient}>
      <RoutedHistory />
    </QueryClientProvider>,
  );
  return onSearch;
}

test("rejects inverted finish ranges and applies Beijing dates as UTC without the cursor", async () => {
  server.use(
    http.get(jobs, () => HttpResponse.json({ items: [], next_cursor: null })),
  );
  const onSearch = open({
    cursor: "page-2",
    since: "2026-02-04T17:00:00.000Z",
    before: "2026-02-04T18:00:00.000Z",
    package: "hello:debug",
  });
  const user = userEvent.setup();
  const since = screen.getByLabelText("Finished since (Beijing)");
  const before = screen.getByLabelText("Finished before (Beijing)");
  const apply = screen.getByRole("button", { name: "Apply filters" });
  expect(since).toHaveValue("2026-02-05T01:00");

  fireEvent.change(before, { target: { value: "2026-02-04T23:00" } });
  await user.click(apply);
  expect(onSearch).not.toHaveBeenCalled();
  expect(before).toHaveFocus();
  expect(before).toHaveAccessibleDescription(
    "Finished before must be on or after finished since.",
  );

  fireEvent.change(before, { target: { value: "2026-02-05T03:00" } });
  await user.click(apply);
  expect(onSearch).toHaveBeenCalledWith(
    expect.objectContaining({
      package: "hello:debug",
      since: "2026-02-04T17:00:00.000Z",
      before: "2026-02-04T19:00:00.000Z",
    }),
  );
  expect(onSearch.mock.lastCall?.[0].cursor).toBeUndefined();
});

test("rejects inverted duration ranges, then accepts an inclusive zero", async () => {
  server.use(
    http.get(jobs, () => HttpResponse.json({ items: [], next_cursor: null })),
  );
  const onSearch = open({ min_duration: 8, max_duration: 0 });
  const user = userEvent.setup();
  const maximum = screen.getByRole("spinbutton", {
    name: "Maximum duration (seconds)",
  });
  const apply = screen.getByRole("button", { name: "Apply filters" });
  await user.click(apply);
  expect(onSearch).not.toHaveBeenCalled();
  expect(maximum).toHaveAccessibleDescription(
    "Maximum duration must be at least the minimum duration.",
  );

  const minimum = screen.getByRole("spinbutton", {
    name: "Minimum duration (seconds)",
  });
  await user.clear(minimum);
  await user.type(minimum, "0");
  await user.click(apply);
  expect(onSearch).toHaveBeenCalledWith(
    expect.objectContaining({
      min_duration: 0,
      max_duration: 0,
    }),
  );
});

test("can return to the first page or change mode without discarding applied filters", async () => {
  const requests: URLSearchParams[] = [];
  server.use(
    http.get(builds, ({ request }) => {
      const params = new URL(request.url).searchParams;
      requests.push(params);
      return HttpResponse.json({
        items: [],
        next_cursor: params.get("cursor") === "current" ? "following" : null,
      });
    }),
    http.get(jobs, () => HttpResponse.json({ items: [], next_cursor: null })),
  );
  const onSearch = open({ cursor: "current", worker: "runner-2" }, "hello");
  const user = userEvent.setup();
  const next = screen.getByRole("button", { name: "Next" });
  await waitFor(() => expect(next).toBeEnabled());
  await user.click(next);
  await waitFor(() => expect(requests.at(-1)?.get("cursor")).toBe("following"));
  await user.click(screen.getByRole("button", { name: "First page" }));
  await waitFor(() => expect(requests.at(-1)?.get("cursor")).toBeNull());
  expect(requests.map((request) => request.get("worker"))).toEqual([
    "runner-2",
    "runner-2",
    "runner-2",
  ]);
  await user.click(screen.getByRole("button", { name: "All jobs" }));
  expect(onSearch).toHaveBeenLastCalledWith({
    mode: "jobs",
    cursor: undefined,
    worker: "runner-2",
  });
});

test("distinguishes a retryable outage from a denied history", async () => {
  let status = 503;
  server.use(http.get(jobs, () => new HttpResponse(null, { status })));
  open();
  expect(await screen.findByRole("alert")).toHaveTextContent(
    "Could not load history.",
  );
  status = 403;
  await userEvent.click(screen.getByRole("button", { name: "Retry" }));
  expect(
    await screen.findByText("You do not have permission to view this history."),
  ).toBeVisible();
  expect(
    screen.queryByRole("button", { name: "Retry" }),
  ).not.toBeInTheDocument();
  expect(
    screen.queryByText("No history matches these filters."),
  ).not.toBeInTheDocument();
});
