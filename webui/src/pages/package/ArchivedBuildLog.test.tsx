import { QueryClientProvider } from "@tanstack/react-query";
import { createMemoryHistory, RouterProvider } from "@tanstack/react-router";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse } from "msw";
import { expect, test } from "vitest";
import { queryClient, sessionOptions, type Schema } from "../../api/client";
import { createAppRouter } from "../../router";
import { anonymous } from "../../test/fixtures";
import { server } from "../../test/server";

const route = "/package/live_build_log/Factory/hello%3Adebug/standard/x86_64";
const target =
  "/ui-api/v1/projects/Factory/packages/:package/repositories/standard/x86_64";
const archive = `${target}/jobs/42/attempts/0/log`;

function openArchive() {
  queryClient.setQueryData(sessionOptions.queryKey, anonymous);
  const router = createAppRouter(
    createMemoryHistory({ initialEntries: [`${route}?jobId=42&attempt=0`] }),
  );
  render(
    <QueryClientProvider client={queryClient}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  );
  return userEvent.setup();
}

function archivedPage(
  start_offset: number,
  end_offset: number,
  text: string,
): Schema["BuildLog"] {
  return {
    state: "archived",
    attempt: 0,
    start_offset,
    end_offset,
    text,
    truncated_before: start_offset !== 0,
    job: { code: null, details: null, worker: null, started_at: null },
  };
}

test("pages through the exact flavored attempt by byte cursor, not text length", async () => {
  const offsets: string[] = [];
  const currentRequests: string[] = [];
  server.use(
    http.get(archive, ({ params, request }) => {
      expect(params.package).toBe("hello:debug");
      const offset = new URL(request.url).searchParams.get("offset")!;
      offsets.push(offset);
      switch (offset) {
        case "0":
          return HttpResponse.json(archivedPage(0, 3, "界"));
        case "3":
          return HttpResponse.json(archivedPage(3, 4, "\n"));
        case "4":
          return HttpResponse.json(archivedPage(4, 4, ""));
        default:
          return new HttpResponse(null, { status: 416 });
      }
    }),
    http.get(`${target}/log`, ({ request }) => {
      currentRequests.push(request.url);
      return new HttpResponse(null, { status: 500 });
    }),
    http.get(`${target}/log/events`, ({ request }) => {
      currentRequests.push(request.url);
      return new HttpResponse(null, { status: 500 });
    }),
  );
  const user = openArchive();
  await screen.findByText("Page 1");
  expect(screen.getByRole("log", { name: "Build output" })).toBeVisible();
  const currentLink = screen.getByRole("link", {
    name: "Open current build log",
  });
  expect(decodeURIComponent(currentLink.getAttribute("href")!)).toBe(
    decodeURIComponent(route),
  );
  expect(screen.queryByRole("link", { name: /raw log|download/i })).toBeNull();
  await user.click(screen.getByRole("button", { name: "Next page" }));
  await screen.findByText("Page 2");
  await user.click(screen.getByRole("button", { name: "Next page" }));
  await screen.findByText("End of archived log.");
  expect(offsets).toEqual(["0", "3", "4"]);
  await user.click(screen.getByRole("button", { name: "Previous page" }));
  await screen.findByText("Page 2");
  expect(currentRequests).toEqual([]);
});

test.each([
  [403, "You don’t have permission to view this archived log."],
  [
    404,
    "This attempt or its archived log wasn’t found. The log may have expired.",
  ],
  [410, "This archived log has expired."],
  [503, "Couldn’t load the archived log."],
])("reports HTTP %s and retries the same attempt", async (status, message) => {
  const offsets: (string | null)[] = [];
  server.use(
    http.get(archive, ({ request }) => {
      offsets.push(new URL(request.url).searchParams.get("offset"));
      return offsets.length === 1
        ? new HttpResponse(null, { status })
        : HttpResponse.json(archivedPage(0, 5, "test\n"));
    }),
  );
  const user = openArchive();
  await screen.findByText(message);
  expect(screen.queryByRole("log")).not.toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Retry" }));
  await screen.findByRole("log", { name: "Build output" });
  expect(offsets).toEqual(["0", "0"]);
});
