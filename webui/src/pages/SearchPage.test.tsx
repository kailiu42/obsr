import { QueryClientProvider } from "@tanstack/react-query";
import { createMemoryHistory, RouterProvider } from "@tanstack/react-router";
import {
  act,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse } from "msw";
import { expect, test } from "vitest";
import { queryClient, sessionOptions } from "../api/client";
import { createAppRouter } from "../router";
import { anonymous, authenticated } from "../test/fixtures";
import { problemResponse, server } from "../test/server";

const endpoint = "/ui-api/v1/search";

function openSearch(url = "/search") {
  const history = createMemoryHistory({ initialEntries: [url] });
  const router = createAppRouter(history);
  render(
    <QueryClientProvider client={queryClient}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  );
  return history;
}

function projects(name: string) {
  return HttpResponse.json({ items: [{ name, project: null }], total: 1 });
}

test("waits for explicit submission and does not submit a composing Enter", async () => {
  const requests: string[] = [];
  server.use(
    http.get(endpoint, ({ request }) => {
      requests.push(new URL(request.url).search);
      return projects("入力-match");
    }),
  );
  const user = userEvent.setup();
  const history = openSearch();
  const input = await screen.findByRole("searchbox", { name: "Name" });
  expect(requests).toEqual([]);

  fireEvent.compositionStart(input);
  fireEvent.change(input, { target: { value: "入力" } });
  const enter = new KeyboardEvent("keydown", {
    key: "Enter",
    isComposing: true,
    bubbles: true,
    cancelable: true,
  });
  fireEvent(input, enter);
  // jsdom does not perform implicit form submission on keydown. Check the
  // cancellation that stops the browser from submitting during composition.
  expect(enter.defaultPrevented).toBe(true);
  fireEvent.compositionEnd(input, { data: "入力" });
  const legacyEnter = new KeyboardEvent("keydown", {
    key: "Enter",
    keyCode: 229,
    bubbles: true,
    cancelable: true,
  });
  fireEvent(input, legacyEnter);
  expect(legacyEnter.defaultPrevented).toBe(true);
  expect(history.location.search).toBe("");
  expect(requests).toEqual([]);

  await user.click(screen.getByRole("button", { name: /^Search$/ }));
  expect(
    await screen.findByRole("link", { name: "入力-match" }),
  ).toHaveAttribute(
    "href",
    `/project/show/${encodeURIComponent("入力-match")}`,
  );
  const params = new URLSearchParams(requests[0]);
  expect(Object.fromEntries(params)).toEqual({
    q: "入力",
    kind: "project",
    limit: "50",
    offset: "0",
  });
});

test("keeps newer results when an earlier request finishes later", async () => {
  let releaseOlder!: () => void;
  let markOlderFinished!: () => void;
  const older = new Promise<void>((resolve) => {
    releaseOlder = resolve;
  });
  const olderFinished = new Promise<void>((resolve) => {
    markOlderFinished = resolve;
  });
  const requests: string[] = [];
  server.use(
    http.get(endpoint, async ({ request }) => {
      const q = new URL(request.url).searchParams.get("q") ?? "";
      requests.push(q);
      if (q === "older") {
        await older;
        markOlderFinished();
      }
      return projects(`${q}-match`);
    }),
  );
  const history = openSearch("/search?q=older");
  try {
    await waitFor(() => expect(requests).toEqual(["older"]));
    await act(async () => history.push("/search?q=newer"));
    expect(
      await screen.findByRole("link", { name: "newer-match" }),
    ).toBeVisible();
    await act(async () => {
      releaseOlder();
      await olderFinished;
    });
    expect(screen.getByRole("searchbox", { name: "Name" })).toHaveValue(
      "newer",
    );
    expect(screen.getByRole("link", { name: "newer-match" })).toBeVisible();
    expect(screen.queryByRole("link", { name: "older-match" })).toBeNull();
  } finally {
    releaseOlder();
  }
});

test("retains the failing search for retry and distinguishes no matches from an error", async () => {
  const requests: string[] = [];
  server.use(
    http.get(endpoint, ({ request }) => {
      requests.push(new URL(request.url).search);
      return requests.length === 1
        ? problemResponse({
            type: "about:blank",
            title: "Search unavailable",
            status: 503,
            code: "search_unavailable",
          })
        : HttpResponse.json({ items: [], total: 0 });
    }),
  );
  const user = userEvent.setup();
  openSearch("/search?q=missing&kind=package");
  const retry = await screen.findByRole("button", { name: "Retry" });
  expect(screen.getByText("Could not load search results.")).toBeVisible();
  expect(screen.queryByText("No matching packages.")).toBeNull();
  await user.click(retry);
  expect(await screen.findByText("No matching packages.")).toBeVisible();
  expect(screen.queryByRole("button", { name: "Retry" })).toBeNull();
  expect(requests).toEqual([requests[0], requests[0]]);
});

test("offers recovery from a stale page and fetches the first page", async () => {
  const offsets: (string | null)[] = [];
  server.use(
    http.get(endpoint, ({ request }) => {
      const offset = new URL(request.url).searchParams.get("offset");
      offsets.push(offset);
      return offset === "0"
        ? projects("Factory")
        : HttpResponse.json({ items: [], total: 1 });
    }),
  );
  const user = userEvent.setup();
  const history = openSearch("/search?q=Factory&page=4");
  const recover = await screen.findByRole("link", {
    name: "Back to first page",
  });
  expect(screen.getByText("This page no longer has results.")).toBeVisible();
  expect(screen.queryByText("No matching projects.")).toBeNull();
  await user.click(recover);
  expect(await screen.findByRole("link", { name: "Factory" })).toBeVisible();
  const params = new URLSearchParams(history.location.search);
  expect(params.get("q")).toBe("Factory");
  expect(params.get("page") ?? "1").toBe("1");
  expect(offsets).toEqual(["150", "0"]);
});

test("rejects overlong UTF-8 names and does not send an unsafe page offset", async () => {
  const requests: URLSearchParams[] = [];
  server.use(
    http.get(endpoint, ({ request }) => {
      requests.push(new URL(request.url).searchParams);
      return projects("Factory");
    }),
  );
  const history = openSearch(
    `/search?q=${encodeURIComponent("搜".repeat(86))}`,
  );
  const input = await screen.findByRole("searchbox", { name: "Name" });
  expect(input).toHaveAttribute("aria-invalid", "true");
  expect(requests).toEqual([]);

  await act(async () =>
    history.push("/search?q=Factory&page=9007199254740991"),
  );
  expect(await screen.findByRole("link", { name: "Factory" })).toBeVisible();
  expect(input).toHaveAttribute("aria-invalid", "false");
  expect(requests.map((params) => params.get("offset"))).toEqual(["0"]);
});

test("does not reuse private search results after the session changes", async () => {
  let signedIn = true;
  let releasePublic!: () => void;
  const publicResponse = new Promise<void>((resolve) => {
    releasePublic = resolve;
  });
  const visibility: boolean[] = [];
  server.use(
    http.get("/ui-api/v1/session", () =>
      HttpResponse.json(signedIn ? authenticated : anonymous),
    ),
    http.get(endpoint, async () => {
      visibility.push(signedIn);
      if (signedIn) return projects("home:alice");
      await publicResponse;
      return HttpResponse.json({ items: [], total: 0 });
    }),
  );
  openSearch("/search?q=home");
  try {
    expect(
      await screen.findByRole("link", { name: "home:alice" }),
    ).toBeVisible();
    signedIn = false;
    await act(async () => {
      queryClient.setQueryData(sessionOptions.queryKey, anonymous);
    });
    await waitFor(() => expect(visibility).toEqual([true, false]));
    expect(screen.queryByRole("link", { name: "home:alice" })).toBeNull();
    releasePublic();
    expect(await screen.findByText("No matching projects.")).toBeVisible();
  } finally {
    releasePublic();
  }
});
