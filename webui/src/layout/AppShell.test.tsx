import { QueryClientProvider } from "@tanstack/react-query";
import { RouterProvider, createMemoryHistory } from "@tanstack/react-router";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { HttpResponse, http } from "msw";
import { expect, test } from "vitest";
import { queryClient } from "../auth";
import { createAppRouter } from "../router";
import { anonymous, authenticated, sessionExpired } from "../test/fixtures";
import { problemResponse, server } from "../test/server";

function renderShell(url = "/") {
  const router = createAppRouter(
    createMemoryHistory({ initialEntries: [url] }),
  );
  render(
    <QueryClientProvider client={queryClient}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  );
  return router;
}

function sidebar() {
  return within(screen.getByRole("complementary"));
}

test("offers Components in global navigation but no personal home to visitors", async () => {
  server.use(
    http.get("/ui-api/v1/components", () =>
      HttpResponse.json({ components: [], errors: [] }),
    ),
  );
  const router = renderShell();
  await screen.findByRole("link", { name: "Log In" });

  expect(sidebar().queryByRole("link", { name: "Projects" })).toBeNull();
  const allProjects = sidebar().getByRole("link", { name: "All Projects" });
  expect(allProjects).toHaveAttribute("href", "/projects");
  expect(allProjects).not.toHaveAttribute("aria-current");
  expect(
    sidebar().queryByRole("link", { name: "Your Home Project" }),
  ).toBeNull();
  const site = within(screen.getByRole("navigation", { name: "Site" }));
  const footer = within(screen.getByRole("contentinfo"));
  const components = site.getByRole("link", { name: "Components" });
  expect(site.queryByRole("link", { name: "All Projects" })).toBeNull();
  expect(footer.queryByRole("link", { name: "All Projects" })).toBeNull();
  expect(footer.queryByRole("link", { name: "Components" })).toBeNull();
  await userEvent.click(components);
  expect(
    await screen.findByRole("heading", { name: "Components" }),
  ).toBeVisible();
  expect(router.state.location.pathname).toBe("/components");
});

test("offers All Projects before a signed-in visitor's own home project", async () => {
  server.use(
    http.get("/ui-api/v1/session", () => HttpResponse.json(authenticated)),
    http.get("/ui-api/v1/components", () =>
      HttpResponse.json({ components: [], errors: [] }),
    ),
  );
  renderShell();
  const user = userEvent.setup();
  const account = await screen.findByRole("button", { name: "alice" });
  const homeProject = sidebar().getByRole("link", {
    name: "Your Home Project",
  });
  expect(sidebar().getAllByRole("link")).toEqual([
    sidebar().getByRole("link", { name: "All Projects" }),
    homeProject,
  ]);
  expect(decodeURIComponent(homeProject.getAttribute("href") ?? "")).toBe(
    "/project/show/home:alice",
  );
  account.focus();
  await user.keyboard("{Enter}");
  expect(
    within(await screen.findByRole("menu")).queryByRole("menuitem", {
      name: "Your Home Project",
    }),
  ).toBeNull();
  expect(
    within(screen.getByRole("contentinfo")).queryByRole("link", {
      name: "Your Home Project",
    }),
  ).toBeNull();
});

test.each([0, 1])(
  "preserves all=%s through the project-list alias and marks only the list current",
  async (all) => {
    const router = renderShell(`/projects?all=${all}`);
    const showAll = await screen.findByRole("checkbox", {
      name: "Show all projects",
    });
    expect(router.state.location.href).toBe(`/project?all=${all}`);
    expect(showAll).toHaveProperty("checked", all === 1);
    const allProjects = sidebar().getByRole("link", { name: "All Projects" });
    expect(allProjects).toHaveAttribute("href", "/projects");
    expect(allProjects).toHaveAttribute("aria-current", "page");

    await userEvent.click(await screen.findByRole("link", { name: "Factory" }));
    await waitFor(() => {
      expect(router.state.location.pathname).toBe("/project/show/Factory");
      expect(allProjects).not.toHaveAttribute("aria-current");
    });
  },
);

test("a session-expired response prompts for sign-in without leaving the current route", async () => {
  const returnTo = "/project/show/Factory?view=packages#details";
  let expired = false;
  server.use(
    http.get("/ui-api/v1/session", () =>
      HttpResponse.json(expired ? anonymous : authenticated),
    ),
    http.post("/ui-api/v1/auth/logout", () => {
      expired = true;
      return problemResponse(sessionExpired);
    }),
  );

  const user = userEvent.setup();
  const router = renderShell(returnTo);
  await user.click(
    await screen.findByRole("button", { name: "Favorite project" }),
  );
  expect(
    within(sidebar().getByRole("region", { name: "Favorites" })).getByRole(
      "link",
      { name: "Factory" },
    ),
  ).toBeVisible();
  await user.click(await screen.findByRole("button", { name: "alice" }));
  await user.click(await screen.findByRole("menuitem", { name: "Log Out" }));
  await waitFor(() =>
    expect(
      sidebar().queryByRole("link", { name: "Your Home Project" }),
    ).toBeNull(),
  );
  expect(
    within(sidebar().getByRole("region", { name: "Favorites" })).queryByRole(
      "link",
      { name: "Factory" },
    ),
  ).toBeNull();

  const alert = await screen.findByRole("alert");
  expect(alert.textContent).toMatch(/session.*expired/i);
  const login = await within(alert).findByRole("link", { name: "Log In" });
  expect(login.getAttribute("href")).toBe(
    `/ui-api/v1/auth/login?return_to=${encodeURIComponent(returnTo)}`,
  );
  expect(router.state.location.href).toBe(returnTo);
});
