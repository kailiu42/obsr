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

test("offers public Places links but not a home project to an anonymous visitor", async () => {
  server.use(
    http.get("/ui-api/v1/components", () =>
      HttpResponse.json({ components: [], errors: [] }),
    ),
  );
  const router = renderShell();
  await screen.findByRole("link", { name: "Log In" });

  const places = sidebar();
  expect(
    places.getByRole("link", { name: "Projects" }).getAttribute("href"),
  ).toBe("/project");
  expect(places.queryByRole("link", { name: "Your Home Project" })).toBeNull();
  const footer = within(screen.getByRole("contentinfo"));
  const components = footer.getByRole("link", { name: "Components" });
  expect(footer.getAllByRole("link")).toEqual([
    footer.getByRole("link", { name: "Projects" }),
    components,
  ]);
  await userEvent.click(components);
  expect(
    await screen.findByRole("heading", { name: "Components" }),
  ).toBeVisible();
  expect(router.state.location.pathname).toBe("/components");
});

test("offers a signed-in visitor a link to their own home project", async () => {
  server.use(
    http.get("/ui-api/v1/session", () => HttpResponse.json(authenticated)),
    http.get("/ui-api/v1/components", () =>
      HttpResponse.json({ components: [], errors: [] }),
    ),
  );
  renderShell();
  const user = userEvent.setup();
  const account = await screen.findByRole("button", { name: "alice" });
  for (const region of ["complementary", "contentinfo"]) {
    const homeProject = within(screen.getByRole(region)).getByRole("link", {
      name: "Your Home Project",
    });
    expect(decodeURIComponent(homeProject.getAttribute("href") ?? "")).toBe(
      "/project/show/home:alice",
    );
  }
  account.focus();
  await user.keyboard("{Enter}");
  const menuLink = await screen.findByRole("menuitem", {
    name: "Your Home Project",
  });
  expect(decodeURIComponent(menuLink.getAttribute("href") ?? "")).toBe(
    "/project/show/home:alice",
  );
  await user.keyboard("{Escape}");
  await user.click(
    within(screen.getByRole("contentinfo")).getByRole("link", {
      name: "Components",
    }),
  );
  expect(
    await screen.findByRole("heading", { name: "Components" }),
  ).toBeVisible();
});

test("a session-expired response prompts for sign-in without leaving the current route", async () => {
  const returnTo = "/project/show/example?view=packages#details";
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
  await user.click(await screen.findByRole("button", { name: "alice" }));
  await user.click(await screen.findByRole("menuitem", { name: "Log Out" }));
  await waitFor(() =>
    expect(
      sidebar().queryByRole("link", { name: "Your Home Project" }),
    ).toBeNull(),
  );

  const alert = await screen.findByRole("alert");
  expect(alert.textContent).toMatch(/session.*expired/i);
  const login = await within(alert).findByRole("link", { name: "Log In" });
  expect(login.getAttribute("href")).toBe(
    `/ui-api/v1/auth/login?return_to=${encodeURIComponent(returnTo)}`,
  );
  expect(router.state.location.href).toBe(returnTo);
});
