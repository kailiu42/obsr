import { expect, test } from "@playwright/test";
import { anonymous, authenticated, logout } from "../src/test/fixtures";
import { mockProjects } from "./support/mockApi";

const loginPath = "/ui-api/v1/auth/login";
const logoutPath = "/ui-api/v1/auth/logout";

test("takes an anonymous visitor to sign in with the current URL as the return path", async ({
  page,
}) => {
  const returnTo = "/project/show/example?view=packages#details";
  await mockProjects(page);
  await page.route("/ui-api/v1/session", (route) =>
    route.fulfill({ json: anonymous }),
  );
  await page.route(
    (url) => url.pathname === loginPath,
    (route) =>
      route.fulfill({ contentType: "text/plain", body: "Mock sign-in page" }),
  );

  await page.goto(returnTo);
  await page.getByRole("banner").getByRole("link", { name: "Log In" }).click();

  await expect(page).toHaveURL(
    (url) =>
      url.pathname === loginPath &&
      url.searchParams.get("return_to") === returnTo,
  );
  await expect(page.getByText("Mock sign-in page")).toBeVisible();
});

test("signs out with the session CSRF token and follows the BFF destination", async ({
  page,
}) => {
  await page.route("/ui-api/v1/session", (route) =>
    route.fulfill({ json: authenticated }),
  );
  await page.route(logoutPath, (route) => route.fulfill({ json: logout }));
  await page.route(logout.logout_url, (route) =>
    route.fulfill({ contentType: "text/plain", body: "Mock sign-out page" }),
  );

  await page.goto("/");
  const banner = page.getByRole("banner");
  await banner.getByRole("button", { name: "alice", exact: true }).click();
  const [request] = await Promise.all([
    page.waitForRequest(logoutPath),
    banner.getByRole("button", { name: "Log Out", exact: true }).click(),
  ]);

  expect(request.method()).toBe("POST");
  expect(await request.headerValue("x-csrf-token")).toBe(
    authenticated.csrf_token,
  );
  await expect(page).toHaveURL(logout.logout_url);
  await expect(page.getByText("Mock sign-out page")).toBeVisible();
});
