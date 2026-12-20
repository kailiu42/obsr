import { QueryClientProvider } from "@tanstack/react-query";
import { createMemoryHistory, RouterProvider } from "@tanstack/react-router";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse } from "msw";
import { expect, test } from "vitest";
import { queryClient, type Schema, sessionPath } from "../../api/client";
import { createAppRouter } from "../../router";
import { authenticated } from "../../test/fixtures";
import { problemResponse, server } from "../../test/server";

const configurationPath = "/ui-api/v1/configuration";
const configuration = {
  name: "obs",
  title: "Example OBS",
  description: "First line\r\nSecond line",
  admin_email: "admin@example.test",
  anonymous: true,
  allow_user_to_create_home_project: false,
  cleanup_after_days: 30,
  cleanup_empty_projects: false,
  default_access_disabled: false,
  disable_publish_for_branches: false,
  disallow_group_creation: true,
  download_on_demand: true,
  enforce_project_keys: false,
  gravatar: false,
  hide_private_options: false,
  registration: "deny",
  change_password: "off",
  schedulers: ["aarch64", "x86_64"],
} satisfies Schema["InstanceConfiguration"];

function open() {
  const router = createAppRouter(
    createMemoryHistory({ initialEntries: ["/admin/configuration"] }),
  );
  render(
    <QueryClientProvider client={queryClient}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  );
  return userEvent.setup();
}

function signIn(isAdmin = () => true) {
  server.use(
    http.get(sessionPath, () =>
      HttpResponse.json({
        ...authenticated,
        user: { ...authenticated.user, is_admin: isAdmin() },
      }),
    ),
  );
}

test("clears only the changed nullable settings and preserves false and an empty scheduler list", async () => {
  signIn();
  const updates: unknown[] = [];
  server.use(
    http.get(configurationPath, () =>
      HttpResponse.json(
        updates.length
          ? {
              ...configuration,
              admin_email: null,
              cleanup_after_days: null,
              anonymous: false,
              schedulers: [],
            }
          : configuration,
      ),
    ),
    http.put(configurationPath, async ({ request }) => {
      updates.push(await request.json());
      return new HttpResponse(null, { status: 204 });
    }),
  );

  const user = open();
  await user.clear(
    await screen.findByRole("textbox", { name: /Administrator email/ }),
  );
  await user.clear(
    screen.getByRole("spinbutton", { name: "Cleanup after (days)" }),
  );
  await user.click(
    screen.getByRole("checkbox", { name: "Allow anonymous access" }),
  );
  await user.clear(
    screen.getByRole("textbox", { name: "Enabled scheduler architectures" }),
  );
  await user.click(screen.getByRole("button", { name: "Save changes" }));

  expect(await screen.findByText("Changes saved.")).toBeVisible();
  expect(updates).toEqual([
    {
      admin_email: null,
      cleanup_after_days: null,
      anonymous: false,
      schedulers: [],
    },
  ]);
});

test("blocks more edits after a saved configuration cannot be re-read, until retry succeeds", async () => {
  signIn();
  let saved = false;
  let readUnavailable = true;
  server.use(
    http.get(configurationPath, () => {
      if (!saved) return HttpResponse.json(configuration);
      if (!readUnavailable) {
        return HttpResponse.json({
          ...configuration,
          title: "Canonical title",
        });
      }
      return problemResponse({
        type: "about:blank",
        title: "Unavailable",
        code: "service_unavailable",
        status: 503,
      });
    }),
    http.put(configurationPath, () => {
      saved = true;
      return new HttpResponse(null, { status: 204 });
    }),
  );

  const user = open();
  const title = await screen.findByRole("textbox", { name: "Site title" });
  const save = screen.getByRole("button", { name: "Save changes" });
  await user.clear(title);
  await user.type(title, "Submitted title");
  await user.click(save);

  expect(await screen.findByRole("alert")).toHaveTextContent(
    "Could not load the latest configuration.",
  );
  expect(title).toHaveValue("Submitted title");
  expect(title).toBeDisabled();
  expect(save).toBeDisabled();

  readUnavailable = false;
  await user.click(screen.getByRole("button", { name: "Try again" }));
  const latestTitle = await screen.findByDisplayValue("Canonical title");
  expect(latestTitle).toBeEnabled();
  expect(save).toBeEnabled();
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();
});

test("removes the configuration form when a denied update reveals that admin access was revoked", async () => {
  let isAdmin = true;
  signIn(() => isAdmin);
  server.use(
    http.get(configurationPath, () => HttpResponse.json(configuration)),
    http.put(configurationPath, () => {
      isAdmin = false;
      return problemResponse({
        type: "about:blank",
        title: "Administrator access required",
        code: "admin_required",
        status: 403,
      });
    }),
  );

  const user = open();
  const title = await screen.findByRole("textbox", { name: "Site title" });
  await user.type(title, " updated");
  await user.click(screen.getByRole("button", { name: "Save changes" }));

  expect(
    await screen.findByText("Only site administrators can access this page.", {
      selector: '[role="status"]',
    }),
  ).toBeVisible();
  expect(
    screen.queryByRole("textbox", { name: "Site title" }),
  ).not.toBeInTheDocument();
});
