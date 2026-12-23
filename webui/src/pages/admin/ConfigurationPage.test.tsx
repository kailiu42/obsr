import { QueryClientProvider } from "@tanstack/react-query";
import { createMemoryHistory, RouterProvider } from "@tanstack/react-router";
import { render, screen, within } from "@testing-library/react";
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
  await user.click(screen.getByRole("tab", { name: "Access & projects" }));
  await user.click(
    screen.getByRole("checkbox", { name: "Allow anonymous access" }),
  );
  await user.click(screen.getByRole("tab", { name: "Build & cleanup" }));
  await user.clear(
    screen.getByRole("spinbutton", { name: "Cleanup after (days)" }),
  );
  for (const name of configuration.schedulers) {
    await user.click(
      await screen.findByRole("checkbox", { name, checked: true }),
    );
  }
  await user.click(screen.getByRole("tab", { name: "Account policy" }));
  await user.click(screen.getByRole("button", { name: "Save changes" }));

  expect(await screen.findByText("Changes saved.")).toBeVisible();
  expect(screen.getByRole("tab", { name: "Account policy" })).toHaveAttribute(
    "aria-selected",
    "true",
  );
  expect(updates).toEqual([
    {
      admin_email: null,
      cleanup_after_days: null,
      anonymous: false,
      schedulers: [],
    },
  ]);
});

test("does not clear schedulers when saving other settings while the catalog is unavailable", async () => {
  signIn();
  let stored = configuration;
  let catalogUnavailable = true;
  const updates: Partial<Schema["InstanceConfiguration"]>[] = [];
  server.use(
    http.get(configurationPath, () => HttpResponse.json(stored)),
    http.put(configurationPath, async ({ request }) => {
      const edit = (await request.json()) as Partial<typeof stored>;
      updates.push(edit);
      stored = { ...stored, ...edit };
      return new HttpResponse(null, { status: 204 });
    }),
    http.get("/ui-api/v1/architectures", () =>
      catalogUnavailable
        ? new HttpResponse(null, { status: 503 })
        : HttpResponse.json([
            { name: "aarch64", available: true },
            { name: "x86_64", available: true },
            { name: "riscv64", available: false },
          ]),
    ),
  );

  const user = open();
  const title = await screen.findByRole("textbox", { name: "Site title" });
  await user.type(title, " updated");
  await user.click(screen.getByRole("tab", { name: "Build & cleanup" }));
  expect(
    await screen.findByText("Could not load scheduler architectures."),
  ).toBeVisible();
  const x86 = () => screen.getByRole("checkbox", { name: "x86_64" });
  expect(x86()).toBeChecked();
  expect(x86()).toHaveAttribute("aria-disabled", "true");
  await user.click(screen.getByRole("button", { name: "Save changes" }));

  expect(await screen.findByText("Changes saved.")).toBeVisible();
  expect(updates).toEqual([{ title: "Example OBS updated" }]);
  catalogUnavailable = false;
  await user.click(screen.getByRole("button", { name: "Try again" }));
  expect(
    await screen.findByRole("checkbox", { name: "riscv64" }),
  ).not.toBeChecked();
  expect(x86()).toBeChecked();
  expect(x86()).not.toHaveAttribute("aria-disabled");
});

test("shows account policy as read-only and restores unsaved edits when returning to a tab", async () => {
  signIn();
  server.use(
    http.get(configurationPath, () => HttpResponse.json(configuration)),
  );

  const user = open();
  const identity = await screen.findByRole("tab", { name: "Site identity" });
  expect(identity).toHaveAttribute("aria-selected", "true");
  const title = screen.getByRole("textbox", { name: "Site title" });
  await user.type(title, " updated");

  await user.click(screen.getByRole("tab", { name: "Account policy" }));
  const policy = screen.getByRole("tabpanel", { name: "Account policy" });
  expect(
    within(policy).getByText(/managed by the OIDC identity provider/),
  ).toBeVisible();
  expect(within(policy).getByText("deny")).toBeVisible();
  expect(within(policy).getByText("off")).toBeVisible();
  expect(within(policy).queryByRole("textbox")).not.toBeInTheDocument();
  expect(
    screen.queryByRole("textbox", { name: "Site title" }),
  ).not.toBeInTheDocument();

  await user.click(identity);
  expect(screen.getByRole("textbox", { name: "Site title" })).toHaveValue(
    "Example OBS updated",
  );
});

test("reveals, describes, and focuses an invalid setting in another tab without saving", async () => {
  signIn();
  const updates: unknown[] = [];
  server.use(
    http.get(configurationPath, () => HttpResponse.json(configuration)),
    http.put(configurationPath, async ({ request }) => {
      updates.push(await request.json());
      return new HttpResponse(null, { status: 204 });
    }),
  );

  const user = open();
  await user.click(await screen.findByRole("tab", { name: "Build & cleanup" }));
  const days = screen.getByRole<HTMLInputElement>("spinbutton", {
    name: "Cleanup after (days)",
  });
  await user.clear(days);
  await user.type(days, "2147483648");
  await user.click(screen.getByRole("tab", { name: "Site identity" }));
  await user.click(screen.getByRole("button", { name: "Save changes" }));

  expect(await screen.findByRole("alert")).toHaveTextContent(
    `Build & cleanup: Cleanup after (days). ${days.validationMessage}`,
  );
  expect(days).toBeVisible();
  expect(days).toHaveFocus();
  expect(days).toHaveAccessibleDescription(
    /Leave blank to disable age-based cleanup/,
  );
  expect(days).toHaveAccessibleDescription(/Review this setting/);

  await user.clear(days);
  await user.type(days, "31");
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Save changes" }));
  expect(await screen.findByText("Changes saved.")).toBeVisible();
  expect(updates).toEqual([{ cleanup_after_days: 31 }]);
});

test("focuses the save error and offers review only for groups with submitted changes", async () => {
  signIn();
  server.use(
    http.get(configurationPath, () => HttpResponse.json(configuration)),
    http.put(configurationPath, () =>
      problemResponse({
        type: "about:blank",
        title: "Invalid configuration",
        detail: "Review the cleanup settings.",
        code: "invalid_configuration",
        status: 422,
      }),
    ),
  );

  const user = open();
  await user.type(
    await screen.findByRole("textbox", { name: "Site title" }),
    " updated",
  );
  const services = screen.getByRole("tab", { name: "Services & network" });
  await user.click(services);
  await user.click(
    screen.getByRole("checkbox", { name: "Enable download on demand" }),
  );
  await user.click(screen.getByRole("button", { name: "Save changes" }));

  const error = await screen.findByRole("alert");
  expect(error).toHaveTextContent("Configuration was not saved.");
  expect(error).toHaveFocus();
  expect(
    screen.queryByRole("button", { name: "Review Build & cleanup" }),
  ).not.toBeInTheDocument();
  await user.click(
    screen.getByRole("button", { name: "Review Site identity" }),
  );
  expect(screen.getByRole("tab", { name: "Site identity" })).toHaveFocus();
  expect(screen.getByRole("textbox", { name: "Site title" })).toHaveValue(
    "Example OBS updated",
  );
  await user.click(
    screen.getByRole("button", { name: "Review Services & network" }),
  );
  expect(services).toHaveFocus();
  expect(
    screen.getByRole("checkbox", { name: "Enable download on demand" }),
  ).not.toBeChecked();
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
