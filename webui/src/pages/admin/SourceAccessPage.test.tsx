import { QueryClientProvider } from "@tanstack/react-query";
import { createMemoryHistory, RouterProvider } from "@tanstack/react-router";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse } from "msw";
import { afterEach, expect, test } from "vitest";
import { queryClient, sessionPath, type Schema } from "../../api/client";
import { credentialsPath, domainsPath } from "../../api/queries/sourceAdmin";
import { writePageSize } from "../../pagination/pageSizePreference";
import { createAppRouter } from "../../router";
import { authenticated } from "../../test/fixtures";
import { server } from "../../test/server";

afterEach(() => writePageSize(50));

function trustDomains(length: number, quotaBytes: number | null) {
  return Array.from({ length }, (_, index) => ({
    name: `domain-${index + 1}`,
    parent: null,
    quota_bytes: quotaBytes,
    active_project_count: 0,
    archived_project_count: 0,
  })) satisfies Schema["TrustDomain"][];
}

function renderSourceAccess({ admin = true, tab = "domains" } = {}) {
  server.use(
    http.get(sessionPath, () =>
      HttpResponse.json({
        ...authenticated,
        user: { ...authenticated.user, is_admin: admin },
      }),
    ),
  );
  const user = userEvent.setup();
  const router = createAppRouter(
    createMemoryHistory({ initialEntries: [`/admin/sources?tab=${tab}`] }),
  );
  render(
    <QueryClientProvider client={queryClient}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  );
  return user;
}

test("trust domain pages do not limit the parent domain choices", async () => {
  writePageSize(50);
  const domains = trustDomains(51, Number.MAX_SAFE_INTEGER + 1);
  server.use(http.get(domainsPath, () => HttpResponse.json(domains)));
  const user = renderSourceAccess();

  const pages = within(
    await screen.findByRole("navigation", { name: "Trust domains pagination" }),
  );
  const form = within(
    screen.getByRole("form", { name: "Create a trust domain" }),
  );
  expect(
    within(form.getByLabelText("Parent domain")).getByRole("option", {
      name: "domain-51",
    }),
  ).toBeInTheDocument();
  expect(screen.queryByRole("heading", { name: "domain-51" })).toBeNull();

  await user.click(pages.getByRole("button", { name: "Next" }));
  expect(screen.getByRole("heading", { name: "domain-51" })).toBeVisible();
  expect(screen.queryByRole("heading", { name: "domain-1" })).toBeNull();
});

test("trust domain edit drafts survive paging and page-size changes", async () => {
  writePageSize(25);
  const domains: Schema["TrustDomain"][] = trustDomains(26, null);
  const updates: { name: unknown; body: unknown }[] = [];
  server.use(
    http.get(domainsPath, () => HttpResponse.json(domains)),
    http.put(`${domainsPath}/:name`, async ({ params, request }) => {
      const body = (await request.json()) as Schema["DomainSettings"];
      updates.push({ name: params.name, body });
      const domain = domains.find(({ name }) => name === params.name)!;
      Object.assign(domain, body);
      return new HttpResponse(null, { status: 204 });
    }),
  );
  const user = renderSourceAccess();
  const pages = within(
    await screen.findByRole("navigation", { name: "Trust domains pagination" }),
  );
  async function openEdit(name: string) {
    const row = screen.getByRole("heading", { name }).closest("li")!;
    await user.click(within(row).getByText("Edit parent and quota"));
    return within(screen.getByRole("form", { name: `Edit ${name}` }));
  }

  const first = await openEdit("domain-1");
  await user.type(first.getByLabelText("Storage quota (bytes)"), "007");
  await user.click(pages.getByRole("button", { name: "Next" }));
  const last = await openEdit("domain-26");
  await user.selectOptions(last.getByLabelText("Parent domain"), "domain-1");
  await user.type(last.getByLabelText("Storage quota (bytes)"), "0042");
  await user.click(pages.getByRole("button", { name: "Previous" }));
  const firstRestored = await openEdit("domain-1");
  expect(firstRestored.getByLabelText("Storage quota (bytes)")).toHaveValue(
    "007",
  );

  await user.selectOptions(pages.getByLabelText("Per page"), "50");
  expect(screen.getByRole("heading", { name: "domain-26" })).toBeVisible();
  await user.selectOptions(pages.getByLabelText("Per page"), "25");
  expect(screen.queryByRole("heading", { name: "domain-26" })).toBeNull();
  await user.click(pages.getByRole("button", { name: "Next" }));
  const restored = await openEdit("domain-26");
  expect(restored.getByLabelText("Parent domain")).toHaveValue("domain-1");
  expect(restored.getByLabelText("Storage quota (bytes)")).toHaveValue("0042");
  await user.click(restored.getByRole("button", { name: "Save domain" }));
  await screen.findByText("Trust domain saved.");
  expect(updates).toEqual([
    { name: "domain-26", body: { parent: "domain-1", quota_bytes: 42 } },
  ]);
  expect(restored.getByLabelText("Storage quota (bytes)")).toHaveValue("42");
  await user.click(pages.getByRole("button", { name: "Previous" }));
  expect(
    (await openEdit("domain-1")).getByLabelText("Storage quota (bytes)"),
  ).toHaveValue("007");
});

test("credential grant drafts survive paging and page-size changes", async () => {
  writePageSize(25);
  const credentials: Schema["Credential"][] = Array.from(
    { length: 26 },
    (_, index) => ({
      name: `credential-${index + 1}`,
      host: "git.example.test",
      port: 443,
      path_prefix: "/team",
      project_grants: [],
      domain_grants: [],
    }),
  );
  const grants: { name: unknown; domain: unknown }[] = [];
  server.use(
    http.get(credentialsPath, () => HttpResponse.json(credentials)),
    http.put(
      `${credentialsPath}/:name/grants/domains/:domain`,
      ({ params: { name, domain } }) => {
        grants.push({ name, domain });
        return new HttpResponse(null, { status: 204 });
      },
    ),
  );
  const user = renderSourceAccess({ tab: "credentials" });
  const pages = within(
    await screen.findByRole("navigation", {
      name: "SCM credentials pagination",
    }),
  );
  const grantForm = (name: string) =>
    within(screen.getByRole("form", { name: `Add a grant for ${name}` }));

  await user.type(
    grantForm("credential-1").getByLabelText("Project name (required)"),
    "home:alice",
  );
  await user.click(pages.getByRole("button", { name: "Next" }));
  const last = grantForm("credential-26");
  await user.selectOptions(last.getByLabelText("Grant type"), "domain");
  await user.type(last.getByLabelText("Trust domain name (required)"), "team");
  await user.click(pages.getByRole("button", { name: "Previous" }));
  expect(
    grantForm("credential-1").getByLabelText("Project name (required)"),
  ).toHaveValue("home:alice");

  await user.selectOptions(pages.getByLabelText("Per page"), "50");
  expect(screen.getByRole("heading", { name: "credential-26" })).toBeVisible();
  await user.selectOptions(pages.getByLabelText("Per page"), "25");
  expect(screen.queryByRole("heading", { name: "credential-26" })).toBeNull();
  await user.click(pages.getByRole("button", { name: "Next" }));
  const restored = grantForm("credential-26");
  expect(restored.getByLabelText("Grant type")).toHaveValue("domain");
  expect(restored.getByLabelText("Trust domain name (required)")).toHaveValue(
    "team",
  );
  await user.click(restored.getByRole("button", { name: "Grant access" }));
  await screen.findByText("Credential access granted.");
  expect(grants).toEqual([{ name: "credential-26", domain: "team" }]);
  expect(restored.getByLabelText("Project name (required)")).toHaveValue("");
  await user.click(pages.getByRole("button", { name: "Previous" }));
  expect(
    grantForm("credential-1").getByLabelText("Project name (required)"),
  ).toHaveValue("home:alice");
});

test("non-administrators cannot open the credential editor or load its data", async () => {
  let reads = 0;
  server.use(
    http.get(credentialsPath, () => {
      reads++;
      return HttpResponse.json([]);
    }),
  );
  renderSourceAccess({ admin: false, tab: "credentials" });

  expect(
    await screen.findByText("Only site administrators can access this page."),
  ).toBeVisible();
  expect(
    screen.queryByRole("navigation", { name: "Source access sections" }),
  ).not.toBeInTheDocument();
  expect(reads).toBe(0);
});
