import type { Page, Route } from "@playwright/test";
import type { Schema } from "../src/api/client";
import { anonymous, authenticated } from "../src/test/fixtures";
import { admin } from "./support/adminFixtures";
import { expect, test } from "./support/mockApi";
import { auditVisual, pinTheme, visualCases } from "./support/visual";

const domainsPath = "/ui-api/v1/yocto/domains";
const credentialsPath = "/ui-api/v1/scm/credentials";
const egressPath = "/ui-api/v1/egress/origins";
const rolePath = "/ui-api/v1/projects/Factory/yocto";
const assignmentPath = `${rolePath}/domain`;
const metaUrl = "/projects/Factory/meta";
const sourceUrl = "/admin/sources";
const initialDomains: Schema["TrustDomain"][] = [
  {
    name: "Trusted",
    parent: null,
    quota_bytes: null,
    active_project_count: 1,
    archived_project_count: 0,
  },
  {
    name: "Release",
    parent: "Trusted",
    quota_bytes: 2048,
    active_project_count: 2,
    archived_project_count: 1,
  },
  {
    name: "Large",
    parent: null,
    quota_bytes: Number.MAX_SAFE_INTEGER + 1,
    active_project_count: 0,
    archived_project_count: 0,
  },
];

function problem(route: Route, status: number, code: string, title: string) {
  return route.fulfill({
    status,
    contentType: "application/problem+json",
    json: { status, code, title, type: "about:blank" },
  });
}

async function mockSources(page: Page) {
  const domains: Schema["TrustDomain"][] = initialDomains.map((domain) => ({
    ...domain,
  }));
  const credentials: Schema["Credential"][] = [];
  const origins: Schema["AllowedOrigin"][] = [
    {
      host: "mirror.example.test",
      port: 443,
      created_at: 1790000000,
      created_by: "alice",
    },
  ];
  const role: Schema["YoctoRoleView"] = { role: "layer", domain: "Trusted" };
  const requests: {
    method: string;
    path: string;
    body?: unknown;
    query: string;
  }[] = [];
  const auth = { session: admin, denyWrite: false, expired: false };

  await page.route("/ui-api/v1/session", (route) =>
    route.fulfill({ json: auth.expired ? anonymous : auth.session }),
  );
  await page.route(rolePath, (route) => route.fulfill({ json: role }));
  await page.route(
    (url) =>
      [domainsPath, credentialsPath, egressPath, assignmentPath].some(
        (path) => url.pathname === path || url.pathname.startsWith(`${path}/`),
      ),
    async (route) => {
      const request = route.request();
      const method = request.method();
      const url = new URL(request.url());
      const path = url.pathname;
      const body: unknown = request.postDataJSON();
      requests.push({ method, path, body, query: url.search });
      if (method !== "GET") {
        expect(request.headers()["x-csrf-token"]).toBe(admin.csrf_token);
        if (auth.denyWrite)
          return problem(route, 403, "permission_denied", "Permission denied");
      } else if (auth.expired) {
        return problem(route, 401, "session_expired", "Session expired");
      }

      if (path === assignmentPath && method === "PUT") {
        role.domain = (body as Schema["SetYoctoDomain"]).domain;
        return route.fulfill({ json: role });
      }
      if (path === domainsPath) {
        if (method === "GET") return route.fulfill({ json: domains });
        const input = body as Schema["NewDomain"];
        if (domains.some(({ name }) => name === input.name))
          return problem(
            route,
            409,
            "domain_exists",
            "Trust domain already exists",
          );
        domains.push({
          name: input.name,
          parent: input.parent ?? null,
          quota_bytes: input.quota_bytes ?? null,
          active_project_count: 0,
          archived_project_count: 0,
        });
        return route.fulfill({ status: 201 });
      }
      if (path.startsWith(`${domainsPath}/`)) {
        const name = decodeURIComponent(path.slice(domainsPath.length + 1));
        const index = domains.findIndex((domain) => domain.name === name);
        const domain = domains[index];
        if (!domain) return route.fulfill({ status: 404 });
        if (method === "PUT") {
          const input = body as Schema["DomainSettings"];
          domain.parent = input.parent ?? null;
          domain.quota_bytes = input.quota_bytes ?? null;
        } else if (
          domain.active_project_count ||
          domain.archived_project_count ||
          domains.some(({ parent }) => parent === name)
        ) {
          return problem(
            route,
            409,
            "domain_in_use",
            "Trust domain is still referenced, possibly by an archived project",
          );
        } else {
          domains.splice(index, 1);
        }
        return route.fulfill({ status: 204 });
      }
      if (path === credentialsPath) {
        if (method === "GET") return route.fulfill({ json: credentials });
        const input = body as Schema["Registration"];
        if (credentials.some(({ name }) => name === input.name))
          return problem(
            route,
            409,
            "credential_exists",
            "SCM credential name already exists",
          );
        credentials.push({ ...input, project_grants: [], domain_grants: [] });
        return route.fulfill({ status: 201 });
      }
      if (path.startsWith(`${credentialsPath}/`)) {
        const [name, , kind, target] = path
          .slice(credentialsPath.length + 1)
          .split("/")
          .map(decodeURIComponent);
        const index = credentials.findIndex(
          (credential) => credential.name === name,
        );
        const credential = credentials[index];
        if (!credential) return route.fulfill({ status: 404 });
        if (!target) credentials.splice(index, 1);
        else {
          const key = kind === "projects" ? "project_grants" : "domain_grants";
          if (method === "PUT") credential[key].push(target);
          else
            credential[key] = credential[key].filter((item) => item !== target);
        }
        return route.fulfill({ status: 204 });
      }
      if (method === "GET") return route.fulfill({ json: origins });
      if (method === "POST") {
        const input = body as Schema["OriginInput"];
        if (
          origins.some(
            ({ host, port }) => host === input.host && port === input.port,
          )
        )
          return route.fulfill({ status: 204 });
        origins.push({ ...input, created_at: 1790000000, created_by: "alice" });
        return route.fulfill({ status: 201 });
      }
      const index = origins.findIndex(
        ({ host, port }) =>
          host === url.searchParams.get("host") &&
          port === Number(url.searchParams.get("port")),
      );
      if (index !== -1) origins.splice(index, 1);
      return route.fulfill({ status: 204 });
    },
  );

  return { auth, requests, credentials };
}

async function confirm(page: Page, action: string, target: string) {
  await page
    .getByRole("button", { name: `${action} ${target}`, exact: true })
    .click();
  const dialog = page.getByRole("alertdialog");
  await expect(dialog.getByRole("button", { name: "Cancel" })).toBeFocused();
  await dialog.getByRole("button", { name: action, exact: true }).click();
}

test("non-admins cannot load source settings or project trust domains", async ({
  page,
}) => {
  const { auth, requests } = await mockSources(page);
  auth.session = authenticated;
  await page.goto(`${sourceUrl}?tab=credentials`);
  await expect(
    page.getByText("Only site administrators can access this page."),
  ).toBeVisible();
  await expect(
    page.getByRole("navigation", { name: "Source access sections" }),
  ).toHaveCount(0);
  await page.goto(metaUrl);
  await expect(
    page.getByRole("heading", { name: "Factory", exact: true }),
  ).toBeVisible();
  await expect(page.getByLabel("Trust domain", { exact: true })).toHaveCount(0);
  expect(requests).toEqual([]);
});

test("signed-out visitors cannot load source settings", async ({ page }) => {
  const { auth, requests } = await mockSources(page);
  auth.session = anonymous;
  await page.goto(sourceUrl);
  await expect(
    page.getByText("Sign in as a site administrator to continue."),
  ).toBeVisible();
  expect(requests).toEqual([]);
});

test("updates domain settings without losing the parent or rounding a quota", async ({
  page,
}) => {
  const { requests } = await mockSources(page);
  await page.goto(sourceUrl);
  await expect(page.getByText("2 active · 1 archived")).toBeVisible();
  await expect(
    page.getByText(
      "Parent and quota must be saved together, so neither can be edited here.",
    ),
  ).toBeVisible();
  await expect(page.getByText("Edit parent and quota for Large")).toHaveCount(
    0,
  );
  await page.getByText("Edit parent and quota for Release").click();
  const edit = page.getByRole("form", { name: "Edit Release" });
  await expect(edit.getByLabel("Parent domain")).toHaveValue("Trusted");
  await edit.getByLabel("Storage quota (bytes)").fill("9007199254740993");
  await edit.getByRole("button", { name: "Save domain" }).click();
  await expect
    .poll(() =>
      edit
        .getByLabel("Storage quota (bytes)")
        .evaluate((input) => (input as HTMLInputElement).validationMessage),
    )
    .toContain("Enter a whole number");
  expect(requests.filter(({ method }) => method === "PUT")).toEqual([]);
  await edit.getByLabel("Storage quota (bytes)").fill("4096");
  await edit.getByRole("button", { name: "Save domain" }).click();
  await expect(page.getByText("Trust domain saved.")).toBeVisible();
  expect(requests.find(({ method }) => method === "PUT")).toMatchObject({
    path: `${domainsPath}/Release`,
    body: { parent: "Trusted", quota_bytes: 4096 },
  });
  await edit.getByLabel("Parent domain").selectOption("");
  await edit.getByRole("button", { name: "Save domain" }).click();
  await expect(edit.getByLabel("Parent domain")).toHaveValue("");
  await expect
    .poll(() => requests.filter(({ method }) => method === "PUT").at(-1)?.body)
    .toEqual({ parent: null, quota_bytes: 4096 });

  await confirm(page, "Delete", "Release");
  await expect(page.getByRole("alertdialog").getByRole("alert")).toHaveText(
    "Trust domain is still referenced, possibly by an archived project",
  );
  await page
    .getByRole("alertdialog")
    .getByRole("button", { name: "Cancel" })
    .click();
  const create = page.getByRole("form", { name: "Create a trust domain" });
  await create.getByLabel("Domain name (required)").fill("Trusted");
  await create.getByRole("button", { name: "Create domain" }).click();
  await expect(page.getByRole("alert")).toHaveText(
    "Trust domain already exists",
  );
  await create.getByLabel("Domain name (required)").fill("QA");
  await create.getByRole("button", { name: "Create domain" }).click();
  await expect(
    page.getByRole("heading", { name: "QA", exact: true }),
  ).toBeVisible();
  await confirm(page, "Delete", "QA");
  await expect(
    page.getByRole("heading", { name: "QA", exact: true }),
  ).toHaveCount(0);
});

test("registers credential metadata and grants and revokes both target types", async ({
  page,
}) => {
  const { requests } = await mockSources(page);
  await page.goto(sourceUrl);
  await page.getByRole("link", { name: "SCM credentials" }).click();
  await expect(page).toHaveURL(/tab=credentials/);
  const register = page.getByRole("form", {
    name: "Register a credential scope",
  });
  await register.getByLabel("Credential name (required)").fill("fetch-prod");
  await register
    .getByLabel("Host (required)", { exact: true })
    .fill("git.example.test");
  await register.getByLabel("Path prefix (required)").fill("/team");
  await register.getByRole("button", { name: "Register credential" }).click();
  await expect(
    page.getByRole("heading", { name: "fetch-prod", exact: true }),
  ).toBeVisible();
  expect(requests.find(({ method }) => method === "POST")?.body).toEqual({
    name: "fetch-prod",
    host: "git.example.test",
    port: 443,
    path_prefix: "/team",
  });
  const grant = page.getByRole("form", { name: "Add a grant for fetch-prod" });
  await grant.getByLabel("Project name (required)").fill("Factory");
  await grant.getByRole("button", { name: "Grant access" }).click();
  await expect(
    page.getByRole("button", {
      name: "Revoke project grant for Factory on fetch-prod",
    }),
  ).toBeVisible();
  await grant.getByLabel("Grant type").selectOption("domain");
  await grant.getByLabel("Trust domain name (required)").fill("Release");
  await grant.getByRole("button", { name: "Grant access" }).click();
  await confirm(page, "Revoke", "domain grant for Release on fetch-prod");
  await expect(
    page.getByRole("button", {
      name: "Revoke domain grant for Release on fetch-prod",
    }),
  ).toHaveCount(0);
  await confirm(page, "Revoke", "project grant for Factory on fetch-prod");
  await expect(
    page.getByRole("button", {
      name: "Revoke project grant for Factory on fetch-prod",
    }),
  ).toHaveCount(0);
  await confirm(page, "Delete", "fetch-prod");
  await expect(
    page.getByText("No credential scopes registered."),
  ).toBeVisible();
});

test("allows and removes the exact HTTPS hostname and port", async ({
  page,
}) => {
  const { requests } = await mockSources(page);
  await page.goto(`${sourceUrl}?tab=egress`);
  const add = page.getByRole("form", { name: "Allow an outbound origin" });
  await add.getByLabel("Public hostname (required)").fill("git.example.test");
  await add.getByLabel("HTTPS port (required)").fill("8443");
  await add.getByRole("button", { name: "Add origin" }).click();
  const heading = page.getByRole("heading", {
    name: "https://git.example.test:8443",
    exact: true,
  });
  await expect(heading).toBeVisible();
  await page
    .getByRole("button", { name: "Remove https://git.example.test:8443" })
    .click();
  await page.keyboard.press("Escape");
  await expect(
    page.getByRole("button", { name: "Remove https://git.example.test:8443" }),
  ).toBeFocused();
  expect(requests.some(({ method }) => method === "DELETE")).toBe(false);
  await confirm(page, "Remove", "https://git.example.test:8443");
  await expect(heading).toHaveCount(0);
  const removal = requests.find(({ method }) => method === "DELETE");
  expect(removal?.path).toBe(egressPath);
  expect(Object.fromEntries(new URLSearchParams(removal?.query))).toEqual({
    host: "git.example.test",
    port: "8443",
  });
});

test("clears previously visible administrator data when a mutation is denied", async ({
  page,
}) => {
  const { auth } = await mockSources(page);
  await page.goto(`${sourceUrl}?tab=egress`);
  await expect(
    page.getByRole("heading", { name: "https://mirror.example.test:443" }),
  ).toBeVisible();
  auth.denyWrite = true;
  await confirm(page, "Remove", "https://mirror.example.test:443");
  await expect(page.getByRole("alert")).toHaveText(
    "Only site administrators can manage source access.",
  );
  await expect(page.getByText("https://mirror.example.test:443")).toHaveCount(
    0,
  );
  await expect(
    page.getByRole("form", { name: "Allow an outbound origin" }),
  ).toHaveCount(0);
});

test("hides a previously loaded list when refreshing it returns 401", async ({
  page,
}) => {
  const { auth, requests } = await mockSources(page);
  await page.goto(sourceUrl);
  await expect(
    page.getByRole("heading", { name: "Release", exact: true }),
  ).toBeVisible();
  auth.expired = true;
  await page.getByLabel("Domain name (required)").fill("QA");
  await page.getByRole("button", { name: "Create domain" }).click();
  await expect(
    page.getByText("Sign in as a site administrator to continue."),
  ).toBeVisible();
  await expect(
    page.getByRole("heading", { name: "Release", exact: true }),
  ).toHaveCount(0);
  expect(requests.slice(-2).map(({ method }) => method)).toEqual([
    "POST",
    "GET",
  ]);
});

test("assigns a registered trust domain from project Meta", async ({
  page,
}) => {
  const { requests } = await mockSources(page);
  await page.goto(metaUrl);
  const domain = page.getByLabel("Trust domain", { exact: true });
  await expect(domain).toHaveValue("Trusted");
  await domain.selectOption("Release");
  await page.getByRole("button", { name: "Save trust domain" }).click();
  await expect(page.getByText("Project trust domain saved.")).toBeVisible();
  expect(requests.find(({ path }) => path === assignmentPath)?.body).toEqual({
    domain: "Release",
  });
  await domain.selectOption("");
  await page.getByRole("button", { name: "Save trust domain" }).click();
  await expect
    .poll(
      () => requests.filter(({ path }) => path === assignmentPath).at(-1)?.body,
    )
    .toEqual({ domain: null });
});

for (const visual of visualCases) {
  test.describe(visual.name, () => {
    test.use(visual.options);
    test("audits all three source access views", async ({ page }, info) => {
      await pinTheme(page, visual.theme);
      const { credentials } = await mockSources(page);
      credentials.push({
        name: "release-fetch",
        host: "git.example.test",
        port: 443,
        path_prefix: "/release",
        domain_grants: ["Release"],
        project_grants: ["Factory"],
      });
      await page.goto(sourceUrl);
      await expect(
        page.getByRole("heading", { name: "Release", exact: true }),
      ).toBeVisible();
      await auditVisual(page, info, visual, "source-domains");
      await page.getByRole("link", { name: "SCM credentials" }).click();
      await expect(
        page.getByRole("heading", { name: "release-fetch", exact: true }),
      ).toBeVisible();
      await auditVisual(page, info, visual, "source-credentials");
      await page.getByRole("link", { name: "Outbound origins" }).click();
      await expect(
        page.getByRole("heading", { name: "https://mirror.example.test:443" }),
      ).toBeVisible();
      await auditVisual(page, info, visual, "source-egress");
    });
  });
}
