// Run in a separate browser against the disposable lab only. No route mocks.
import { readFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

const { chromium, expect } = createRequire(
  new URL("../../../../webui/package.json", import.meta.url),
)("@playwright/test");

const projectRoute = (project) => `/repositories/${encodeURIComponent(project)}#flags`;
const packageRoute = (project, pkg) =>
  `/package/flags/${encodeURIComponent(project)}/${encodeURIComponent(pkg)}`;
const apiPath = (project, pkg) =>
  `/ui-api/v1/projects/${encodeURIComponent(project)}${
    pkg === undefined ? "" : `/packages/${encodeURIComponent(pkg)}`
  }/flags`;
const baselinePath = (project) => `/ui-api/v1/projects/${encodeURIComponent(project)}/flag-baseline`;

function view(page, scope) {
  const button = (name) => page.getByRole("button", { name, exact: true });
  return {
    edit: button("Edit flags"),
    save: button("Save flags"),
    check: page.getByRole("combobox", { name: `Check for ${scope}`, exact: true }),
    final: page.getByRole("row")
      .filter({ has: page.getByRole("rowheader", { name: scope, exact: true }) })
      .getByText(/^Final:/),
    saved: page.getByText("Flags saved", { exact: true }),
  };
}

async function save(page, editor, path, status) {
  const [response] = await Promise.all([
    page.waitForResponse(
      (response) =>
        response.request().method() === "PUT" &&
        decodeURIComponent(new URL(response.url()).pathname) === decodeURIComponent(path),
    ),
    editor.save.press("Enter"),
  ]);
  if (response.status() !== status) {
    throw new Error(`${path}: wanted status ${status}, received ${response.status()}`);
  }
  const request = response.request();
  return {
    path,
    status: response.status(),
    if_match: await request.headerValue("if-match"),
    schema: await request.headerValue("x-obsr-flags-schema"),
    flags: request.postDataJSON().flags,
  };
}

async function get(page, path) {
  const response = await page.request.get(path, { headers: { "cache-control": "no-cache" } });
  const headers = response.headers();
  return {
    status: response.status(),
    etag: headers.etag ?? null,
    content_type: headers["content-type"] ?? null,
    body: await response.text(),
  };
}

export async function capture(config) {
  const { base_url, storage_state, project, package: pkg, other_package: other, repo, arch } =
    config;
  if (
    ![base_url, storage_state, project, pkg, other, repo, arch].every(
      (value) => typeof value === "string" && value.length > 0,
    ) || pkg === other
  ) {
    throw new Error("require lab URL, storage state, project, distinct packages, repo and arch");
  }
  const browser = await chromium.launch();
  try {
    const options = {
      baseURL: base_url,
      storageState: storage_state,
      viewport: { width: 390, height: 844 },
    };
    const first = await browser.newPage(options);
    const second = await browser.newPage(options);
    first.setDefaultTimeout(15_000);
    second.setDefaultTimeout(15_000);
    const scope = `${repo} / ${arch}`;
    const target = view(first, scope);
    const broad = view(first, "All");
    const competing = view(second, "All");

    await first.goto(projectRoute(project));
    const region = first.getByRole("region", { name: "Project build flag overrides by target" });
    await region.focus();
    await expect(region).toBeFocused();
    const horizontal_overflow = await region.evaluate((element) => element.scrollWidth > element.clientWidth);
    if (!horizontal_overflow) throw new Error("project target grid did not overflow at mobile width");
    await target.edit.press("Enter");
    await target.check.press("End");
    await expect(target.check).toHaveValue("disable");
    const project_write = await save(first, target, apiPath(project), 200);
    await expect(target.saved).toBeVisible();
    await expect(target.final).toContainText(/Disabled \(Project/);
    const project_final = await target.final.innerText();

    const baseline_before = await get(first, baselinePath(project));
    const package_before = await get(first, apiPath(project, pkg));
    await first.goto(packageRoute(project, pkg));
    await broad.edit.press("Enter");
    await expect(broad.check).toHaveValue("inherit");
    await broad.check.press("End");
    await expect(broad.check).toHaveValue("disable");

    await second.goto(projectRoute(project));
    const projectEditor = view(second, scope);
    await projectEditor.edit.press("Enter");
    await expect(projectEditor.check).toHaveValue("disable");
    await projectEditor.check.press("ArrowUp");
    await expect(projectEditor.check).toHaveValue("enable");
    const baseline_write = await save(second, projectEditor, apiPath(project), 200);
    await expect(projectEditor.saved).toBeVisible();
    const baseline_after = await get(first, baselinePath(project));
    const package_after = await get(first, apiPath(project, pkg));

    let unconfirmed_puts = 0;
    const observePut = (request) => {
      if (
        request.method() === "PUT" &&
        decodeURIComponent(new URL(request.url()).pathname) === decodeURIComponent(apiPath(project, pkg))
      ) {
        unconfirmed_puts++;
      }
    };
    first.on("request", observePut);
    await broad.save.press("Enter");
    const confirm = first.getByRole("button", { name: "Confirm updated inherited values" });
    await expect(confirm).toBeVisible();
    await expect(broad.save).toBeDisabled();
    await expect(broad.check).toHaveValue("disable");
    await confirm.press("Enter");
    first.off("request", observePut);
    if (unconfirmed_puts !== 0) throw new Error("package write escaped the confirmation gate");
    const package_write = await save(first, broad, apiPath(project, pkg), 200);
    await expect(broad.saved).toBeVisible();

    // Open the stale draft before the other authenticated editor saves.
    await broad.edit.press("Enter");
    await expect(broad.check).toHaveValue("disable");
    await broad.check.press("Home");
    await expect(broad.check).toHaveValue("inherit");
    await second.goto(packageRoute(project, pkg));
    await competing.edit.press("Enter");
    await expect(competing.check).toHaveValue("disable");
    await competing.check.press("ArrowUp");
    await expect(competing.check).toHaveValue("enable");
    const competing_write = await save(second, competing, apiPath(project, pkg), 200);
    await expect(competing.saved).toBeVisible();

    const stale_write = await save(first, broad, apiPath(project, pkg), 412);
    const conflict = first.getByRole("alert").filter({ hasText: "Save conflict" });
    await expect(conflict).toBeFocused();
    await expect(broad.check).toHaveValue("inherit");
    await expect(broad.save).toBeDisabled();
    const stale_draft = await broad.check.inputValue();
    await conflict.getByRole("button", { name: "Reload latest flags" }).press("Enter");
    await expect(target.final).toContainText(/Enabled \(Package/);
    await expect(broad.edit).toBeFocused();
    const reloaded_final = await target.final.innerText();

    await first.goto(packageRoute(project, other));
    await expect(target.final).toContainText(/Enabled \(Project/);
    const switched_final = await target.final.innerText();
    return {
      project, package: pkg, other_package: other, repo, arch, horizontal_overflow,
      project_write, project_final, package_write, competing_write,
      stale_write, stale_draft, reloaded_final, switched_final,
      baseline_write, baseline_before, baseline_after, package_before, package_after,
      unconfirmed_puts,
    };
  } finally {
    await browser.close();
  }
}

async function captureVectors(config, targets) {
  const browser = await chromium.launch();
  try {
    const page = await browser.newPage({
      baseURL: config.base_url,
      storageState: config.storage_state,
    });
    page.setDefaultTimeout(15_000);
    const observed = [];
    for (const { id, project_name, package_name, repository, arch } of targets) {
      const target = view(page, `${repository} / ${arch}`).final;
      const read = async (route) => {
        const response = await page.goto(route);
        if (!response?.ok()) throw new Error(`failed browser navigation for ${id}`);
        await expect(target).toHaveText(/^Final: (Enabled|Disabled) \(/);
        const url = new URL(page.url());
        return {
          path: decodeURIComponent(url.pathname) + url.hash,
          effective: await target.innerText(),
        };
      };
      observed.push({
        id,
        repository,
        arch,
        project: await read(projectRoute(project_name)),
        package: await read(packageRoute(project_name, package_name)),
      });
    }
    return observed;
  } finally {
    await browser.close();
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const [configFile, mode, ...extra] = process.argv.slice(2);
  if (!configFile || extra.length || (mode !== undefined && mode !== "vectors")) {
    throw new Error("usage: node browser.mjs LAB_BROWSER_CONFIG.json [vectors < TARGETS.json]");
  }
  const config = JSON.parse(await readFile(configFile, "utf8"));
  let result;
  if (mode === "vectors") {
    process.stdin.setEncoding("utf8");
    let input = "";
    for await (const chunk of process.stdin) input += chunk;
    result = await captureVectors(config, JSON.parse(input));
  } else {
    result = await capture(config);
  }
  console.log(JSON.stringify(result));
}
