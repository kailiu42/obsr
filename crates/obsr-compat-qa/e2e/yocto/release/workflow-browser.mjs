// Launched by workflow.py in a private directory. Use the real Web UI and
// read-only authenticated BFF observations; never intercept browser traffic.
import { createHash } from "node:crypto";
import { readFile, writeFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import {
  buildUnits, emptyUnits, nextUnitPage, progressObserver, selectInstalled, showAllUnits,
} from "./workflow-browser-observation.mjs";

const settingsPath = process.argv[2];
const settings = JSON.parse(await readFile(settingsPath, "utf8"));
const work = dirname(settingsPath);
const require = createRequire(new URL("../../../../../webui/package.json", import.meta.url));
const { chromium, expect } = require("@playwright/test");
const deadline = Date.now() + settings.timeout * 1000;
const scope = [settings.composition, settings.repository, settings.arch];
const [project, repo, arch] = scope.map(encodeURIComponent);
const origin = new URL(settings.web_url);
const targetUrl = new URL(`/projects/${project}/yocto-builds/${repo}/${arch}`, origin);
const api = `/ui-api/v1/projects/${project}/yocto`;
const planPath = `${api}/plans/${repo}/${arch}`;
const leaf = settings.leaf;

function remaining() {
  return Math.max(1, deadline - Date.now());
}

async function eventually(label, observe) {
  while (Date.now() < deadline) {
    const result = await observe();
    if (result !== undefined) return result;
    await delay(250);
  }
  throw new Error(`timed out observing ${label}`);
}

async function readReceipt() {
  try {
    return JSON.parse(await readFile(join(work, "receipt.json"), "utf8"));
  } catch (error) {
    if (error.code !== "ENOENT") throw error;
  }
}

async function get(context, path) {
  const response = await context.request.get(new URL(path, origin).href, {
    headers: { "cache-control": "no-cache" },
    timeout: remaining(),
    maxRedirects: 0,
  });
  try {
    if (!response.ok()) throw new Error(`Yocto BFF returned HTTP ${response.status()}`);
    return await response.json();
  } finally {
    await response.dispose();
  }
}

function samePath(actual, expected) {
  return actual.origin === expected.origin &&
    decodeURIComponent(actual.pathname) === decodeURIComponent(expected.pathname);
}

async function seekLeaf(page) {
  const next = nextUnitPage(page);
  const all = showAllUnits(page);
  await all.check({ timeout: remaining() });
  const table = buildUnits(page);
  const link = table.getByRole("link", { name: leaf, exact: true });
  for (let index = 1; Date.now() < deadline; index++) {
    const pageNumber = page.getByText(`Page ${index}`, { exact: true });
    await expect(pageNumber).toBeVisible({ timeout: remaining() });
    await expect(table.or(emptyUnits(page))).toBeVisible({ timeout: remaining() });
    if (await link.isVisible()) return link;
    if (!(await next.isEnabled())) break;
    await next.click({ timeout: remaining() });
  }
  throw new Error("leaf missing from the visible build units");
}

async function openLinkedTarget(page) {
  const layer = encodeURIComponent(settings.layer);
  const pkg = encodeURIComponent(leaf.split(":", 1)[0]);
  await page.goto(new URL(`/package/show/${layer}/${pkg}`, origin).href, { timeout: remaining() });
  const heading = page.getByRole("heading", { name: "Composition builds", exact: true });
  const section = page.locator("section").filter({ has: heading });
  await expect(heading).toBeVisible({ timeout: remaining() });
  const target = `${settings.repository} / ${settings.arch}`;
  const linkOptions = {
    name: `${settings.composition} (${target})`, exact: true,
  };
  const link = section.getByRole("link", linkOptions);
  for (let index = 1; Date.now() < deadline; index++) {
    const pageNumber = section.getByText(new RegExp(` matches · Page ${index}$`));
    const empty = section.getByText("No visible composition targets use this recipe.", { exact: true });
    await expect(pageNumber.or(empty)).toBeVisible({ timeout: remaining() });
    if (await link.isVisible()) {
      const row = section.getByRole("row").filter({ has: page.getByRole("link", linkOptions) });
      await expect(row.getByRole("cell", { name: target, exact: true }))
        .toBeVisible({ timeout: remaining() });
      await link.click({ timeout: remaining() });
      await expect(page).toHaveURL((url) => samePath(url, targetUrl), { timeout: remaining() });
      await expect(page.getByRole("heading", { name: target, exact: true }))
        .toBeVisible({ timeout: remaining() });
      return;
    }
    const next = section.getByRole("button", { name: "Next", exact: true });
    if (!(await next.isEnabled())) break;
    await next.click({ timeout: remaining() });
  }
  throw new Error("requested target missing from Layer composition builds");
}

async function attribution(detail, { id, generation }) {
  await openLinkedTarget(detail);
  await expect(detail.getByRole("heading", { name: `Installed plan #${id}`, exact: true }))
    .toBeVisible({ timeout: remaining() });
  await expect(detail.getByText(new RegExp(`^Generation ${generation} ·`)))
    .toBeVisible({ timeout: remaining() });
  await (await seekLeaf(detail)).click({ timeout: remaining() });
  const unitUrl = new URL(`${targetUrl.pathname}/units/${encodeURIComponent(leaf)}`, origin);
  await expect(detail).toHaveURL((url) => samePath(url, unitUrl), { timeout: remaining() });
  await expect(detail.getByRole("heading", { name: `Unit ${leaf}`, exact: true }))
    .toBeVisible({ timeout: remaining() });
  await expect(detail.getByText(`Installed plan generation ${generation}`, { exact: true }))
    .toBeVisible({ timeout: remaining() });
  const region = detail.getByRole("region", { name: "Attribution", exact: true });
  async function value(label) {
    return (await region.locator("dt").filter({ hasText: new RegExp(`^${label}$`) })
      .locator("xpath=following-sibling::dd[1]").innerText({ timeout: remaining() })).trim();
  }
  const parts = new URL(detail.url()).pathname.split("/").map(decodeURIComponent);
  const observed = {
    composition: parts[2],
    repository: parts[4],
    arch: parts[5],
    generation,
    unit: parts[7],
    layer: await value("Source layer"),
    recipe_path: await value("Recipe path"),
    source_commit: await value("Source commit"),
    signature: await value("Current signature"),
    root: await value("Root cause"),
  };
  if (!settings.changed) return { attribution: observed };

  const diff = detail.getByRole("button", {
    name: "Show signature difference for do_compile",
    exact: true,
  });
  const panelId = await diff.getAttribute("aria-controls", { timeout: remaining() });
  await diff.click({ timeout: remaining() });
  const panel = detail.locator(`[id=${JSON.stringify(panelId)}]`);
  const pre = panel.locator("pre");
  await expect(pre).toBeVisible({ timeout: remaining() });
  await expect(panel.getByText(/Signature difference truncated/)).toHaveCount(0);
  const text = (await pre.innerText({ timeout: remaining() })).replace(/\r\n?/g, "\n").trim();
  if (!text) throw new Error("empty browser task signature difference");

  const graph = detail.getByRole("table", { name: "Dependency graph units", exact: true });
  function row(unit) {
    return graph.getByRole("row").filter({
      has: detail.getByRole("rowheader", { name: unit, exact: true }),
    });
  }
  function neighbor(unit, dependency) {
    return row(unit).getByRole("cell").getByRole("link", { name: dependency, exact: true });
  }
  const { dependency, expanded_dependency } = settings;
  await expect(neighbor(leaf, dependency)).toBeVisible({ timeout: remaining() });
  await expect(neighbor(dependency, expanded_dependency)).toHaveCount(0);
  await row(dependency).getByRole("button", {
    name: `Expand dependencies of ${dependency}`, exact: true,
  }).click({ timeout: remaining() });
  await expect(neighbor(dependency, expanded_dependency)).toBeVisible({ timeout: remaining() });
  return {
    attribution: observed,
    compile_diff_sha256: createHash("sha256").update(text).digest("hex"),
    graph: { dependency, expanded_dependency },
  };
}

async function settle(context, { id, generation, source_commit }) {
  return eventually("imported Yocto jobs", async () => {
    const plan = await get(context, planPath);
    if (plan.id !== id || plan.generation !== generation || plan.failure) {
      throw new Error("installed plan was superseded or failed");
    }
    const wave = plan.waves.find((wave) => wave.plan_id === id && wave.generation === generation);
    if (
      !wave || wave.retention !== "complete" || !wave.dispatched_jobs ||
      wave.dispatched_jobs !== wave.settled_jobs ||
      wave.dispatched_jobs !== wave.jobs.length ||
      wave.settled_units !== wave.total_units
    ) return;
    if (wave.jobs.some((job) => job.state !== "done")) {
      throw new Error("build did not reach imported job state");
    }
    const unit = await get(context, `${planPath}/units/${encodeURIComponent(leaf)}`);
    if (
      unit.unit !== leaf || unit.layer !== settings.layer || unit.commit !== source_commit ||
      unit.recipe_path !== settings.recipe_path
    ) throw new Error("installed plan unit disagrees with its fixture source");
    return {
      plan_id: id,
      generation,
      source_commit,
      leaf_signature: unit.signature,
      dispatched_jobs: wave.dispatched_jobs,
      jobs: wave.jobs.map(({ job_id, attempt, state }) => ({
        plan_id: id, job_id, attempt, state,
      })),
    };
  });
}

const browser = await chromium.launch();
try {
  const context = await browser.newContext({ storageState: settings.storage_state });
  const progress = settings.changed && await progressObserver(async () => {
    const page = await context.newPage();
    await page.goto(targetUrl.href, { timeout: remaining() });
    await expect(page.getByRole("heading", { name: "Build units", exact: true }))
      .toBeVisible({ timeout: remaining() });
    return page;
  }, [leaf, settings.image], remaining);
  if (progress) await writeFile(join(work, "ready"), "", { flag: "wx" });

  let installed;
  let done = false;
  const collect = async () => {
    const receipt = await eventually("osc plan receipt", readReceipt);
    installed = await eventually("installed plan for the submitted Git commit", async () =>
      selectInstalled(await get(context, planPath), receipt, settings.layer)
    );
    const page = await context.newPage();
    const detail = await attribution(page, installed);
    await page.close();
    const settled = await settle(context, installed);
    done = true;
    return { ...detail, settled };
  };
  const [result] = await Promise.all([
    collect(),
    progress && eventually("changed build progress", async () => {
      if (done) return true;
      const snapshot = await get(context, `${api}/builds/${repo}/${arch}`);
      if (snapshot.generation > settings.baseline_generation &&
          (!installed || snapshot.plan_id === installed.id)) {
        await progress.observe(snapshot);
      }
    }),
  ]);
  const samples = progress ? progress.samples(installed) : [];
  await writeFile(join(work, "browser.json"), JSON.stringify({ ...result, progress: samples }), {
    flag: "wx",
  });
} finally {
  await browser.close();
}
