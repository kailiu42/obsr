// Launched by workflow.py in a private directory. Use the real Web UI and
// read-only authenticated BFF observations; never intercept browser traffic.
import { createHash } from "node:crypto";
import { readFile, rename, writeFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import {
  buildUnits, captureWaves, convergedPlan, emptyUnits, nextUnitPage, planSource,
  progressObserver, samePlan, selectTarget, showAllUnits,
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
const plansPath = `${api}/plans`;
const planPath = `${plansPath}/${repo}/${arch}`;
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

async function readSignal(name) {
  try {
    return JSON.parse(await readFile(join(work, name), "utf8"));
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

async function attribution(detail, { id, generation }, causal = false) {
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
    plan_id: id,
    generation,
    unit: parts[7],
    layer: await value("Source layer"),
    recipe_path: await value("Recipe path"),
    source_commit: await value("Source commit"),
    signature: await value("Current signature"),
    root: await value("Root cause"),
  };
  if (!causal) return { attribution: observed };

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
    changed_root: observed,
    compile_diff_sha256: createHash("sha256").update(text).digest("hex"),
    graph: { dependency, expanded_dependency },
  };
}

async function observeTarget(context) {
  return selectTarget(await get(context, plansPath), settings);
}

async function firstChangedAttribution(context, page) {
  const { source_commit } = await eventually("submitted Git commit", () => readSignal("submitted.json"));
  const first = await eventually("first dispatched changed plan", async () => {
    const plan = await get(context, planPath);
    if (plan.generation <= settings.baseline_generation) return;
    if (plan.failure) throw new Error("changed planning failed");
    if (planSource(plan, settings.layer) !== source_commit) return;
    const firstWave = plan.waves.findLast(({ generation }) => generation > settings.baseline_generation);
    if (!firstWave) return;
    if (firstWave.plan_id !== plan.id || firstWave.generation !== plan.generation) {
      throw new Error("first changed build wave was superseded before live attribution");
    }
    return plan;
  });
  const signal = join(work, "attribution-plan.tmp");
  await writeFile(signal, JSON.stringify({
    plan_id: first.id, generation: first.generation, source_commit,
  }), { flag: "wx" });
  await rename(signal, join(work, "attribution-plan.json"));
  const result = await attribution(page, first, true);
  if (result.changed_root.source_commit !== source_commit) {
    throw new Error("causal browser attribution does not use the submitted Git commit");
  }
  return result;
}

async function settle(context, receipt, baseline) {
  const floor = baseline?.generation ?? 0;
  const minimum = Math.max(floor + 1, receipt.requested_generation);
  return eventually("converged Yocto target with imported jobs", async () => {
    const installed = convergedPlan(await observeTarget(context), minimum);
    if (!installed) return;
    const readPlan = (id) => get(context, `${planPath}?plan=${id}`);
    const readUnit = (unit) => get(context, `${planPath}/units/${encodeURIComponent(unit)}`);
    const [plan, unit, image] = await Promise.all([
      readPlan(installed.id), readUnit(leaf), readUnit(settings.image),
    ]);
    // Unit detail addresses the live installation. Check the same settled
    // target again before trusting those reads or starting browser attribution.
    if (!samePlan(convergedPlan(await observeTarget(context), minimum), installed)) return;
    if (
      unit.unit !== leaf || unit.layer !== settings.layer || unit.commit !== receipt.source_commit ||
      unit.recipe_path !== settings.recipe_path || image.unit !== settings.image
    ) throw new Error("installed plan unit disagrees with its fixture source");
    if (unit.status !== "succeeded" || image.status !== "succeeded") return;
    const build = await captureWaves(plan, installed, {
      sourceCommit: receipt.source_commit, layerProject: settings.layer, baseline, readPlan,
    });
    if (!build || !samePlan(convergedPlan(await observeTarget(context), minimum), installed)) return;
    return { ...build, leaf_signature: unit.signature };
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
  let causalPage;
  let baseline;
  if (settings.changed) {
    causalPage = await context.newPage();
    await openLinkedTarget(causalPage);
    baseline = convergedPlan(await observeTarget(context), settings.baseline_generation);
    if (baseline?.generation !== settings.baseline_generation) {
      throw new Error("changed capture did not start at the converged baseline");
    }
    await writeFile(join(work, "ready"), "", { flag: "wx" });
  }

  let done = false;
  const liveWaves = new Map();
  const collect = async () => {
    const receipt = await eventually("osc plan receipt", () => readSignal("receipt.json"));
    const settled = await settle(context, receipt, baseline);
    const installed = { id: settled.plan_id, generation: settled.generation };
    const page = await context.newPage();
    await openLinkedTarget(page);
    const detail = await attribution(page, installed);
    await page.close();
    const observed = detail.attribution;
    if (observed.source_commit !== settled.source_commit || observed.signature !== settled.leaf_signature ||
        !samePlan(convergedPlan(await observeTarget(context), settled.generation), installed)) {
      throw new Error("browser attribution disagrees with the converged target");
    }
    done = true;
    return { ...detail, settled };
  };
  const [result, causal] = await Promise.all([
    collect(),
    causalPage && firstChangedAttribution(context, causalPage),
    progress && eventually("changed build progress", async () => {
      if (done) return true;
      const snapshot = await get(context, `${api}/builds/${repo}/${arch}`);
      if (snapshot.generation > settings.baseline_generation && snapshot.dispatched) {
        liveWaves.set(snapshot.plan_id, snapshot.generation);
        await progress.observe(snapshot);
      }
    }),
  ]);
  if (causal) {
    const { changed_root } = causal;
    const [first] = result.settled.waves;
    if (first.plan_id !== changed_root.plan_id || first.generation !== changed_root.generation ||
        first.source_commit !== changed_root.source_commit) {
      throw new Error("causal browser attribution was not observed on the first changed wave");
    }
    for (const { plan_id, generation } of result.settled.waves) {
      if (liveWaves.get(plan_id) === generation) liveWaves.delete(plan_id);
    }
    if (liveWaves.size) throw new Error("a live build wave is missing from the verified history");
  }
  const samples = progress ? progress.samples(result.settled) : [];
  await writeFile(join(work, "browser.json"), JSON.stringify({ ...result, ...causal, progress: samples }), {
    flag: "wx",
  });
} finally {
  await browser.close();
}
