// Launched by workflow.py in a private directory. Use the real Web UI and
// read-only authenticated BFF observations; never intercept browser traffic.
import { createHash } from "node:crypto";
import { readFile, writeFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";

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

async function expectedGeneration() {
  try {
    return JSON.parse(await readFile(join(work, "generation.json"), "utf8"));
  } catch (error) {
    if (error.code !== "ENOENT") throw error;
  }
}

async function get(page, path) {
  const response = await page.request.get(new URL(path, origin).href, {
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

function leafLink(page) {
  return page
    .getByRole("table", { name: "Build units", exact: true })
    .getByRole("link", { name: leaf, exact: true });
}

async function seekLeaf(page) {
  const next = page.getByRole("button", { name: "Next page", exact: true });
  const all = page.getByRole("checkbox", { name: "Show all units", exact: true });
  await all.check({ timeout: remaining() });
  for (let index = 1; Date.now() < deadline; index++) {
    const pageNumber = page.getByText(`Page ${index}`, { exact: true });
    await expect(pageNumber).toBeVisible({ timeout: remaining() });
    const table = page.getByRole("table", { name: "Build units", exact: true });
    const empty = page.getByText("No units on this page.", { exact: true });
    await expect(table.or(empty)).toBeVisible({ timeout: remaining() });
    if (await leafLink(page).isVisible()) return leafLink(page);
    if (!(await next.isEnabled())) break;
    await next.click({ timeout: remaining() });
  }
  throw new Error("leaf missing from the visible build units");
}

async function progress(page, done) {
  if (!settings.changed) return [];
  const samples = [];
  let viewed;
  let generation;
  await eventually("changed build progress", async () => {
    if (done()) return true;
    generation ??= await expectedGeneration();
    const snapshot = await get(page, `${api}/builds/${repo}/${arch}`);
    if (
      snapshot.generation <= settings.baseline_generation ||
      (generation !== undefined && snapshot.generation !== generation)
    ) return;
    const planHeading = page.getByRole("heading", {
      name: `Installed plan #${snapshot.plan_id}`,
      exact: true,
    });
    if (!(await planHeading.isVisible())) return;
    if (viewed !== snapshot.plan_id) {
      await seekLeaf(page);
      viewed = snapshot.plan_id;
    }
    const table = page.getByRole("table", { name: "Build units", exact: true });
    for (const job of snapshot.jobs) {
      const point = job.progress;
      if (!point || (point.unit !== leaf && point.unit !== settings.image)) continue;
      const row = table.getByRole("row").filter({
        has: page.getByRole("link", { name: point.unit, exact: true }),
      });
      if (!(await row.getByRole("cell", {
        name: `${point.completed} / ${point.total} tasks`, exact: true,
      }).isVisible())) continue;
      const sample = {
        plan_id: snapshot.plan_id,
        generation: snapshot.generation,
        job_id: job.job_id,
        attempt: job.attempt,
        unit: point.unit,
        completed: point.completed,
        total: point.total,
      };
      if (!samples.some((previous) =>
        previous.plan_id === sample.plan_id &&
        previous.job_id === sample.job_id &&
        previous.attempt === sample.attempt &&
        previous.unit === sample.unit &&
        previous.completed === sample.completed &&
        previous.total === sample.total
      )) samples.push(sample);
    }
  });
  generation ??= await expectedGeneration();
  return samples.filter((point) => point.generation === generation);
}

async function attribution(context, page, generation) {
  const link = await seekLeaf(page);
  const href = await link.getAttribute("href", { timeout: remaining() });
  const detail = await context.newPage();
  await detail.goto(new URL(href, origin).href, { timeout: remaining() });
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

async function settle(page, generation) {
  return eventually("imported Yocto jobs", async () => {
    const plan = await get(page, `${api}/plans/${repo}/${arch}`);
    if (plan.generation < generation) return;
    if (plan.generation !== generation || plan.failure) {
      throw new Error("installed plan was superseded or failed");
    }
    const waves = plan.waves.filter((wave) => wave.generation === generation);
    const jobs = [];
    let dispatched = 0;
    for (const wave of waves) {
      if (
        wave.retention !== "complete" ||
        wave.dispatched_jobs == null ||
        wave.dispatched_jobs !== wave.settled_jobs ||
        wave.dispatched_jobs !== wave.jobs.length ||
        wave.settled_units !== wave.total_units
      ) return;
      dispatched += wave.dispatched_jobs;
      jobs.push(...wave.jobs.map(({ job_id, attempt, state }) => ({
        plan_id: wave.plan_id, job_id, attempt, state,
      })));
    }
    if (!dispatched) return;
    if (jobs.some((job) => job.state !== "done")) {
      throw new Error("build did not reach imported job state");
    }
    const layer = plan.context.layers.find(({ project }) => project === settings.layer);
    if (!layer) throw new Error("fixture layer is missing from the installed plan");
    const unit = await get(page, `${api}/plans/${repo}/${arch}/units/${encodeURIComponent(leaf)}`);
    if (
      unit.unit !== leaf || unit.layer !== layer.project || unit.commit !== layer.commit ||
      unit.recipe_path !== settings.recipe_path
    ) throw new Error("installed plan unit disagrees with its fixture source");
    return {
      plan_id: plan.id,
      generation: plan.generation,
      source_commit: layer.commit,
      leaf_signature: unit.signature,
      dispatched_jobs: dispatched,
      jobs,
    };
  });
}

const browser = await chromium.launch();
try {
  const context = await browser.newContext({ storageState: settings.storage_state });
  const overview = await context.newPage();
  await overview.goto(targetUrl.href, { timeout: remaining() });
  await expect(overview.getByRole("heading", { name: "Build units", exact: true }))
    .toBeVisible({ timeout: remaining() });
  await writeFile(join(work, "ready"), "", { flag: "wx" });

  // A different page keeps the real overview subscribed while attribution and
  // signature/graph navigation happen. No synthetic events are injected.
  let done = false;
  const collect = async () => {
    const generation = await eventually("osc plan receipt", expectedGeneration);
    const detailOverview = await context.newPage();
    await detailOverview.goto(targetUrl.href, { timeout: remaining() });
    await expect(detailOverview.getByText(new RegExp(`^Generation ${generation} ·`)))
      .toBeVisible({ timeout: remaining() });
    const detail = await attribution(context, detailOverview, generation);
    await detailOverview.close();
    const settled = await settle(overview, generation);
    done = true;
    return { ...detail, settled };
  };
  const [result, samples] = await Promise.all([collect(), progress(overview, () => done)]);
  await writeFile(join(work, "browser.json"), JSON.stringify({ ...result, progress: samples }), {
    flag: "wx",
  });
} finally {
  await browser.close();
}
