export function selectTarget(targets, { repository, arch }) {
  const matches = targets.filter((row) => row.repository === repository && row.arch === arch);
  if (matches.length !== 1) throw new Error("expected one planning row for the scoped target");
  return matches[0];
}

const terminalStates = new Set(["finished", "published", "unpublished"]);
const failedStates = new Set(["broken", "unresolvable", "publishfailed"]);

export function convergedPlan(target, minimumGeneration) {
  const { installed, requested_generation, phase, state } = target;
  if (!installed || installed.generation < minimumGeneration ||
      requested_generation !== installed.generation) return;
  if (phase === "failed" || failedStates.has(state)) throw new Error("target planning or build failed");
  if (phase !== "idle" || (state != null && !terminalStates.has(state))) return;
  return installed;
}

export function samePlan(actual, expected) {
  return actual?.id === expected.id && actual.generation === expected.generation;
}

export function planSource(plan, layerProject) {
  return plan.context.layers.find(({ project }) => project === layerProject)?.commit;
}

function identifyPlan(plan, expected, sourceCommit, layerProject) {
  if (!samePlan(plan, expected) || plan.failure) {
    throw new Error("scoped plan detail has the wrong identity or failed");
  }
  if (planSource(plan, layerProject) !== sourceCommit) {
    throw new Error("scoped plan does not use the submitted Git commit");
  }
  if (!/^[a-f0-9]{64}$/.test(plan.context.digest)) throw new Error("invalid plan context digest");
  return plan.context.digest;
}

// The planning summary's history is target-scoped and newest first; it only
// contains dispatches. The installed plan itself can simply confirm results.
export async function captureWaves(plan, installed, { sourceCommit, layerProject, baseline, readPlan }) {
  const context_digest = identifyPlan(plan, installed, sourceCommit, layerProject);
  const floor = baseline?.generation ?? 0;
  const rows = plan.waves.filter(({ generation }) => generation > floor).reverse();
  if (!rows.length) throw new Error("no dispatched build waves in the capture window");
  let previousGeneration = floor;
  let previousId = baseline?.id ?? 0;
  const waves = [];
  const jobs = [];
  const jobIds = new Set();
  for (const row of rows) {
    const { plan_id, generation, dispatched_jobs } = row;
    if (generation <= previousGeneration || plan_id <= previousId ||
        generation > installed.generation || plan_id > installed.id ||
        (generation === installed.generation) !== (plan_id === installed.id)) {
      throw new Error("unordered or out-of-window dispatch history");
    }
    const historical = plan_id === plan.id ? plan : await readPlan(plan_id);
    const digest = identifyPlan(historical, { id: plan_id, generation }, sourceCommit, layerProject);
    if (digest !== context_digest) throw new Error("dispatch wave uses an unrelated plan context");
    if (row.retention !== "complete" || !Number.isSafeInteger(dispatched_jobs) ||
        dispatched_jobs <= 0 || dispatched_jobs !== row.retained_jobs ||
        dispatched_jobs !== row.jobs.length) {
      throw new Error("dispatch wave inventory is incomplete");
    }
    if (dispatched_jobs !== row.settled_jobs || row.settled_units !== row.total_units) return;
    for (const { job_id, attempt, state, mode } of row.jobs) {
      if (state !== "done" || (mode !== "precise" && mode !== "batch") ||
          !Number.isSafeInteger(job_id) || job_id <= 0 || jobIds.has(job_id) ||
          !Number.isSafeInteger(attempt) || attempt <= 0) {
        throw new Error("dispatch wave has an invalid or unimported job");
      }
      jobIds.add(job_id);
      jobs.push({ plan_id, job_id, attempt, state, mode });
    }
    previousGeneration = generation;
    previousId = plan_id;
    waves.push({ plan_id, generation, source_commit: sourceCommit, context_digest, dispatched_jobs });
  }
  return {
    plan_id: installed.id, generation: installed.generation, source_commit: sourceCommit,
    context_digest, waves, dispatched_jobs: jobs.length, jobs,
  };
}

export function buildUnits(page) {
  return page.getByRole("table", { name: "Build units", exact: true });
}

export function emptyUnits(page) {
  return page.getByText("No units on this page.", { exact: true });
}

export function showAllUnits(page) {
  return page.getByRole("checkbox", { name: "Show all units", exact: true });
}

export function nextUnitPage(page) {
  return page.getByRole("button", { name: "Next page", exact: true });
}

// Give each unit its own cursor so short-lived progress can be observed on
// either page without moving away from the other unit's row.
export async function progressObserver(openOverview, units, remaining) {
  const views = await Promise.all(units.map(async (unit) => ({
    unit, page: await openOverview(), samples: [],
  })));
  return {
    async observe(snapshot) {
      await Promise.all(views.map((view) => observeUnit(view, snapshot, remaining)));
    },
    samples({ waves, jobs }) {
      const generations = new Map(waves.map(({ plan_id, generation }) => [plan_id, generation]));
      const inventory = new Map(jobs.map((job) => [job.job_id, job]));
      return views.flatMap(({ samples }) => samples.filter((point) => {
        const job = inventory.get(point.job_id);
        return generations.get(point.plan_id) === point.generation &&
          job?.plan_id === point.plan_id && job.attempt === point.attempt;
      }));
    },
  };
}

async function observeUnit({ page, unit, samples }, snapshot, remaining) {
  const heading = page.getByRole("heading", {
    name: `Installed plan #${snapshot.plan_id}`, exact: true,
  });
  if (!(await heading.isVisible())) return;

  const all = showAllUnits(page);
  if (!(await all.isChecked())) {
    await all.check({ timeout: remaining() });
    return;
  }
  const table = buildUnits(page);
  const link = table.getByRole("link", { name: unit, exact: true });
  if (!(await link.isVisible())) {
    if (!(await table.or(emptyUnits(page)).isVisible())) return;
    const next = nextUnitPage(page);
    if (await next.isEnabled()) await next.click({ timeout: remaining() });
    return;
  }

  const row = table.getByRole("row").filter({
    has: page.getByRole("link", { name: unit, exact: true }),
  });
  for (const job of snapshot.jobs) {
    const point = job.progress;
    if (point?.unit !== unit) continue;
    const cell = row.getByRole("cell", {
      name: `${point.completed} / ${point.total} tasks`, exact: true,
    });
    if (!(await cell.isVisible()) || !(await heading.isVisible())) continue;
    const sample = {
      plan_id: snapshot.plan_id,
      generation: snapshot.generation,
      job_id: job.job_id,
      attempt: job.attempt,
      unit,
      completed: point.completed,
      total: point.total,
    };
    if (!samples.some((previous) =>
      previous.plan_id === sample.plan_id &&
      previous.job_id === sample.job_id &&
      previous.attempt === sample.attempt &&
      previous.completed === sample.completed &&
      previous.total === sample.total
    )) samples.push(sample);
  }
}
