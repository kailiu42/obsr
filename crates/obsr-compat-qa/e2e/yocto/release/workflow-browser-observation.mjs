export function selectInstalled(plan, receipt, layerProject) {
  if (plan.generation < receipt.requested_generation) return;
  if (plan.failure) throw new Error("installed plan failed");
  const layer = plan.context.layers.find(({ project }) => project === layerProject);
  if (layer?.commit !== receipt.source_commit) {
    throw new Error("installed plan does not use the submitted Git commit");
  }
  return { id: plan.id, generation: plan.generation, source_commit: layer.commit };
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
    samples(plan) {
      return views.flatMap(({ samples }) => samples.filter((point) =>
        point.plan_id === plan.id && point.generation === plan.generation
      ));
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
