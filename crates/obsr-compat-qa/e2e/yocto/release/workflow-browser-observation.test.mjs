import assert from "node:assert/strict";
import { test } from "node:test";
import {
  captureWaves, convergedPlan, progressObserver, selectTarget,
} from "./workflow-browser-observation.mjs";

test("only an idle, terminal plan covering the latest request converges", () => {
  const installed = { id: 29, generation: 11 };
  const row = {
    repository: "images", arch: "x86_64", installed,
    requested_generation: 11, phase: "idle", state: "finished",
  };
  const other = { ...row, arch: "aarch64" };
  assert.equal(convergedPlan(selectTarget([other, row], row), 10), installed);
  assert.equal(convergedPlan(row, 12), undefined);
  for (const pending of [
    { requested_generation: 12 },
    { phase: "resolving" },
    { phase: "planning" },
    { state: "scheduling" },
    { state: "building" },
    { state: "publishing" },
  ]) assert.equal(convergedPlan({ ...row, ...pending }, 10), undefined);
  assert.throws(() => convergedPlan({ ...row, phase: "failed" }, 10), /failed/);
});

const sourceCommit = "b".repeat(40);
const contextDigest = "f".repeat(64);
const scope = { sourceCommit, layerProject: "Layer", baseline: { id: 25, generation: 7 } };

function wave(plan_id, generation, ...jobs) {
  return {
    plan_id, generation, retention: "complete",
    dispatched_jobs: jobs.length, retained_jobs: jobs.length, settled_jobs: jobs.length,
    total_units: jobs.length + 1, settled_units: jobs.length + 1,
    jobs: jobs.map((job_id) => ({ job_id, attempt: 1, state: "done", mode: "precise" })),
  };
}

function plan(id, generation, waves, commit = sourceCommit, digest = contextDigest) {
  return { id, generation, waves, context: { digest, layers: [{ project: "Layer", commit }] } };
}

test("the terminal plan can have no jobs; include every dispatch since the baseline", async () => {
  const first = wave(26, 8, 19);
  const second = wave(28, 10, 21, 22);
  const terminal = plan(29, 11, [second, first, wave(25, 7, 17)]);
  const historical = new Map([[26, plan(26, 8, [first])], [28, plan(28, 10, [second, first])]]);
  const build = await captureWaves(terminal, terminal, { ...scope, readPlan: (id) => historical.get(id) });
  assert.equal(build.plan_id, 29);
  assert.equal(build.generation, 11);
  assert.equal(build.context_digest, contextDigest);
  assert.equal(build.dispatched_jobs, 3);
  assert.deepEqual(build.waves, [
    { plan_id: 26, generation: 8, source_commit: sourceCommit, context_digest: contextDigest, dispatched_jobs: 1 },
    { plan_id: 28, generation: 10, source_commit: sourceCommit, context_digest: contextDigest, dispatched_jobs: 2 },
  ]);
  assert.deepEqual(build.jobs, [
    { plan_id: 26, job_id: 19, attempt: 1, state: "done", mode: "precise" },
    { plan_id: 28, job_id: 21, attempt: 1, state: "done", mode: "precise" },
    { plan_id: 28, job_id: 22, attempt: 1, state: "done", mode: "precise" },
  ]);
});

test("an intervening dispatch must match immutable plan identity, source and context", async () => {
  const first = wave(26, 8, 19);
  const terminal = plan(28, 10, [first]);
  const capture = (history) => captureWaves(terminal, terminal, { ...scope, readPlan: () => history });
  await assert.rejects(capture(plan(31, 8, [first])), /wrong identity/);
  await assert.rejects(capture(plan(26, 8, [first], "a".repeat(40))), /submitted Git commit/);
  await assert.rejects(
    capture(plan(26, 8, [first], sourceCommit, "e".repeat(64))),
    /unrelated plan context/,
  );
  first.plan_id = scope.baseline.id;
  await assert.rejects(capture(plan(first.plan_id, 8, [first])), /out-of-window/);
});

test("an apparently idle installation does not excuse pending or pruned dispatch jobs", async () => {
  const pending = { ...wave(26, 8, 19), settled_jobs: 0 };
  const terminal = plan(26, 8, [pending]);
  const capture = () => captureWaves(terminal, terminal, scope);
  assert.equal(await capture(), undefined);
  Object.assign(pending, { retention: "partially_pruned", jobs: [] });
  await assert.rejects(capture(), /inventory is incomplete/);
});

// Model the visible controls and rows of two cursor pages. Each overview has
// its own cursor; its shown task cells update independently of the API reads.
function openOverview(display) {
  const pages = ["leaf", "image"];
  let cursor = 0;
  let showAll = false;
  let currentPlan;
  const visible = (isVisible) => ({ isVisible });
  const visibleUnit = (unit) => showAll && pages[cursor] === unit;
  const table = {
    ...visible(() => showAll),
    or(empty) {
      return visible(() => showAll || empty.isVisible());
    },
    getByRole(role, { name } = {}) {
      if (role === "link") return visible(() => visibleUnit(name));
      assert.equal(role, "row");
      return {
        filter({ has }) {
          return {
            getByRole(cellRole, { name }) {
              assert.equal(cellRole, "cell");
              return visible(() => visibleUnit(has.unit) && display.tasks[has.unit] === name);
            },
          };
        },
      };
    },
  };
  return {
    getByRole(role, { name }) {
      switch (role) {
        case "heading":
          return visible(() => {
            if (currentPlan !== display.plan) {
              currentPlan = display.plan;
              cursor = 0;
              showAll = false;
            }
            return name === `Installed plan #${currentPlan}`;
          });
        case "checkbox":
          return {
            isChecked: () => showAll,
            check: () => { showAll = true; },
          };
        case "button":
          return {
            isEnabled: () => cursor + 1 < pages.length,
            click: () => { cursor++; },
          };
        case "table": return table;
        case "link": return { unit: name };
        default: throw new Error(`Unexpected role ${role}`);
      }
    },
    getByText: () => visible(() => !showAll),
  };
}

test("collects visible progress across wave changes and exports only verified jobs", async () => {
  const display = { plan: 26, tasks: { leaf: "2 / 9 tasks", image: "1 / 6 tasks" } };
  const observer = await progressObserver(
    () => openOverview(display), ["leaf", "image"], () => 100,
  );
  const first = {
    plan_id: 26,
    generation: 8,
    jobs: [
      { job_id: 19, attempt: 1, progress: { unit: "leaf", completed: 2, total: 9 } },
      { job_id: 20, attempt: 1, progress: { unit: "image", completed: 1, total: 6 } },
    ],
  };
  for (let poll = 0; poll < 3; poll++) await observer.observe(first);
  first.jobs[0].progress.completed = 4;
  await observer.observe(first); // BFF advanced, but the page has not caught up.
  display.tasks.leaf = "4 / 9 tasks";
  await observer.observe(first);

  display.plan = 28;
  display.tasks.image = "5 / 6 tasks";
  const second = {
    plan_id: 28,
    generation: 10,
    jobs: [{ job_id: 21, attempt: 2, progress: { unit: "image", completed: 5, total: 6 } }],
  };
  for (let poll = 0; poll < 3; poll++) await observer.observe(second);
  const build = {
    waves: [{ plan_id: 26, generation: 8 }, { plan_id: 28, generation: 10 }],
    jobs: [
      { plan_id: 26, job_id: 19, attempt: 1 },
      { plan_id: 26, job_id: 20, attempt: 2 }, // Earlier visible attempt did not settle.
      { plan_id: 28, job_id: 21, attempt: 2 },
    ],
  };
  assert.deepEqual(
    observer.samples(build).map(({ plan_id, unit, job_id, completed }) =>
      [plan_id, unit, job_id, completed]
    ),
    [[26, "leaf", 19, 2], [26, "leaf", 19, 4], [28, "image", 21, 5]],
  );
});
