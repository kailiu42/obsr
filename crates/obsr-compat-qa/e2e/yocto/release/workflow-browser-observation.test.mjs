import assert from "node:assert/strict";
import { test } from "node:test";
import { progressObserver, selectInstalled } from "./workflow-browser-observation.mjs";

test("a newer installed plan satisfies the receipt only for the submitted Git commit", () => {
  const receipt = { requested_generation: 7, source_commit: "b".repeat(40) };
  const makePlan = (generation, commit) => ({
    id: 26, generation, context: { layers: [{ project: "Layer", commit }] },
  });
  const oldCommit = "a".repeat(40);
  assert.equal(selectInstalled(makePlan(6, oldCommit), receipt, "Layer"), undefined);
  assert.deepEqual(selectInstalled(makePlan(8, receipt.source_commit), receipt, "Layer"), {
    id: 26, generation: 8, source_commit: receipt.source_commit,
  });
  assert.throws(
    () => selectInstalled(makePlan(8, oldCommit), receipt, "Layer"),
    /does not use the submitted Git commit/,
  );
});

// Model the visible controls and rows of two cursor pages. Each overview has
// its own cursor; its shown task cells update independently of the API reads.
function openOverview(displayedTasks) {
  const pages = ["leaf", "image"];
  let cursor = 0;
  let showAll = false;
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
              return visible(() => visibleUnit(has.unit) && displayedTasks[has.unit] === name);
            },
          };
        },
      };
    },
  };
  return {
    getByRole(role, { name }) {
      switch (role) {
        case "heading": return visible(() => name === "Installed plan #26");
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

test("collects visible progress for leaf and image on distinct unit pages", async () => {
  const displayedTasks = { leaf: "2 / 9 tasks", image: "1 / 6 tasks" };
  const observer = await progressObserver(
    () => openOverview(displayedTasks), ["leaf", "image"], () => 100,
  );
  const snapshot = {
    plan_id: 26,
    generation: 8,
    jobs: [
      { job_id: 19, attempt: 1, progress: { unit: "leaf", completed: 2, total: 9 } },
      { job_id: 20, attempt: 1, progress: { unit: "image", completed: 1, total: 6 } },
    ],
  };
  for (let poll = 0; poll < 3; poll++) await observer.observe(snapshot);

  snapshot.jobs[0].progress.completed = 4;
  snapshot.jobs[1].progress.completed = 5;
  await observer.observe(snapshot); // BFF advanced, but neither page shows it yet.
  const installed = { id: 26, generation: 8 };
  assert.deepEqual(observer.samples(installed).map(({ completed }) => completed), [2, 1]);
  displayedTasks.leaf = "4 / 9 tasks";
  displayedTasks.image = "5 / 6 tasks";
  await observer.observe(snapshot);

  assert.deepEqual(
    observer.samples(installed).map(({ unit, job_id, completed }) =>
      [unit, job_id, completed]
    ),
    [["leaf", 19, 2], ["leaf", 19, 4], ["image", 20, 1], ["image", 20, 5]],
  );
});
