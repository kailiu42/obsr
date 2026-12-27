import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, test } from "vitest";
import type { Schema } from "../api/client";
import { BuildTargetBadge } from "./BuildStatusBadge";
import {
  BuildStatusDetails,
  BuildStatusDetailsScope,
} from "./BuildStatusDetails";

const original = "nothing provides <libfoo>\nnothing provides libbar";
const target: Schema["TargetEvent"] = {
  repository: "standard",
  arch: "x86_64",
  state: "broken",
  details: original,
  dirty: false,
};
const other = { ...target, arch: "aarch64", details: "different reason" };

function results(targets: Schema["TargetEvent"][]) {
  return (
    <BuildStatusDetailsScope
      project="Factory"
      targets={targets}
      rows={undefined}
    >
      <BuildStatusDetails />
      {targets.map((target) => (
        <BuildTargetBadge project="Factory" key={target.arch} target={target} />
      ))}
    </BuildStatusDetailsScope>
  );
}

test("opens target diagnostics with the keyboard and copies the exact original", async () => {
  const user = userEvent.setup();
  render(results([target]));
  await user.tab();
  const trigger = screen.getByRole("button", {
    name: /x86_64 target status details/,
  });
  expect(trigger).toHaveFocus();
  await user.keyboard("[Space]");
  const heading = screen.getByRole("heading", { name: "Build status details" });
  expect(heading).toHaveFocus();
  const panel = within(
    screen.getByRole("region", { name: heading.textContent! }),
  );
  const copy = panel.getByRole("button", { name: "Copy original details" });
  await user.click(copy);
  expect(await navigator.clipboard.readText()).toBe(original);
  await user.keyboard("{Escape}");
  expect(heading).not.toBeInTheDocument();
  expect(trigger).toHaveFocus();
});

test("keeps the selected target after reordering and drops cleared details", async () => {
  const user = userEvent.setup();
  const { rerender } = render(results([target, other]));
  await user.click(
    screen.getByRole("button", { name: /x86_64 target status details/ }),
  );
  const panel = within(
    screen.getByRole("region", { name: "Build status details" }),
  );
  const updated = {
    ...target,
    details: "have choice for libfoo: foo-a, foo-b",
  };
  rerender(results([other, updated]));
  expect(panel.getByText(updated.details)).toBeVisible();
  expect(panel.queryByText(/nothing provides/)).toBeNull();
  rerender(results([other, { ...updated, details: " \n " }]));
  expect(
    screen.queryByRole("region", { name: "Build status details" }),
  ).toBeNull();
  expect(
    screen.queryByRole("button", { name: /x86_64 target status details/ }),
  ).toBeNull();
});
