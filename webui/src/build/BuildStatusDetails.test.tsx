import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, test } from "vitest";
import type { Schema } from "../api/client";
import { BuildLogBadge, BuildTargetBadge } from "./BuildStatusBadge";
import {
  BuildStatusDetailsScope,
  targetDetailsKey,
} from "./BuildStatusDetails";
import { InlineBuildDetails } from "./InlineBuildDetails";

const original = "nothing provides <libfoo>\nnothing provides libbar";
const target: Schema["TargetEvent"] = {
  repository: "standard",
  arch: "x86_64",
  state: "broken",
  details: original,
  dirty: false,
};
const other = { ...target, arch: "aarch64", details: "different reason" };

test.each([
  ["broken", "Source configuration cannot be read"],
  ["blocked", "Waiting for compiler-runtime"],
  ["unresolvable", "nothing provides libfoo"],
] as const)(
  "previews the %s package reason on hover and keyboard focus",
  async (code, details) => {
    const user = userEvent.setup();
    const row = { package: "hello", codes: [code], details: { "0": details } };
    render(
      <BuildStatusDetailsScope
        project="Factory"
        targets={[target]}
        rows={[row]}
      >
        <BuildLogBadge project="Factory" target={target} row={row} column={0} />
      </BuildStatusDetailsScope>,
    );
    const badge = screen.getByRole("button", {
      name: `${code}: hello standard x86_64 build status details`,
    });
    await user.hover(badge);
    expect(await screen.findByRole("tooltip")).toHaveTextContent(details);
    await user.unhover(badge);
    expect(screen.queryByRole("tooltip")).not.toBeInTheDocument();
    await user.tab();
    expect(badge).toHaveFocus();
    expect(await screen.findByRole("tooltip")).toHaveTextContent(details);
  },
);

function results(targets: Schema["TargetEvent"][]) {
  return (
    <BuildStatusDetailsScope
      project="Factory"
      targets={targets}
      rows={undefined}
    >
      {targets.map((target) => (
        <div key={target.arch} data-testid={`target-${target.arch}`}>
          <BuildTargetBadge project="Factory" target={target} />
          <InlineBuildDetails
            rowKey={targetDetailsKey(target)}
            wrap={(content) => content}
          />
        </div>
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
  const region = within(screen.getByTestId("target-x86_64")).getByRole(
    "region",
    {
      name: heading.textContent!,
    },
  );
  expect(trigger).toHaveAttribute("aria-expanded", "true");
  expect(trigger).toHaveAttribute("aria-controls", region.id);
  const panel = within(region);
  const copy = panel.getByRole("button", { name: "Copy original details" });
  await user.click(copy);
  expect(await navigator.clipboard.readText()).toBe(original);
  await user.keyboard("{Escape}");
  expect(
    screen.queryByRole("region", { name: "Build status details" }),
  ).toBeNull();
  expect(trigger).toHaveAttribute("aria-expanded", "false");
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
  expect(
    screen
      .getByRole("button", { name: /aarch64 target status details/ })
      .closest(".build-details-scope"),
  ).toHaveFocus();
});

test("switches rows and supports closing with the same badge or the close button", async () => {
  const user = userEvent.setup();
  render(results([target, other]));
  const first = screen.getByRole("button", {
    name: /x86_64 target status details/,
  });
  const second = screen.getByRole("button", {
    name: /aarch64 target status details/,
  });
  await user.click(first);
  await user.click(second);
  expect(first).toHaveAttribute("aria-expanded", "false");
  const panel = screen.getByRole("region", { name: "Build status details" });
  expect(panel).toHaveTextContent(other.details);
  expect(screen.getByTestId("target-aarch64")).toContainElement(panel);
  await user.click(second);
  expect(
    screen.queryByRole("region", { name: "Build status details" }),
  ).toBeNull();
  await user.click(second);
  await user.click(screen.getByRole("button", { name: "Close details" }));
  expect(second).toHaveFocus();
  expect(second).toHaveAttribute("aria-expanded", "false");
});
