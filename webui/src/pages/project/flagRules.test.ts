import { expect, test } from "vitest";
import type { ProjectFlags } from "../../api/queries/assignments";
import { flagCells, setFlagCell } from "./flagRules";

const global = { kind: "build", state: "disable" } as const;
const repo = {
  kind: "build",
  repository: "standard",
  state: "enable",
} as const;
const arch = { kind: "build", arch: "x86_64", state: "disable" } as const;
const target = {
  kind: "build",
  repository: "standard",
  arch: "x86_64",
  state: "enable",
} as const;
const other = { kind: "publish", state: "enable" } as const;
const targets = [
  { repository: "standard", arch: "x86_64" },
  { repository: "standard", arch: "aarch64" },
];
const settings: ProjectFlags = {
  flags: [global, repo, arch, target, other],
  maintenanceRelease: false,
  targets,
};

test("changing a target rule keeps the wider rules and evaluation order", () => {
  expect(
    setFlagCell(settings, "build", "standard", "x86_64", "disable").flags,
  ).toEqual([global, repo, arch, { ...target, state: "disable" }, other]);
});

test("restoring inheritance removes only that target rule and honors scope precedence", () => {
  const inherited = setFlagCell(
    settings,
    "build",
    "standard",
    "x86_64",
    "inherit",
  );
  expect(inherited.flags).toEqual([global, repo, arch, other]);
  const cell = flagCells(inherited);
  expect(cell("build", "standard", "x86_64")).toEqual({
    direct: "inherit",
    inherited: "enable",
  });
  expect(cell("build", "other", "x86_64").inherited).toBe("disable");
  expect(cell("build", "other", "aarch64").inherited).toBe("disable");
  expect(cell("debuginfo", "other", "aarch64").inherited).toBe("disable");
});

test.each(["enable", "disable"] as const)(
  "setting the first maintenance build rule to %s keeps other targets disabled",
  (choice) => {
    const initial = { flags: [other], maintenanceRelease: true, targets };
    const added = setFlagCell(initial, "build", "standard", "x86_64", choice);
    expect(added.flags).toEqual([other, { ...target, state: choice }, global]);
    const cell = flagCells(added);
    expect(cell("build", "standard", "aarch64")).toEqual({
      direct: "inherit",
      inherited: "disable",
    });
    expect(cell("build", "standard", "x86_64").direct).toBe(choice);
  },
);

test("removing the last maintenance build rule disables the selected target only", () => {
  const initial = { flags: [target, other], maintenanceRelease: true, targets };
  const cell = flagCells(initial);
  expect(cell("build", "standard", "x86_64").inherited).toBe("disable");
  expect(cell("build", "standard", "aarch64").inherited).toBe("enable");
  const removed = setFlagCell(
    initial,
    "build",
    "standard",
    "x86_64",
    "inherit",
  );
  expect(removed.flags).toEqual([
    other,
    global,
    { ...target, arch: "aarch64" },
  ]);
  const resolved = flagCells(removed);
  expect(resolved("build", "standard", "x86_64")).toEqual({
    direct: "inherit",
    inherited: "disable",
  });
  expect(resolved("build", "standard", "aarch64").direct).toBe("enable");
});

test("a lone maintenance target can return to a rules-free disabled default", () => {
  const initial = {
    flags: [target],
    maintenanceRelease: true,
    targets: [target],
  };
  const removed = setFlagCell(
    initial,
    "build",
    "standard",
    "x86_64",
    "inherit",
  );
  expect(removed.flags).toEqual([]);
  expect(flagCells(removed)("build", "standard", "x86_64")).toEqual({
    direct: "inherit",
    inherited: "disable",
  });
});

test("removing a cell override removes all rules at its exact scope", () => {
  const initial: ProjectFlags = {
    ...settings,
    flags: [{ ...target, state: "disable" }, other, target],
  };
  expect(flagCells(initial)("build", "standard", "x86_64").direct).toBe(
    "disable",
  );
  expect(
    setFlagCell(initial, "build", "standard", "x86_64", "inherit").flags,
  ).toEqual([other]);
});
