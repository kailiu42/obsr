import { expect, test } from "vitest";
import type { Schema } from "../../api/client";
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
const rules: Schema["BuildRule"][] = [global, repo, arch, target, other];

test("changing a target rule keeps the wider rules and evaluation order", () => {
  expect(setFlagCell(rules, "build", "standard", "x86_64", "disable")).toEqual([
    global,
    repo,
    arch,
    { ...target, state: "disable" },
    other,
  ]);
});

test("restoring inheritance removes only that target rule and honors scope precedence", () => {
  const inherited = setFlagCell(
    rules,
    "build",
    "standard",
    "x86_64",
    "inherit",
  );
  expect(inherited).toEqual([global, repo, arch, other]);
  const cell = flagCells(inherited);
  expect(cell("build", "standard", "x86_64")).toEqual({
    direct: "inherit",
    inherited: "enable",
  });
  expect(cell("build", "other", "x86_64").inherited).toBe("disable");
  expect(cell("build", "other", "aarch64").inherited).toBe("disable");
  expect(cell("debuginfo", "other", "aarch64").inherited).toBe("disable");
});
