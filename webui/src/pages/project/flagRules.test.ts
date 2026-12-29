import { expect, test } from "vitest";
import type { Schema } from "../../api/client";
import type { ProjectFlags } from "../../api/queries/assignments";
import {
  checkCells,
  flagCells,
  packageFlagCells,
  setFlagCell,
  setFlagRule,
} from "./flagRules";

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

const baseline: Schema["ProjectFlagTarget"] = {
  repository: "standard",
  arch: "x86_64",
  build: {
    state: "disable",
    source: "project",
    repository: "standard",
    arch: null,
  },
  publish: { state: "enable", source: "default", repository: null, arch: null },
  check: { state: "enable", source: "default", repository: null, arch: null },
  useforbuild: {
    state: "enable",
    source: "default",
    repository: null,
    arch: null,
  },
  debuginfo: {
    state: "enable",
    source: "config",
    repository: null,
    arch: null,
  },
};

test.each(["enable", "disable"] as const)(
  "Check previews progressive removal with %s first at the duplicate scope",
  (first) => {
    let flags: Schema["BuildRule"][] = [
      { ...global, kind: "check" },
      { ...arch, kind: "check", state: "enable" },
      { ...repo, kind: "check", state: "disable" },
      { ...target, kind: "check", state: first },
      {
        ...target,
        kind: "check",
        state: first === "enable" ? "disable" : "enable",
      },
    ];
    const exactScope = { repository: "standard", arch: "x86_64" };
    const scopes = [
      { ...exactScope, state: "disable" },
      { repository: "standard", arch: null, state: "disable" },
      { repository: null, arch: "x86_64", state: "enable" },
      { repository: null, arch: null, state: "disable" },
    ] as const;
    for (const [index, { repository, arch, state }] of scopes.entries()) {
      const current = checkCells(flags, "project", [exactScope], []);
      const source = { level: "project", repository, arch };
      expect(current(exactScope).effective).toEqual({ state, source });
      const scope = current({ repository, arch });
      expect(scope.direct).toBe(state);
      expect(scope.directSource).toEqual(source);
      const nextScope = scopes[index + 1];
      const next = nextScope
        ? {
            state: nextScope.state,
            source: {
              level: "project",
              repository: nextScope.repository,
              arch: nextScope.arch,
            },
          }
        : { state: "enable", source: { level: "default" } };
      expect(scope.afterRemoval).toEqual(next);
      flags = setFlagRule(
        { flags },
        "check",
        repository,
        arch,
        "inherit",
      ).flags;
      expect(
        checkCells(flags, "project", [exactScope], [])(exactScope).effective,
      ).toEqual(next);
    }
  },
);

test("Check retains distinct wider values and can remove an unmatched scope", () => {
  const retired = {
    kind: "check",
    repository: "retired",
    arch: "x86_64",
    state: "disable",
  } as const;
  const flags = [
    { ...target, kind: "check", state: "disable" },
    retired,
  ] satisfies Schema["BuildRule"][];
  const inspect = checkCells(flags, "project", targets, []);
  expect(inspect({}).effective).toEqual({ state: "varies", source: "varies" });
  expect(inspect(retired)).toMatchObject({
    direct: "disable",
    effective: null,
    afterRemoval: null,
  });
  const remaining = setFlagRule(
    { flags },
    "check",
    retired.repository,
    retired.arch,
    "inherit",
  );
  expect(remaining.flags).toEqual([flags[0]]);
  expect(checkCells([], "project", [], [])({})).toMatchObject({
    direct: "inherit",
    effective: null,
  });
});

test("package Check beats a project exact rule and never fabricates a missing baseline", () => {
  const projectBaseline = {
    ...baseline,
    check: { ...baseline.build, arch: baseline.arch, state: "enable" },
  } satisfies Schema["ProjectFlagTarget"];
  const flags = [{ ...global, kind: "check" }] as const;
  const inspect = checkCells(flags, "package", targets, [projectBaseline]);
  expect(inspect(baseline).effective).toEqual({
    state: "disable",
    source: { level: "package", repository: null, arch: null },
  });
  expect(inspect({}).afterRemoval).toEqual({
    state: "varies",
    source: "varies",
  });
  expect(
    checkCells([], "package", targets, [projectBaseline])(baseline).effective,
  ).toEqual({
    state: "enable",
    source: { level: "project", repository: "standard", arch: "x86_64" },
  });
  expect(checkCells([], "package", targets, [])(baseline).effective).toEqual({
    state: null,
    source: { level: "unavailable" },
  });
});

test("package inheritance prefers wider package rules over the server baseline", () => {
  const cell = packageFlagCells(
    [global, arch, repo, { ...target, state: "disable" }],
    [baseline],
  );
  expect(cell("build", "standard", "x86_64")).toEqual({
    direct: "disable",
    inherited: "enable",
    effective: "disable",
    source: { level: "package", repository: "standard", arch: "x86_64" },
    inheritedSource: { level: "package", repository: "standard", arch: null },
  });
  expect(cell("build", "other", "x86_64")).toMatchObject({
    effective: "disable",
    source: { level: "package", repository: null, arch: "x86_64" },
  });
});

test("package cells expose server baseline state and provenance", () => {
  const cell = packageFlagCells([target], [baseline]);
  expect(cell("build", "standard", "x86_64")).toMatchObject({
    effective: "enable",
    inherited: "disable",
    inheritedSource: { level: "project", repository: "standard", arch: null },
  });
  expect(cell("debuginfo", "standard", "x86_64")).toMatchObject({
    effective: "enable",
    source: { level: "config" },
  });
  expect(cell("publish", "standard", "x86_64")).toMatchObject({
    effective: "enable",
    source: { level: "default" },
  });
});

test("unavailable baselines stay unknown without a package override", () => {
  const cell = packageFlagCells(
    [repo],
    [
      {
        ...baseline,
        debuginfo: {
          state: null,
          source: "unavailable",
          repository: null,
          arch: null,
        },
      },
    ],
  );
  const unavailable = {
    direct: "inherit",
    inherited: null,
    effective: null,
    source: { level: "unavailable" },
    inheritedSource: { level: "unavailable" },
  };
  expect(cell("debuginfo", "standard", "x86_64")).toEqual(unavailable);
  expect(cell("publish", "standard", "aarch64")).toEqual(unavailable);
  expect(cell("publish", null, "x86_64")).toEqual(unavailable);
  expect(cell("publish", null, null)).toEqual(unavailable);
  expect(cell("build", "standard", null)).toEqual({
    ...unavailable,
    direct: "enable",
    effective: "enable",
    source: { level: "package", repository: "standard", arch: null },
  });
});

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
    effective: "enable",
    source: { level: "project", repository: "standard", arch: null },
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
      effective: "disable",
      source: { level: "project", repository: null, arch: null },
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
    effective: "disable",
    source: { level: "project", repository: null, arch: null },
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
    effective: "disable",
    source: { level: "default" },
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

test.each(["build", "publish", "useforbuild", "debuginfo"] as const)(
  "%s uses exact, repository, architecture, and All rules in that order",
  (kind) => {
    const flags = [
      { ...global, kind, state: "enable" as const },
      { ...arch, kind },
      { ...repo, kind },
      { ...target, kind },
      { ...target, kind, state: "disable" as const },
    ];
    for (const rules of [flags, flags.toReversed()]) {
      const cell = flagCells({ ...settings, flags: rules });
      expect(cell(kind, "standard", "x86_64")).toEqual({
        direct: "disable",
        inherited: "enable",
        effective: "disable",
        source: { level: "project", repository: "standard", arch: "x86_64" },
      });
      expect(cell(kind, "standard", "aarch64").source).toEqual({
        level: "project",
        repository: "standard",
        arch: null,
      });
      expect(cell(kind, "other", "x86_64").effective).toBe("disable");
      expect(cell(kind, "other", "aarch64").effective).toBe("enable");
      expect(cell(kind, "standard", null).direct).toBe("enable");
      expect(cell(kind, null, "x86_64").direct).toBe("disable");
      expect(cell(kind, null, null).direct).toBe("enable");
    }
  },
);

test("package rules win even over more specific project rules", () => {
  const project: Schema["ProjectFlagTarget"] = {
    ...baseline,
    build: {
      state: "enable",
      source: "project",
      repository: "standard",
      arch: "x86_64",
    },
  };
  const pkg = { flags: [global] };
  expect(
    packageFlagCells(pkg.flags, [project])("build", "standard", "x86_64"),
  ).toMatchObject({
    direct: "inherit",
    inherited: "disable",
    effective: "disable",
    source: { level: "package", repository: null, arch: null },
  });
  const cleared = setFlagRule(pkg, "build", null, null, "inherit", true);
  expect(
    packageFlagCells(cleared.flags, [project])("build", "standard", "x86_64"),
  ).toMatchObject({
    direct: "inherit",
    inherited: "enable",
    effective: "enable",
    source: { level: "project", repository: "standard", arch: "x86_64" },
  });
});

test.each([
  [null, null],
  ["standard", null],
  [null, "x86_64"],
] as const)("updates only wide scope (%s, %s) in place", (repository, arch) => {
  const wide = {
    kind: "build",
    state: "enable",
    ...(repository === null ? {} : { repository }),
    ...(arch === null ? {} : { arch }),
  } as const;
  const initial = {
    ...settings,
    flags: [other, wide, target, { ...wide, repository, arch }],
  };
  const updated = setFlagRule(initial, "build", repository, arch, "disable");
  expect(updated.flags).toEqual([
    other,
    { kind: "build", repository, arch, state: "disable" },
    target,
  ]);
  expect(
    setFlagRule(updated, "build", repository, arch, "inherit").flags,
  ).toEqual([other, target]);
});

test.each([
  ["project All", null, null, false],
  ["project repo", "standard", null, false],
  ["project arch", null, "x86_64", false],
  ["package exact", "standard", "x86_64", true],
] as const)(
  "maintenance edits do not compensate at %s scope",
  (_scope, repository, arch, isPackage) => {
    const initial = { ...settings, flags: [other], maintenanceRelease: true };
    const added = setFlagRule(
      initial,
      "build",
      repository,
      arch,
      "enable",
      isPackage,
    );
    expect(added.flags).toEqual([
      other,
      { kind: "build", repository, arch, state: "enable" },
    ]);
    expect(
      setFlagRule(added, "build", repository, arch, "inherit", isPackage).flags,
    ).toEqual([other]);
  },
);
