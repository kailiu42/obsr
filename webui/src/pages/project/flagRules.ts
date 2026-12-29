import type { Schema } from "../../api/client";
import type { PackageFlags, ProjectFlags } from "../../api/queries/assignments";

type BuildRule = Schema["BuildRule"];
type FlagKind = BuildRule["kind"];
export type FlagChoice = BuildRule["state"] | "inherit";
type Scope = Partial<Pick<BuildRule, "repository" | "arch">>;
type Target = Pick<Schema["ProjectFlagTarget"], "repository" | "arch">;
type FlagSettings = PackageFlags &
  Partial<Pick<ProjectFlags, "maintenanceRelease" | "targets">>;

function scopeKey(
  kind: FlagKind,
  repository?: string | null,
  arch?: string | null,
) {
  return JSON.stringify([kind, repository ?? null, arch ?? null]);
}

type FlagSource = {
  level: "package" | "project" | "default";
  repository?: string | null;
  arch?: string | null;
};

type PackageFlagSource = Omit<FlagSource, "level"> & {
  level: FlagSource["level"] | "config" | "unavailable";
};

function indexRules(
  flags: readonly BuildRule[],
  level: "package" | "project",
  only?: FlagKind,
) {
  const states = new Map<
    string,
    { state: BuildRule["state"]; source: FlagSource }
  >();
  let buildScopes = 0;
  for (const { kind, repository, arch, state } of flags) {
    if (only !== undefined && kind !== only) continue;
    const key = scopeKey(kind, repository, arch);
    if (kind === "build" && !states.has(key)) buildScopes++;
    // The scheduler gives disable precedence for rules with identical scope.
    if (states.get(key)?.state !== "disable") {
      states.set(key, {
        state,
        source: { level, repository: repository ?? null, arch: arch ?? null },
      });
    }
  }
  const at = (
    kind: FlagKind,
    repository?: string | null,
    arch?: string | null,
  ) => states.get(scopeKey(kind, repository, arch));
  const wider = (
    kind: FlagKind,
    repository: string | null,
    arch: string | null,
  ) =>
    (repository !== null && arch !== null
      ? (at(kind, repository) ?? at(kind, null, arch))
      : undefined) ??
    (repository !== null || arch !== null ? at(kind) : undefined);
  return { at, wider, buildScopes, atKey: (key: string) => states.get(key) };
}

const defaultSource: FlagSource = { level: "default" };

function targetBaseline(targets: readonly Schema["ProjectFlagTarget"][]) {
  const baseline = new Map<string, Schema["ProjectFlagTarget"]>();
  for (const target of targets) {
    baseline.set(JSON.stringify([target.repository, target.arch]), target);
  }
  return baseline;
}

function baselineValue(flag?: Schema["InheritedFlag"]) {
  const source: PackageFlagSource =
    flag?.source === "project"
      ? {
          level: flag.source,
          repository: flag.repository,
          arch: flag.arch,
        }
      : { level: flag?.source ?? "unavailable" };
  return { state: flag?.state ?? null, source };
}

export function checkCells(
  flags: readonly BuildRule[],
  level: "project" | "package",
  columns: readonly Target[],
  inheritedTargets: readonly Schema["ProjectFlagTarget"][],
) {
  const rules = indexRules(flags, level, "check");
  const baseline =
    level === "package" ? targetBaseline(inheritedTargets) : undefined;
  const scopes = new Map<string, Target[]>();
  for (const target of columns) {
    const { repository, arch } = target;
    for (const key of [
      scopeKey("check", repository, arch),
      scopeKey("check", repository),
      scopeKey("check", null, arch),
      scopeKey("check"),
    ]) {
      const list = scopes.get(key);
      if (list) list.push(target);
      else scopes.set(key, [target]);
    }
  }
  return ({ repository, arch }: Scope) => {
    const key = scopeKey("check", repository, arch);
    const direct = rules.at("check", repository, arch);
    const matched = scopes.get(key) ?? [];
    function resolve(target: Target, omit?: string) {
      const { repository, arch } = target;
      const at = (repo?: string | null, architecture?: string | null) => {
        const key = scopeKey("check", repo, architecture);
        return key === omit ? undefined : rules.atKey(key);
      };
      return (
        at(repository, arch) ??
        at(repository) ??
        at(null, arch) ??
        at() ??
        (level === "project"
          ? { state: "enable" as const, source: defaultSource }
          : baselineValue(
              baseline?.get(JSON.stringify([repository, arch]))?.check,
            ))
      );
    }
    function summarize(omit?: string) {
      const first = matched[0];
      if (!first) return null;
      const { state, source } = resolve(first, omit);
      let stateVaries = false;
      let sourceVaries = false;
      for (const target of matched) {
        if (target === first) continue;
        const value = resolve(target, omit);
        stateVaries ||= value.state !== state;
        sourceVaries ||=
          value.source.level !== source.level ||
          value.source.repository !== source.repository ||
          value.source.arch !== source.arch;
        if (stateVaries && sourceVaries) break;
      }
      return {
        state: stateVaries ? ("varies" as const) : state,
        source: sourceVaries ? ("varies" as const) : source,
      };
    }
    const effective = summarize();
    return {
      direct: direct?.state ?? ("inherit" as const),
      directSource: direct?.source,
      effective,
      afterRemoval: direct ? summarize(key) : effective,
    };
  };
}

export function flagCells(settings: {
  flags: readonly BuildRule[];
  maintenanceRelease: boolean;
}) {
  const current = indexRules(settings.flags, "project");
  return (kind: FlagKind, repository: string | null, arch: string | null) => {
    const direct = current.at(kind, repository, arch);
    const inherited = current.wider(kind, repository, arch);
    // "Inherit" previews the fallback after discarding this cell's rule.
    const defaultDisabled =
      kind === "debuginfo" ||
      (kind === "build" &&
        settings.maintenanceRelease &&
        current.buildScopes === (direct ? 1 : 0));
    const fallback =
      inherited?.state ?? (defaultDisabled ? "disable" : "enable");
    return {
      direct: direct?.state ?? ("inherit" as const),
      inherited: fallback,
      effective: direct?.state ?? fallback,
      source: direct?.source ?? inherited?.source ?? defaultSource,
    };
  };
}

export function packageFlagCells(
  flags: readonly BuildRule[],
  targets: readonly Schema["ProjectFlagTarget"][],
) {
  const current = indexRules(flags, "package");
  const baseline = targetBaseline(targets);
  return (kind: FlagKind, repository: string | null, arch: string | null) => {
    const direct = current.at(kind, repository, arch);
    const wider = current.wider(kind, repository, arch);
    // Only declared targets have a project baseline; wide scopes may span
    // multiple targets with different inheritance.
    const project =
      !wider && repository !== null && arch !== null
        ? baseline.get(JSON.stringify([repository, arch]))?.[kind]
        : undefined;
    const fallback = wider ?? baselineValue(project);
    const { state: inherited, source: inheritedSource } = fallback;
    return {
      direct: direct?.state ?? ("inherit" as const),
      inherited,
      effective: direct?.state ?? inherited,
      source: direct?.source ?? inheritedSource,
      inheritedSource,
    };
  };
}

export function setFlagCell(
  settings: ProjectFlags,
  kind: FlagKind,
  repository: string,
  arch: string,
  choice: FlagChoice,
): ProjectFlags {
  return setFlagRule(settings, kind, repository, arch, choice);
}

export function setFlagRule(
  settings: ProjectFlags,
  kind: FlagKind,
  repository: string | null,
  arch: string | null,
  choice: FlagChoice,
  isPackage?: boolean,
): ProjectFlags;
export function setFlagRule(
  settings: PackageFlags,
  kind: FlagKind,
  repository: string | null,
  arch: string | null,
  choice: FlagChoice,
  isPackage?: boolean,
): PackageFlags;
export function setFlagRule(
  settings: FlagSettings,
  kind: FlagKind,
  repository: string | null,
  arch: string | null,
  choice: FlagChoice,
  isPackage = false,
): PackageFlags {
  const { flags, maintenanceRelease, targets } = settings;
  const atTarget = (rule: BuildRule) =>
    rule.kind === kind &&
    (rule.repository ?? null) === repository &&
    (rule.arch ?? null) === arch;
  const index = flags.findIndex(atTarget);
  const replacement: BuildRule | undefined =
    choice === "inherit"
      ? undefined
      : { kind, repository, arch, state: choice };
  if (index === -1 && !replacement) return settings;
  const duplicates = index !== -1 && index !== flags.findLastIndex(atTarget);
  if (!duplicates && replacement && flags[index]?.state === choice)
    return settings;

  let next: BuildRule[];
  if (duplicates) {
    next = [];
    for (const [i, rule] of flags.entries()) {
      if (!atTarget(rule)) next.push(rule);
      else if (i === index && replacement) next.push(replacement);
    }
  } else if (replacement) {
    next =
      index === -1 ? [...flags, replacement] : flags.with(index, replacement);
  } else {
    next = flags.toSpliced(index, 1);
  }

  if (
    !isPackage &&
    maintenanceRelease &&
    kind === "build" &&
    repository !== null &&
    arch !== null &&
    targets &&
    targets.length > 1
  ) {
    if (
      index === -1 &&
      !flags.some((rule: BuildRule) => rule.kind === "build")
    ) {
      // Introducing the first rule must not enable every unmatched target.
      next.push({ kind, state: "disable" });
    } else if (!replacement && !next.some((rule) => rule.kind === "build")) {
      // Keep the edited target's no-rules fallback, but keep building on the
      // other targets that inherited enabled while this rule existed.
      next.push({ kind, state: "disable" });
      for (const target of targets) {
        if (target.repository !== repository || target.arch !== arch)
          next.push({ kind, ...target, state: "enable" });
      }
    }
  }
  return { ...settings, flags: next };
}
