import type { Schema } from "../../api/client";
import type { PackageFlags, ProjectFlags } from "../../api/queries/assignments";

type BuildRule = Schema["BuildRule"];
type FlagKind = BuildRule["kind"];
export type FlagChoice = BuildRule["state"] | "inherit";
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

function indexRules({ flags }: PackageFlags, level: "package" | "project") {
  const states = new Map<
    string,
    { state: BuildRule["state"]; source: FlagSource }
  >();
  let buildScopes = 0;
  for (const { kind, repository, arch, state } of flags) {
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
  return { at, wider, buildScopes };
}

const defaultSource: FlagSource = { level: "default" };

export function flagCells(
  settings: FlagSettings,
  projectFallback?: ProjectFlags,
) {
  const current = indexRules(settings, projectFallback ? "package" : "project");
  const project = projectFallback
    ? indexRules(projectFallback, "project")
    : current;
  const maintenanceRelease = (projectFallback ?? settings).maintenanceRelease;
  return (kind: FlagKind, repository: string | null, arch: string | null) => {
    const direct = current.at(kind, repository, arch);
    const inherited =
      current.wider(kind, repository, arch) ??
      (projectFallback
        ? (project.at(kind, repository, arch) ??
          project.wider(kind, repository, arch))
        : undefined);
    // "Inherit" previews the fallback after discarding this cell's rule.
    const defaultDisabled =
      kind === "debuginfo" ||
      (kind === "build" &&
        maintenanceRelease &&
        project.buildScopes === (!projectFallback && direct ? 1 : 0));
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
