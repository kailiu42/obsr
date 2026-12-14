import type { Schema } from "../../api/client";
import type { ProjectFlags } from "../../api/queries/assignments";

type BuildRule = Schema["BuildRule"];
type FlagKind = BuildRule["kind"];
export type FlagChoice = BuildRule["state"] | "inherit";

function scopeKey(
  kind: FlagKind,
  repository?: string | null,
  arch?: string | null,
) {
  return JSON.stringify([kind, repository ?? null, arch ?? null]);
}

export function flagCells({ flags, maintenanceRelease }: ProjectFlags) {
  const states = new Map<string, BuildRule["state"]>();
  let buildScopes = 0;
  for (const { kind, repository, arch, state } of flags) {
    const key = scopeKey(kind, repository, arch);
    if (kind === "build" && !states.has(key)) buildScopes++;
    // The scheduler gives disable precedence for rules with identical scope.
    if (states.get(key) !== "disable") states.set(key, state);
  }
  return (kind: FlagKind, repository: string, arch: string) => {
    const direct = states.get(scopeKey(kind, repository, arch)) ?? "inherit";
    // "Inherit" previews the fallback after discarding this cell's rule.
    const defaultDisabled =
      kind === "debuginfo" ||
      (kind === "build" &&
        maintenanceRelease &&
        buildScopes === (direct === "inherit" ? 0 : 1));
    return {
      direct,
      // A repository rule outranks an architecture rule, then the project rule.
      inherited:
        states.get(scopeKey(kind, repository)) ??
        states.get(scopeKey(kind, null, arch)) ??
        states.get(scopeKey(kind)) ??
        (defaultDisabled ? "disable" : "enable"),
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
  const { flags, maintenanceRelease, targets } = settings;
  const atTarget = (rule: BuildRule) =>
    rule.kind === kind && rule.repository === repository && rule.arch === arch;
  const index = flags.findIndex(atTarget);
  const replacement =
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

  if (maintenanceRelease && kind === "build" && targets.length > 1) {
    if (index === -1 && !flags.some((rule) => rule.kind === "build")) {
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
