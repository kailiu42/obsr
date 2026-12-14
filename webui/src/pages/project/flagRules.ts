import type { Schema } from "../../api/client";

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

export function flagCells(rules: BuildRule[]) {
  const states = new Map<string, BuildRule["state"]>();
  for (const { kind, repository, arch, state } of rules) {
    states.set(scopeKey(kind, repository, arch), state);
  }
  return (kind: FlagKind, repository: string, arch: string) => ({
    direct: states.get(scopeKey(kind, repository, arch)) ?? "inherit",
    // Like the build service, prefer a repository-only rule to an
    // architecture-only rule, then consult the project-wide rule or default.
    inherited:
      states.get(scopeKey(kind, repository)) ??
      states.get(scopeKey(kind, null, arch)) ??
      states.get(scopeKey(kind)) ??
      (kind === "debuginfo" ? "disable" : "enable"),
  });
}

export function setFlagCell(
  flags: BuildRule[],
  kind: FlagKind,
  repository: string,
  arch: string,
  choice: FlagChoice,
): BuildRule[] {
  const index = flags.findIndex(
    (rule) =>
      rule.kind === kind &&
      rule.repository === repository &&
      rule.arch === arch,
  );
  if (choice === "inherit")
    return index === -1 ? flags : flags.toSpliced(index, 1);
  if (index !== -1 && flags[index]?.state === choice) return flags;
  const rule = { kind, repository, arch, state: choice };
  return index === -1 ? [...flags, rule] : flags.toSpliced(index, 1, rule);
}
