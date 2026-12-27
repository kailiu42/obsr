const markers = /(?:\r?\n|,\s*(?=(?:nothing provides|have choice for)\b))/i;

export const diagnosticGroups = [
  "Missing dependencies",
  "Provider choices",
  "Conflicts",
  "Other diagnostics",
] as const;

export function groupDiagnostics(details: string) {
  const groups = diagnosticGroups.map((): string[] => []);
  for (const fragment of details.split(markers)) {
    const item = fragment.trim();
    if (!item) continue;
    const group = /^nothing provides\b/i.test(item)
      ? 0
      : /^have choice for\b/i.test(item)
        ? 1
        : /\bconflicts with\b/i.test(item)
          ? 2
          : 3;
    groups[group]!.push(item);
  }
  return groups;
}
