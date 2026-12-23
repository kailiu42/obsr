export const kirkstoneAdvisory =
  "The Yocto Project no longer maintains kirkstone.";

// This advisory recognizes only a literal release in a block mapping. The
// server validates YAML; the UI does not interpret aliases, tags or flow maps.
export function isKirkstone(content: string) {
  let rootIndent: number | undefined;
  for (const [raw] of content.matchAll(/^(?:\uFEFF)? *\S[^\r\n]*/gmu)) {
    const line = raw.trimStart();
    if (
      line.startsWith("#") ||
      line.startsWith("%") ||
      /^---(?:\s|$)/u.test(line)
    )
      continue;
    if (/^\.\.\.(?:\s|$)/u.test(line)) break;
    const indent = raw.length - line.length - Number(raw.startsWith("\uFEFF"));
    rootIndent ??= indent;
    if (
      indent === rootIndent &&
      /^(?:release|'release'|"release")[ \t]*:[ \t]+(?:kirkstone|'kirkstone'|"kirkstone")(?:[ \t]+#.*)?[ \t]*$/u.test(
        line,
      )
    )
      return true;
  }
  return false;
}
