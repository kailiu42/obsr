// Match obsr-api's build/access.rs: generated names contain a literal colon.
export function sourcePackageName(buildName: string): string {
  const separator = buildName.indexOf(":");
  if (separator === -1) return buildName;
  const base = buildName.slice(0, separator);
  return base === "_product" || base === "_patchinfo" ? buildName : base;
}
