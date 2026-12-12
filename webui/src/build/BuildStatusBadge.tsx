import { Link } from "@tanstack/react-router";
import type { Schema } from "../api/draft";
import { buildStatuses } from "./status";

interface BadgeProps {
  code: Schema["BuildCode"];
  count?: number;
  details?: string;
}

export function BuildStatusBadge({ code, count, details }: BadgeProps) {
  const { tone } = buildStatuses[code];
  return (
    <span className={`build-state build-state-${tone}`}>
      {count !== undefined && `${count} `}
      {code}
      {details && <span className="visually-hidden">: {details}</span>}
    </span>
  );
}

interface BuildLogProps {
  project: string;
  row: Schema["Results"]["rows"][number] | undefined;
  target: Schema["Results"]["targets"][number];
  column: number;
}

export function BuildLogBadge({ project, row, target, column }: BuildLogProps) {
  const code = row?.codes[column];
  if (!row || !code) return <>No result</>;
  const { repository, arch } = target;
  const details = row.details?.[column];
  return (
    <Link
      className="build-result-link"
      to="/package/live_build_log/$project/$package/$repository/$arch"
      params={{ project, package: row.package, repository, arch }}
      aria-label={`${code}: ${row.package} ${repository} ${arch} build log`}
      aria-description={details || buildStatuses[code].description}
    >
      <BuildStatusBadge code={code} />
    </Link>
  );
}
