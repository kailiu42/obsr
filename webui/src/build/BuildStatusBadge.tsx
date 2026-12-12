import { Link } from "@tanstack/react-router";
import type { Schema } from "../api/client";
import { getBuildStatus } from "./status";

interface BadgeProps {
  code: string;
  count?: number;
}

export function BuildStatusBadge({ code, count }: BadgeProps) {
  const { tone } = getBuildStatus(code);
  return (
    <span className={`build-state build-state-${tone}`}>
      {count !== undefined && `${count} `}
      {code}
    </span>
  );
}

interface BuildLogProps {
  project: string;
  row: Schema["ResultRow"] | undefined;
  target: Schema["TargetEvent"];
  column: number;
}

export function BuildLogBadge({ project, row, target, column }: BuildLogProps) {
  const code = row?.codes[column];
  if (!row || code === null || code === undefined) return <>No result</>;
  const { repository, arch } = target;
  const details = row.details[column];
  return (
    <Link
      className="build-result-link"
      to="/package/live_build_log/$project/$package/$repository/$arch"
      params={{ project, package: row.package, repository, arch }}
      aria-label={`${code}: ${row.package} ${repository} ${arch} build log`}
      aria-description={details || getBuildStatus(code).description}
    >
      <BuildStatusBadge code={code} />
    </Link>
  );
}
