import { Link } from "@tanstack/react-router";
import type { Schema } from "../api/client";
import { Badge } from "../components/ui/badge";
import { getBuildStatus } from "./status";
import "./build-workflow.css";

interface BadgeProps {
  code: string;
  count?: number;
}

export function BuildStatusBadge({ code, count }: BadgeProps) {
  const { tone } = getBuildStatus(code);
  return (
    <Badge
      className="build-status-chip build-status-tone"
      data-code={code}
      data-tone={tone}
    >
      {count === undefined ? code : `${count} ${code}`}
    </Badge>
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
  if (!row || code === null || code === undefined)
    return <span className="core-muted">No result</span>;
  const { repository, arch } = target;
  const details = row.details[column];
  return (
    <Link
      className="core-link build-status-link"
      to="/package/live_build_log/$project/$package/$repository/$arch"
      params={{ project, package: row.package, repository, arch }}
      aria-label={`${code}: ${row.package} ${repository} ${arch} build log`}
      aria-description={details || getBuildStatus(code).description}
    >
      <BuildStatusBadge code={code} />
    </Link>
  );
}
