import { Link } from "@tanstack/react-router";
import { useId, useState } from "react";
import type { Schema } from "../api/client";
import { Badge } from "../components/ui/badge";
import {
  Tooltip,
  TooltipContent,
  TooltipTrigger,
} from "../components/ui/tooltip";
import {
  type StatusSelection,
  useOpenBuildDetails,
} from "./BuildStatusDetails";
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

export function BuildStatusTrigger({
  code,
  count,
  details,
  label,
  selection,
}: BadgeProps & {
  details: string;
  label: string;
  selection: StatusSelection;
}) {
  const open = useOpenBuildDetails();
  const tooltipId = useId();
  const [previewOpen, setPreviewOpen] = useState(false);
  if (!open)
    throw new Error("Build status trigger must be inside its details scope");
  const text = details.trim();
  const excerpt = text.split(/\r?\n/, 3).join("\n").slice(0, 240);
  return (
    <Tooltip open={previewOpen} onOpenChange={setPreviewOpen}>
      <TooltipTrigger
        type="button"
        className="build-status-trigger"
        aria-label={label}
        aria-describedby={previewOpen ? tooltipId : undefined}
        onClick={(event) => open(selection, event.currentTarget)}
      >
        <BuildStatusBadge code={code} count={count} />
      </TooltipTrigger>
      <TooltipContent id={tooltipId} role="tooltip">
        <span className="build-status-preview">
          <span>
            {excerpt}
            {excerpt.length < text.length && "…"}
          </span>
          <span>Open for full details</span>
        </span>
      </TooltipContent>
    </Tooltip>
  );
}

export function BuildTargetBadge({
  target,
}: {
  project: string;
  target: Schema["TargetEvent"];
}) {
  const { details, state, repository, arch } = target;
  return details?.trim() ? (
    <BuildStatusTrigger
      code={state}
      details={details}
      label={`${state}: ${repository} ${arch} target status details`}
      selection={{ repository, arch }}
    />
  ) : (
    <BuildStatusBadge code={state} />
  );
}

export function BuildLogBadge({ project, row, target, column }: BuildLogProps) {
  const code = row?.codes[column];
  if (!row || code === null || code === undefined)
    return <span className="core-muted">No result</span>;
  const { repository, arch } = target;
  const details = row.details[column];
  if (details?.trim()) {
    return (
      <BuildStatusTrigger
        code={code}
        details={details}
        label={`${code}: ${row.package} ${repository} ${arch} build status details`}
        selection={{ package: row.package, repository, arch }}
      />
    );
  }
  return (
    <Link
      className="build-status-link"
      to="/package/live_build_log/$project/$package/$repository/$arch"
      params={{ project, package: row.package, repository, arch }}
      aria-label={`${code}: ${row.package} ${repository} ${arch} build log`}
      aria-description={getBuildStatus(code).description}
    >
      <BuildStatusBadge code={code} />
    </Link>
  );
}
