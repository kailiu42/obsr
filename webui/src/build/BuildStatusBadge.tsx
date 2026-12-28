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
  packageDetailsKey,
  targetDetailsKey,
  type StatusSelection,
  useBuildDetailsTrigger,
} from "./BuildStatusDetails";
import { buildDiagnostic, getBuildStatus } from "./status";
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
  rowKey?: string;
  showTarget?: boolean;
}

export function BuildStatusTrigger({
  code,
  count,
  details,
  label,
  selection,
  rowKey,
}: BadgeProps & {
  details: string;
  label: string;
  selection: StatusSelection;
  rowKey: string;
}) {
  const { expanded, controls, toggle, close } = useBuildDetailsTrigger(
    rowKey,
    selection,
  );
  const tooltipId = useId();
  const [previewOpen, setPreviewOpen] = useState(false);
  const text = details.trim();
  const excerpt = text.split(/\r?\n/, 3).join("\n").slice(0, 240);
  return (
    <Tooltip open={previewOpen} onOpenChange={setPreviewOpen}>
      <TooltipTrigger
        type="button"
        className="build-status-trigger"
        aria-label={label}
        aria-describedby={previewOpen ? tooltipId : undefined}
        aria-expanded={expanded}
        aria-controls={controls}
        onClick={(event) => {
          setPreviewOpen(false);
          toggle(event.currentTarget);
        }}
        onKeyDown={(event) => {
          if (expanded && event.key === "Escape") {
            event.stopPropagation();
            close();
          }
        }}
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
  project,
  pkg,
  target,
}: {
  project: string;
  pkg?: string;
  target: Schema["TargetEvent"];
}) {
  const { details, state, repository, arch } = target;
  if (state === "building" && pkg !== undefined) {
    return (
      <Link
        className="build-status-link"
        to="/package/live_build_log/$project/$package/$repository/$arch"
        params={{ project, package: pkg, repository, arch }}
        aria-label={`building: ${repository} ${arch} target — ${pkg} build log`}
      >
        <BuildStatusBadge code={state} />
      </Link>
    );
  }
  const diagnostic = buildDiagnostic(state, details);
  return diagnostic ? (
    <BuildStatusTrigger
      code={state}
      details={diagnostic}
      label={`${state}: ${repository} ${arch} target status details`}
      rowKey={targetDetailsKey(target)}
      selection={{ repository, arch }}
    />
  ) : (
    <BuildStatusBadge code={state} />
  );
}

export function BuildLogBadge({
  project,
  row,
  target,
  column,
  rowKey,
  showTarget,
}: BuildLogProps) {
  const code = row?.codes[column];
  if (!row || code === null || code === undefined)
    return <span className="core-muted">No result</span>;
  const { repository, arch } = target;
  const details = buildDiagnostic(code, row.details[column]);
  if (details) {
    return (
      <BuildStatusTrigger
        code={code}
        details={details}
        label={`${code}: ${row.package} ${repository} ${arch} build status details`}
        rowKey={rowKey ?? packageDetailsKey(row.package)}
        selection={{ package: row.package, repository, arch }}
      />
    );
  }
  const targetLabel = `${repository} / ${arch}`;
  return (
    <Link
      className="build-status-link"
      to="/package/live_build_log/$project/$package/$repository/$arch"
      params={{ project, package: row.package, repository, arch }}
      aria-label={
        showTarget
          ? `${code} ${targetLabel}: ${row.package} build log`
          : `${code}: ${row.package} ${repository} ${arch} build log`
      }
      aria-description={getBuildStatus(code).description}
    >
      <BuildStatusBadge code={code} />
      {showTarget && ` ${targetLabel}`}
    </Link>
  );
}
