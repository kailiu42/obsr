import { Link } from "@tanstack/react-router";
import { memo } from "react";
import type { Schema } from "../../api/client";
import {
  BuildLogBadge,
  BuildStatusBadge,
  BuildStatusTrigger,
} from "../../build/BuildStatusBadge";
import { packageDetailsKey } from "../../build/BuildStatusDetails";
import { buildDiagnostic } from "../../build/status";

const priority = new Map(
  [
    "failed",
    "broken",
    "unresolvable",
    "dispatching",
    "signing",
    "finished",
    "scheduled",
    "blocked",
    undefined, // Unlisted codes rank here.
    "succeeded",
    "disabled",
    "excluded",
  ].map((code, rank) => [code, rank] as const),
);
const unlistedRank = priority.get(undefined)!;

function summarize(codes: Schema["ResultRow"]["codes"]) {
  let worst: string | undefined;
  let rank = Infinity;
  let count = 0;
  for (const code of codes) {
    if (!code || code === "building") continue;
    if (code === worst) {
      count++;
      continue;
    }
    const candidateRank = priority.get(code) ?? unlistedRank;
    if (
      candidateRank < rank ||
      (candidateRank === rank && worst !== undefined && code < worst)
    ) {
      worst = code;
      rank = candidateRank;
      count = 1;
    }
  }
  return { worst, count };
}

export const PackageBuildStatus = memo(function PackageBuildStatus({
  project,
  row,
  targets,
}: {
  project: string;
  row: Schema["ResultRow"] | undefined;
  targets: readonly Schema["TargetEvent"][];
}) {
  if (targets.length === 1)
    return (
      <BuildLogBadge
        project={project}
        row={row}
        target={targets[0]!}
        column={0}
      />
    );
  if (!row) return <span className="core-muted">No result</span>;
  const { worst, count } = summarize(row.codes);
  const building = [];
  const diagnostics = [];
  for (const [column, target] of targets.entries()) {
    const { repository, arch } = target;
    const code = row.codes[column];
    if (code === "building") {
      building.push(
        <BuildLogBadge
          key={JSON.stringify([repository, arch])}
          project={project}
          row={row}
          target={target}
          column={column}
          showTarget
        />,
      );
    } else {
      const details = buildDiagnostic(code, row.details[column]);
      if (details) diagnostics.push(`${repository} / ${arch}: ${details}`);
    }
  }
  return (
    <>
      {worst ? (
        <>
          {diagnostics.length ? (
            <BuildStatusTrigger
              code={worst}
              count={count}
              details={diagnostics.join("\n")}
              label={`${count} ${worst} / ${targets.length}: ${row.package} build status details`}
              rowKey={packageDetailsKey(row.package)}
              selection={{ package: row.package }}
            />
          ) : (
            <BuildStatusBadge code={worst} count={count} />
          )}
          <span className="core-muted"> / {targets.length}</span>
        </>
      ) : building.length === 0 ? (
        <span className="core-muted">No result</span>
      ) : null}{" "}
      {building.length > 0 && (
        <span className="build-inline-log-links">{building}</span>
      )}{" "}
      <Link
        className="body-link"
        to="/project/monitor/$project"
        params={{ project }}
        search={{ package: row.package }}
        aria-label={`Monitor: ${row.package} build results`}
      >
        Monitor
      </Link>
    </>
  );
});
