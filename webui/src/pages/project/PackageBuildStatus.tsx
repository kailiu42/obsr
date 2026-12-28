import { Link } from "@tanstack/react-router";
import { memo } from "react";
import type { Schema } from "../../api/client";
import {
  BuildLogBadge,
  BuildStatusBadge,
  BuildStatusTrigger,
} from "../../build/BuildStatusBadge";
import { packageDetailsKey } from "../../build/BuildStatusDetails";

const priority = new Map(
  [
    "failed",
    "broken",
    "unresolvable",
    "building",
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
    if (!code) continue;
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
  const summary = targets
    .flatMap(({ repository, arch }, column) => {
      const details = row.details[column]?.trim();
      return details ? [`${repository} / ${arch}: ${details}`] : [];
    })
    .join("\n");
  const label = worst ? `${count} ${worst} / ${targets.length}` : "No result";
  return (
    <>
      {worst ? (
        <>
          {summary ? (
            <BuildStatusTrigger
              code={worst}
              count={count}
              details={summary}
              label={`${label}: ${row.package} build status details`}
              rowKey={packageDetailsKey(row.package)}
              selection={{ package: row.package }}
            />
          ) : (
            <BuildStatusBadge code={worst} count={count} />
          )}
          <span className="core-muted"> / {targets.length}</span>
        </>
      ) : (
        <span className="core-muted">{label}</span>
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
