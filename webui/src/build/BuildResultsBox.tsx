import { Link } from "@tanstack/react-router";
import type { Schema } from "../api/draft";
import { BuildLogBadge, BuildStatusBadge } from "./BuildStatusBadge";
import { buildCodes, buildStatuses } from "./status";
import { useResultsStream } from "./useResultsStream";

function TargetSummary({
  project,
  target: { repository, arch, counts },
}: {
  project: string;
  target: Schema["Results"]["targets"][number];
}) {
  const codes = buildCodes.filter((code) => counts?.[code]);
  if (!codes.length) return <>No results</>;
  return codes.map((code) => (
    <Link
      key={code}
      className="build-result-link"
      to="/project/monitor/$project"
      params={{ project }}
      search={{ repository, arch, status: code }}
      aria-label={`${counts?.[code]} ${code}: ${repository} ${arch}`}
      aria-description={buildStatuses[code].description}
    >
      <BuildStatusBadge code={code} count={counts?.[code]} />
    </Link>
  ));
}

export function BuildResultsBox({
  project,
  pkg,
}: {
  project: string;
  pkg?: string;
}) {
  const { targets, rows } = useResultsStream(project, pkg);
  return (
    <section className="build-results">
      <h2>Build Results</h2>
      {targets.length === 0 ? (
        <p>No build targets configured.</p>
      ) : (
        <dl>
          {targets.map((target, column) => (
            <div
              className="build-result-row"
              key={`${target.repository}/${target.arch}`}
            >
              <dt>
                {target.repository} / {target.arch}
                <span className="repository-state">{target.state}</span>
              </dt>
              <dd>
                {pkg ? (
                  <BuildLogBadge
                    project={project}
                    row={rows[0]}
                    target={target}
                    column={column}
                  />
                ) : (
                  <TargetSummary project={project} target={target} />
                )}
              </dd>
            </div>
          ))}
        </dl>
      )}
    </section>
  );
}
