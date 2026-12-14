import { Link } from "@tanstack/react-router";
import type { Schema } from "../api/client";
import { BuildLogBadge, BuildStatusBadge } from "./BuildStatusBadge";
import { ResultsHeading } from "./ResultsHeading";
import { buildCodes, getBuildStatus, isBuildCode } from "./status";
import { useResultsStream } from "./useResultsStream";

function TargetSummary({
  project,
  target: { repository, arch, counts },
}: {
  project: string;
  target: Schema["TargetSummary"];
}) {
  const links = [];
  const codes = [
    ...buildCodes,
    ...Object.keys(counts).filter((code) => !isBuildCode(code)),
  ];
  for (const code of codes) {
    const count = counts[code];
    if (!count) continue;
    links.push(
      <Link
        key={code}
        className="build-result-link"
        to="/project/monitor/$project"
        params={{ project }}
        search={{ repository, arch, status: code }}
        aria-label={`${count} ${code}: ${repository} ${arch}`}
        aria-description={getBuildStatus(code).description}
      >
        <BuildStatusBadge code={code} count={count} />
      </Link>,
    );
  }
  return links.length ? links : <>No results</>;
}

export function BuildResultsBox({
  project,
  pkg,
}: {
  project: string;
  pkg?: string;
}) {
  const stream = useResultsStream(project, pkg);
  const { data: results } = stream;
  const row = "rows" in results ? results.rows[0] : undefined;
  const { targets } = results;
  return (
    <section className="build-results">
      <ResultsHeading title="Build Results" results={stream} />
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
                {"counts" in target ? (
                  <TargetSummary project={project} target={target} />
                ) : (
                  <BuildLogBadge
                    project={project}
                    row={row}
                    target={target}
                    column={column}
                  />
                )}
                {pkg !== undefined && (
                  <Link
                    to="/package/binaries/$project/$package/$repository/$arch"
                    params={{
                      project,
                      package: pkg,
                      repository: target.repository,
                      arch: target.arch,
                    }}
                    aria-label={`Binaries: ${target.repository} ${target.arch}`}
                  >
                    Binaries
                  </Link>
                )}
              </dd>
            </div>
          ))}
        </dl>
      )}
    </section>
  );
}
