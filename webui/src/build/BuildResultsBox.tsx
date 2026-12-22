import { Link } from "@tanstack/react-router";
import type { Schema } from "../api/client";
import { Card } from "../components/ui/card";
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
        className="build-status-link"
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
  return links.length ? links : <span className="core-muted">No results</span>;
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
    <section className="core-build-results">
      <ResultsHeading title="Build Results" results={stream} />
      <Card className="core-panel build-targets" size="sm">
        {targets.length === 0 ? (
          <p className="core-muted">No build targets configured.</p>
        ) : (
          <dl>
            {targets.map((target, column) => (
              <div
                className="build-target"
                key={`${target.repository}/${target.arch}`}
              >
                <dt>
                  {target.repository} / {target.arch}
                  <span className="build-target-state">
                    <BuildStatusBadge code={target.state} />
                  </span>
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
                    <>
                      <Link
                        className="body-link"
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
                      <Link
                        className="body-link"
                        to="/package/resources/$project/$package"
                        params={{ project, package: pkg }}
                        search={{
                          repository: target.repository,
                          arch: target.arch,
                        }}
                        aria-label={`Resources: ${target.repository} ${target.arch}`}
                      >
                        Resources
                      </Link>
                    </>
                  )}
                </dd>
              </div>
            ))}
          </dl>
        )}
      </Card>
    </section>
  );
}
