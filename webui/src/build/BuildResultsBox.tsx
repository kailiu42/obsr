import { Link } from "@tanstack/react-router";
import type { ComponentProps, ReactNode } from "react";
import type { Schema } from "../api/client";
import { Pagination } from "../components/Pagination";
import { Badge } from "../components/ui/badge";
import { pageSizes } from "../pagination/pageSizePreference";
import { useClientPagination } from "../pagination/usePagination";
import { BuildControls } from "./BuildControls";
import { BuildLogBadge, BuildTargetBadge } from "./BuildStatusBadge";
import {
  BuildStatusDetailsScope,
  targetDetailsKey,
} from "./BuildStatusDetails";
import { InlineBuildDetails } from "./InlineBuildDetails";
import { ResultsHeading } from "./ResultsHeading";
import { buildCodes, getBuildStatus, isBuildCode } from "./status";
import {
  type useProjectResultsStream,
  useResultsStream,
} from "./useResultsStream";

const summaryPriority: readonly (typeof buildCodes)[number][] = [
  "succeeded",
  "building",
  "scheduled",
  "failed",
  "unresolvable",
  "broken",
  "blocked",
  "disabled",
  "excluded",
];
const summaryCodes = [
  ...summaryPriority,
  ...buildCodes.filter((code) => !summaryPriority.includes(code)),
];

function TargetSummary({
  project,
  repository,
  arch,
  counts,
}: {
  project: string;
  repository: string;
  arch: string;
  counts: Schema["TargetSummary"]["counts"];
}) {
  const links = [];
  const codes = [
    ...summaryCodes,
    ...Object.keys(counts)
      .filter((code) => !isBuildCode(code))
      .sort(),
  ];
  for (const code of codes) {
    const count = counts[code] ?? 0;
    if (count <= 0) continue;
    const { tone, description } = getBuildStatus(code);
    const label = isBuildCode(code)
      ? code.charAt(0).toUpperCase() + code.slice(1)
      : code;
    links.push(
      <Link
        key={code}
        className="build-status-link build-summary-row"
        to="/project/monitor/$project"
        params={{ project }}
        search={{ repository, arch, status: code }}
        aria-label={`${label}: ${count}, ${repository} / ${arch}`}
        aria-description={description}
      >
        <Badge
          variant="outline"
          className="build-summary-label build-status-tone"
          data-tone={tone}
        >
          {label}
        </Badge>{" "}
        <span className="build-summary-count">{count}</span>
      </Link>,
    );
  }
  return links.length ? (
    <div className="build-summary-rows">{links}</div>
  ) : (
    <span className="core-muted">No results</span>
  );
}

function wrapTargetDetails(content: ReactNode, open: boolean) {
  return (
    <dd className="build-target-details" aria-hidden={!open || undefined}>
      {content}
    </dd>
  );
}

function ResultsPanel({
  project,
  pkg,
  stream,
  targets,
  renderTarget,
}: {
  project: string;
  pkg?: string;
  stream: ComponentProps<typeof ResultsHeading>["results"];
  targets: readonly Schema["TargetEvent"][] | undefined;
  renderTarget: (
    target: Schema["TargetEvent"],
    column: number,
    rowKey: string,
  ) => ReactNode;
}) {
  const { items, page, pageSize, pagination } = useClientPagination(
    targets ?? [],
    JSON.stringify([project, pkg]),
  );
  const offset = (page - 1) * pageSize;
  return (
    <section className="core-build-results">
      <ResultsHeading title="Build Results" results={stream} />
      {targets && (
        <div className="build-targets">
          {targets.length === 0 ? (
            <p className="core-muted">No build targets configured.</p>
          ) : (
            <dl>
              {items.map((target, index) => {
                const rowKey = targetDetailsKey(target);
                return (
                  <div className="build-target" key={rowKey}>
                    <dt>
                      {target.repository} / {target.arch}
                      <span className="build-target-state">
                        <BuildTargetBadge
                          project={project}
                          pkg={pkg}
                          target={target}
                        />
                      </span>
                    </dt>
                    <dd>{renderTarget(target, offset + index, rowKey)}</dd>
                    <InlineBuildDetails
                      rowKey={rowKey}
                      wrap={wrapTargetDetails}
                    />
                  </div>
                );
              })}
            </dl>
          )}
          {targets.length > pageSizes[0] && (
            <Pagination {...pagination} label="Build targets" />
          )}
        </div>
      )}
    </section>
  );
}

export function ProjectBuildResults({
  project,
  stream,
}: {
  project: string;
  stream: ReturnType<typeof useProjectResultsStream>;
}) {
  const { data } = stream;
  return (
    <ResultsPanel
      project={project}
      stream={stream}
      targets={data?.targets}
      renderTarget={({ repository, arch }, column) => (
        <TargetSummary
          project={project}
          repository={repository}
          arch={arch}
          counts={data!.targetCounts[column]!}
        />
      )}
    />
  );
}

export function BuildResultsBox({
  project,
  pkg,
  canWrite,
}: {
  project: string;
  pkg: string;
  canWrite: boolean;
}) {
  const stream = useResultsStream(project, pkg);
  const { data: results } = stream;
  const rows = "rows" in results ? results.rows : undefined;
  const index = "rowIndex" in results ? results.rowIndex.get(pkg) : undefined;
  const row = index === undefined ? undefined : rows?.[index];
  return (
    <BuildStatusDetailsScope
      key={JSON.stringify([project, pkg])}
      project={project}
      targets={results.targets}
      rows={rows}
    >
      <ResultsPanel
        project={project}
        pkg={pkg}
        stream={stream}
        targets={results.targets}
        renderTarget={(target, column, rowKey) => (
          <>
            <BuildLogBadge
              project={project}
              row={row}
              target={target}
              column={column}
              rowKey={rowKey}
            />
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
              search={{ repository: target.repository, arch: target.arch }}
              aria-label={`Resources: ${target.repository} ${target.arch}`}
            >
              Resources
            </Link>
            <Link
              className="body-link"
              to="/package/build_history/$project/$package"
              params={{ project, package: pkg }}
              search={{
                repository: target.repository,
                arch: target.arch,
                mode: "jobs",
              }}
              aria-label={`Build history: ${target.repository} ${target.arch}`}
            >
              History
            </Link>
            <BuildControls
              project={project}
              packageName={pkg}
              target={{ repository: target.repository, arch: target.arch }}
              canWrite={canWrite}
              running={row?.codes[column] === "building"}
              wipe
            />
          </>
        )}
      />
    </BuildStatusDetailsScope>
  );
}
