import {
  Link,
  useNavigate,
  useParams,
  useSearch,
} from "@tanstack/react-router";
import { type ComponentProps, useId, useMemo } from "react";
import type { Schema } from "../../api/client";
import { BuildLogBadge, BuildStatusBadge } from "../../build/BuildStatusBadge";
import {
  BuildStatusDetailsScope,
  packageDetailsKey,
  useActiveBuildDetailsRow,
  useActiveBuildDetailsSelection,
  useValidateBuildDetailsRow,
} from "../../build/BuildStatusDetails";
import { InlineBuildDetails } from "../../build/InlineBuildDetails";
import { ResultsHeading } from "../../build/ResultsHeading";
import { sourcePackageName } from "../../build/sourcePackage";
import { buildCodes, buildStatuses } from "../../build/status";
import { useResultsStream } from "../../build/useResultsStream";
import { Pagination } from "../../components/Pagination";
import { VirtualTable } from "../../components/VirtualTable";
import { Button } from "../../components/ui/button";
import { Input } from "../../components/ui/input";
import { useClientPagination } from "../../pagination/usePagination";

const from = "/project/monitor/$project";
type Row = Schema["ResultRow"];
const getPackageKey = (row: Row) => packageDetailsKey(row.package);
const ownsMonitorRow = () => true;

function MonitorMatrix({
  data,
  columns,
  visible,
}: Pick<ComponentProps<typeof VirtualTable<Row>>, "data" | "columns"> & {
  visible: { target: Schema["TargetEvent"] }[];
}) {
  const activeRow = useActiveBuildDetailsRow();
  const selection = useActiveBuildDetailsSelection();
  useValidateBuildDetailsRow(
    (key) =>
      visible.some(
        ({ target }) =>
          target.repository === selection?.repository &&
          target.arch === selection?.arch,
      ) && data.some((row) => getPackageKey(row) === key),
    ownsMonitorRow,
  );

  if (!data.length) return null;
  return (
    <div className="core-panel monitor-matrix">
      <VirtualTable
        label="Build results"
        data={data}
        columns={columns}
        minWidth={`calc(min(20rem, 42cqi) + ${visible.length * 12}rem)`}
        expandable={{
          getKey: getPackageKey,
          expandedKey: activeRow,
          renderDetails: (row, wrap) => (
            <InlineBuildDetails rowKey={getPackageKey(row)} wrap={wrap} />
          ),
        }}
      />
    </div>
  );
}

function Filter({
  label,
  value,
  options,
  onChange,
}: {
  label: string;
  value?: string;
  options: string[];
  onChange: (value: string) => void;
}) {
  const id = useId();
  return (
    <div className="build-filter-field">
      <label htmlFor={id}>{label}</label>
      <select
        id={id}
        value={value ?? ""}
        onChange={(event) => onChange(event.currentTarget.value)}
      >
        <option value="">All</option>
        {value && !options.includes(value) && (
          <option value={value}>{value}</option>
        )}
        {options.map((option) => (
          <option key={option} value={option}>
            {option}
          </option>
        ))}
      </select>
    </div>
  );
}

export function ProjectMonitorPage() {
  const { project } = useParams({ from });
  const { status, repository, arch, package: pkg } = useSearch({ from });
  const navigate = useNavigate({ from });
  const stream = useResultsStream(project, undefined, "matrix");
  const { data: results } = stream;
  if (!("rows" in results)) throw new Error("Expected a build result matrix");
  const { targets, rows } = results;
  const id = useId();

  function filter(
    key: "status" | "repository" | "arch" | "package",
    value: string,
  ) {
    void navigate({
      search: (previous) => ({ ...previous, [key]: value || undefined }),
      replace: true,
      resetScroll: false,
    });
  }

  const visible = useMemo(() => {
    // Keep snapshot indices: filtering columns must not renumber codes or details.
    return targets.flatMap((target, column) =>
      (!repository || repository === target.repository) &&
      (!arch || arch === target.arch)
        ? [{ target, column }]
        : [],
    );
  }, [targets, repository, arch]);
  const columns = useMemo(
    () => [
      {
        header: "Package",
        cell: (row: Row) => (
          <Link
            className="body-link"
            to="/package/show/$project/$package"
            params={{ project, package: sourcePackageName(row.package) }}
          >
            {row.package}
          </Link>
        ),
      },
      ...visible.map(({ target, column }) => ({
        header: `${target.repository} / ${target.arch} (${target.state})`,
        cell: (row: Row) => (
          <span className="monitor-target-cell">
            <BuildLogBadge
              project={project}
              row={row}
              target={target}
              column={column}
            />
            {row.codes[column] != null && (
              <>
                <Link
                  className="body-link"
                  to="/package/binaries/$project/$package/$repository/$arch"
                  params={{
                    project,
                    package: row.package,
                    repository: target.repository,
                    arch: target.arch,
                  }}
                  aria-label={`Binaries: ${row.package} ${target.repository} ${target.arch}`}
                >
                  Binaries
                </Link>
                <Link
                  className="body-link"
                  to="/package/resources/$project/$package"
                  params={{ project, package: row.package }}
                  search={{ repository: target.repository, arch: target.arch }}
                  aria-label={`Resources: ${row.package} ${target.repository} ${target.arch}`}
                >
                  Resources
                </Link>
              </>
            )}
          </span>
        ),
      })),
    ],
    [project, visible],
  );
  const filtered = useMemo(() => {
    if (!visible.length) return [];
    const name = pkg?.trim().toLowerCase();
    if (!name && !status) return rows;
    return rows.filter(
      (row) =>
        (!name || row.package.toLowerCase().includes(name)) &&
        (!status || visible.some(({ column }) => row.codes[column] === status)),
    );
  }, [rows, visible, pkg, status]);
  const statusOptions = useMemo(() => {
    const options = new Set<string>(buildCodes);
    for (const row of rows) {
      for (const code of row.codes) {
        if (code !== null) options.add(code);
      }
    }
    return [...options];
  }, [rows]);
  const scope = JSON.stringify([project, repository, arch, pkg, status]);
  const { items, pagination } = useClientPagination(filtered, scope);

  return (
    <section className="core-page core-monitor">
      <ResultsHeading title="Project Monitor" results={stream} />
      <search
        className="core-toolbar core-panel monitor-filter-bar"
        aria-label="Build results"
      >
        <div className="build-filter-field">
          <label htmlFor={id}>Package name</label>
          <Input
            type="search"
            id={id}
            value={pkg ?? ""}
            autoCorrect="off"
            autoCapitalize="none"
            spellCheck={false}
            onChange={(event) => filter("package", event.currentTarget.value)}
          />
        </div>
        <Filter
          label="Status"
          value={status}
          options={statusOptions}
          onChange={(v) => filter("status", v)}
        />
        <Filter
          label="Repository"
          value={repository}
          options={[...new Set(targets.map((target) => target.repository))]}
          onChange={(v) => filter("repository", v)}
        />
        <Filter
          label="Architecture"
          value={arch}
          options={[...new Set(targets.map((target) => target.arch))]}
          onChange={(v) => filter("arch", v)}
        />
        <Button
          type="button"
          variant="outline"
          onClick={() =>
            void navigate({ search: {}, replace: true, resetScroll: false })
          }
        >
          Clear filters
        </Button>
      </search>
      <div className="monitor-context">
        <Link
          className="body-link"
          to="/project/job_history/$project"
          params={{ project }}
          search={{ repository, arch, package: pkg }}
        >
          View job history
        </Link>
        <p className="core-muted" role="status">
          {filtered.length
            ? `${filtered.length} of ${rows.length} packages`
            : !targets.length
              ? "No build targets configured."
              : !rows.length
                ? "No packages to display."
                : "No packages match these filters."}
        </p>
        <details className="monitor-key">
          <summary>Build status key</summary>
          <dl className="core-panel">
            {buildCodes.map((code) => (
              <div key={code}>
                <dt>
                  <BuildStatusBadge code={code} />
                </dt>
                <dd>{buildStatuses[code].description}</dd>
              </div>
            ))}
          </dl>
        </details>
      </div>
      <Pagination {...pagination} label="Build results" />
      <BuildStatusDetailsScope
        key={project}
        project={project}
        targets={targets}
        rows={rows}
      >
        <MonitorMatrix data={items} columns={columns} visible={visible} />
      </BuildStatusDetailsScope>
    </section>
  );
}
