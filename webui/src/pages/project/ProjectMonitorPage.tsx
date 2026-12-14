import {
  Link,
  useNavigate,
  useParams,
  useSearch,
} from "@tanstack/react-router";
import { useId, useMemo } from "react";
import type { Schema } from "../../api/client";
import { BuildLogBadge, BuildStatusBadge } from "../../build/BuildStatusBadge";
import { ResultsHeading } from "../../build/ResultsHeading";
import { sourcePackageName } from "../../build/sourcePackage";
import { buildCodes, buildStatuses } from "../../build/status";
import { useResultsStream } from "../../build/useResultsStream";
import { VirtualTable } from "../../components/VirtualTable";

const from = "/project/monitor/$project";
type Row = Schema["ResultRow"];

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
    <div>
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
          <span className="d-inline-flex align-items-center gap-2">
            <BuildLogBadge
              project={project}
              row={row}
              target={target}
              column={column}
            />
            {row.codes[column] != null && (
              <Link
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

  return (
    <section>
      <ResultsHeading title="Project Monitor" results={stream} />
      <details className="build-status-key">
        <summary>Build status key</summary>
        <dl>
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
      <search className="monitor-filters" aria-label="Build results">
        <div>
          <label htmlFor={id}>Package name</label>
          <input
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
        <button
          type="button"
          className="btn btn-outline-secondary"
          onClick={() =>
            void navigate({ search: {}, replace: true, resetScroll: false })
          }
        >
          Clear filters
        </button>
      </search>
      <p role="status">
        {filtered.length
          ? `${filtered.length} of ${rows.length} packages`
          : !targets.length
            ? "No build targets configured."
            : !rows.length
              ? "No packages to display."
              : "No packages match these filters."}
      </p>
      {filtered.length > 0 && (
        <VirtualTable label="Build results" data={filtered} columns={columns} />
      )}
    </section>
  );
}
