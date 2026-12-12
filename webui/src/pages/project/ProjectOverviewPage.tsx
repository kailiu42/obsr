import { useSuspenseQuery } from "@tanstack/react-query";
import { Link, useParams } from "@tanstack/react-router";
import { useMemo, useState } from "react";
import type { Schema } from "../../api/draft";
import { packagesOptions, projectOptions } from "../../api/queries/projects";
import { BuildResultsBox } from "../../build/BuildResultsBox";
import { VirtualTable } from "../../components/VirtualTable";

type PackageItem = Schema["PackageList"]["items"][number];

function Packages({ project }: { project: string }) {
  const {
    data: { items },
  } = useSuspenseQuery(packagesOptions(project));
  const [filter, setFilter] = useState("");
  const query = filter.trim().toLowerCase();
  const rows = useMemo(
    () =>
      query
        ? items.filter(
            ({ name, title }) =>
              name.toLowerCase().includes(query) ||
              title.toLowerCase().includes(query),
          )
        : items,
    [items, query],
  );
  const columns = useMemo(
    () => [
      {
        header: "Package",
        cell: ({ name }: PackageItem) => (
          <Link
            to="/package/show/$project/$package"
            params={{ project, package: name }}
          >
            {name}
          </Link>
        ),
      },
      { header: "Title", cell: ({ title }: PackageItem) => title },
    ],
    [project],
  );

  return (
    <section>
      <h2>Packages</h2>
      {items.length > 0 ? (
        <search className="page-actions mb-3">
          <label htmlFor="package-filter">Filter packages</label>
          <input
            type="search"
            id="package-filter"
            className="form-control browse-filter"
            value={filter}
            onChange={(event) => setFilter(event.target.value)}
          />
          <span role="status">
            {rows.length} of {items.length}
          </span>
        </search>
      ) : (
        <p>This project has no packages.</p>
      )}
      {rows.length > 0 && (
        <VirtualTable label="Packages" data={rows} columns={columns} />
      )}
      {items.length > 0 && !rows.length && <p>No matching packages.</p>}
    </section>
  );
}

export function ProjectOverviewPage() {
  const { project } = useParams({ from: "/project/show/$project" });
  const { data } = useSuspenseQuery(projectOptions(project));
  return (
    <>
      {data.title && <h2>{data.title}</h2>}
      {data.description && (
        <p className="browse-description">{data.description}</p>
      )}
      {data.locked && (
        <p className="alert alert-warning">This project is locked.</p>
      )}
      <div className="browse-overview">
        <div className="browse-results">
          <BuildResultsBox project={project} />
        </div>
        <Packages key={project} project={project} />
      </div>
    </>
  );
}
