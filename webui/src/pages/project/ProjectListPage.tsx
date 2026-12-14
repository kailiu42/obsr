import { useInfiniteQuery } from "@tanstack/react-query";
import { Link, useNavigate, useSearch } from "@tanstack/react-router";
import { useEffect, useMemo, useState } from "react";
import type { Schema } from "../../api/client";
import { projectsOptions } from "../../api/queries/projects";
import { useSession } from "../../auth";
import { VirtualTable } from "../../components/VirtualTable";
import { PageHeading } from "../PageHeading";
import {
  parseProjectListAll,
  readProjectListPreference,
  writeProjectListPreference,
} from "./projectListPreference";

const from = "/project";
type ProjectItem = Schema["SourceSummary"];

const columns = [
  {
    header: "Project",
    cell: ({ name }: ProjectItem) => (
      <Link to="/project/show/$project" params={{ project: name }}>
        {name}
      </Link>
    ),
  },
  { header: "Title", cell: ({ title }: ProjectItem) => title },
];

export function ProjectListPage() {
  const { data: session } = useSession();
  const searchParams = useSearch({ from });
  const navigate = useNavigate({ from });
  const explicitAll = parseProjectListAll(searchParams.all);
  const [search, setSearch] = useState("");
  const [q, setQuery] = useState("");
  const [preferredAll, setPreferredAll] = useState(readProjectListPreference);
  const all = explicitAll ?? preferredAll;
  useEffect(() => {
    if (search.trim() === q) return;
    const timer = setTimeout(() => setQuery(search.trim()), 250);
    return () => clearTimeout(timer);
  }, [search, q]);

  const projects = useInfiniteQuery(projectsOptions(q, all));
  const pages = projects.data?.pages;
  const rows = useMemo(() => {
    if (!pages) return [];
    if (pages.length === 1 && pages[0]) return pages[0].items;
    return pages.flatMap((page) => page.items);
  }, [pages]);
  if (projects.isError && !projects.data) throw projects.error;

  return (
    <>
      <PageHeading title="Public Projects" />
      {session?.user && (
        <div className="page-actions mb-3">
          <Link className="btn btn-primary" to="/project/new">
            Create Project
          </Link>
        </div>
      )}
      <search>
        <form
          className="page-actions mb-3"
          onSubmit={(event) => {
            event.preventDefault();
            setQuery(search.trim());
          }}
        >
          <label htmlFor="project-search">Search projects</label>
          <input
            id="project-search"
            type="search"
            className="form-control browse-filter"
            value={search}
            onChange={(event) => setSearch(event.target.value)}
          />
          <button className="btn btn-primary" type="submit">
            Search
          </button>
          <div className="form-check">
            <input
              className="form-check-input"
              id="show-all"
              type="checkbox"
              checked={all}
              onChange={(event) => {
                const checked = event.target.checked;
                setQuery(search.trim());
                setPreferredAll(checked);
                writeProjectListPreference(checked);
                if (explicitAll !== undefined) {
                  void navigate({
                    search: (previous) => ({ ...previous, all: checked }),
                    replace: true,
                    resetScroll: false,
                  });
                }
              }}
            />
            <label className="form-check-label" htmlFor="show-all">
              Show all projects
            </label>
          </div>
        </form>
      </search>
      <p role="status">
        {projects.isPending
          ? "Loading projects…"
          : rows.length
            ? `${rows.length} ${rows.length === 1 ? "project" : "projects"} loaded`
            : q
              ? "No matching projects."
              : "No public projects."}
      </p>
      {rows.length > 0 && (
        <VirtualTable label="Public Projects" data={rows} columns={columns} />
      )}
      {projects.isFetchNextPageError && (
        <p role="alert">Could not load more projects. Try again.</p>
      )}
      {projects.hasNextPage && (
        <button
          className="btn btn-secondary mt-3"
          type="button"
          disabled={projects.isFetching}
          onClick={() => void projects.fetchNextPage()}
        >
          {projects.isFetchingNextPage ? "Loading…" : "Load more"}
        </button>
      )}
    </>
  );
}
