import { useQuery } from "@tanstack/react-query";
import { Link, useNavigate, useSearch } from "@tanstack/react-router";
import { FolderPlus, Search } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import type { Schema } from "../../api/client";
import { projectPageOptions } from "../../api/queries/projects";
import { useSession } from "../../auth";
import { Pagination } from "../../components/Pagination";
import { Button, buttonVariants } from "../../components/ui/button";
import { Input } from "../../components/ui/input";
import { VirtualTable } from "../../components/VirtualTable";
import { useCursorPagination } from "../../pagination/usePagination";
import { useCreationReturnFocus } from "../CreationDialog";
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
      <Link
        className="body-link"
        to="/project/show/$project"
        params={{ project: name }}
      >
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
  const root = useRef<HTMLDivElement>(null);
  useCreationReturnFocus(root, "list");
  useEffect(() => {
    if (search.trim() === q) return;
    const timer = setTimeout(() => setQuery(search.trim()), 250);
    return () => clearTimeout(timer);
  }, [search, q]);

  const { cursor, pageSize, getPagination } = useCursorPagination(
    JSON.stringify([q, all]),
  );
  const projects = useQuery(projectPageOptions(q, all, pageSize, cursor));
  const rows = projects.data?.items ?? [];

  return (
    <div className="core-page core-browse" ref={root}>
      <header className="core-header">
        <PageHeading title="Public Projects" />
        {session?.user && (
          <Link
            className={buttonVariants()}
            data-slot="button"
            data-create-trigger="project"
            to="/project/new"
            state={{ creationProjectListAll: searchParams.all }}
          >
            <FolderPlus aria-hidden="true" />
            Create Project
          </Link>
        )}
      </header>
      <div className="core-panel browse-panel">
        <search className="browse-panel-head">
          <form
            className="core-toolbar"
            onSubmit={(event) => {
              event.preventDefault();
              setQuery(search.trim());
            }}
          >
            <label htmlFor="project-search">Search projects</label>
            <Input
              id="project-search"
              type="search"
              className="browse-filter"
              value={search}
              onChange={(event) => setSearch(event.target.value)}
              data-create-return
            />
            <Button type="submit" variant="outline">
              <Search aria-hidden="true" />
              Search
            </Button>
            <label className="browse-visibility">
              <input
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
              Show all projects
            </label>
          </form>
          {(projects.isPending ||
            (projects.isSuccess &&
              !rows.length &&
              !projects.data.next_cursor)) && (
            <p role="status" className="core-muted browse-status">
              {projects.isPending
                ? "Loading projects…"
                : q
                  ? "No matching projects."
                  : "No public projects."}
            </p>
          )}
        </search>
        {projects.isError && (
          <div className="core-toolbar browse-panel-head">
            <p role="alert" className="core-error">
              Could not load projects.
            </p>
            <Button
              type="button"
              variant="outline"
              onClick={() => void projects.refetch()}
            >
              Try again
            </Button>
          </div>
        )}
        <div className="browse-pagination">
          <Pagination
            {...getPagination(
              projects.isSuccess ? rows.length : undefined,
              projects.data?.next_cursor,
            )}
            label="Projects"
          />
        </div>
        {rows.length > 0 && (
          <VirtualTable
            label="Public Projects"
            data={rows}
            columns={columns}
            minWidth="22rem"
          />
        )}
      </div>
    </div>
  );
}
