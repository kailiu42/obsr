import { useInfiniteQuery } from "@tanstack/react-query";
import { Link, useNavigate, useSearch } from "@tanstack/react-router";
import { FolderPlus, Search } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import type { Schema } from "../../api/client";
import { projectsOptions } from "../../api/queries/projects";
import { useSession } from "../../auth";
import { Button, buttonVariants } from "../../components/ui/button";
import { Input } from "../../components/ui/input";
import { VirtualTable } from "../../components/VirtualTable";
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

  const projects = useInfiniteQuery(projectsOptions(q, all));
  const pages = projects.data?.pages;
  const rows = useMemo(() => {
    if (!pages) return [];
    if (pages.length === 1 && pages[0]) return pages[0].items;
    return pages.flatMap((page) => page.items);
  }, [pages]);
  if (projects.isError && !projects.data) throw projects.error;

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
          <p role="status" className="core-muted browse-status">
            {projects.isPending ? (
              "Loading projects…"
            ) : rows.length ? (
              `${rows.length} ${rows.length === 1 ? "project" : "projects"} loaded`
            ) : (
              <span className="browse-empty">
                {q ? "No matching projects." : "No public projects."}
              </span>
            )}
          </p>
        </search>
        {rows.length > 0 && (
          <VirtualTable
            label="Public Projects"
            data={rows}
            columns={columns}
            minWidth="22rem"
          />
        )}
        {(projects.isFetchNextPageError || projects.hasNextPage) && (
          <div className="core-toolbar browse-pager">
            {projects.isFetchNextPageError && (
              <p role="alert" className="core-error">
                Could not load more projects. Try again.
              </p>
            )}
            {projects.hasNextPage && (
              <Button
                variant="outline"
                type="button"
                disabled={projects.isFetching}
                onClick={() => void projects.fetchNextPage()}
              >
                {projects.isFetchingNextPage ? "Loading…" : "Load more"}
              </Button>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
