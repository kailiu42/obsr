import { useInfiniteQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { useState } from "react";
import { projectsOptions } from "../api/queries/projects";
import { useSession } from "../auth";
import { Button, buttonVariants } from "../components/ui/button";
import { Input } from "../components/ui/input";
import { useProjectShortcuts } from "../layout/projectShortcuts";
import { PageHeading } from "./PageHeading";

function ProjectMonitorLinks({ names }: { names: readonly string[] }) {
  return (
    <ul className="tw:my-2 tw:grid tw:gap-1">
      {names.map((project) => (
        <li key={project}>
          <Link
            className="body-link tw:inline-flex tw:min-h-[var(--target-size)] tw:items-center"
            to="/project/monitor/$project"
            params={{ project }}
          >
            {project}
          </Link>
        </li>
      ))}
    </ul>
  );
}

export function MonitorPage() {
  const { data: session } = useSession();
  const { recent } = useProjectShortcuts();
  const [search, setSearch] = useState("");
  const [query, setQuery] = useState("");
  const projects = useInfiniteQuery(projectsOptions(query, true));
  const normalizedQuery = query.toLowerCase();
  const recentNames = query
    ? recent.filter((name) => name.toLowerCase().includes(normalizedQuery))
    : recent;
  const otherNames: string[] = [];
  for (const page of projects.data?.pages ?? []) {
    for (const { name } of page.items) {
      if (!recentNames.includes(name)) otherNames.push(name);
    }
  }

  return (
    <div className="core-page">
      <header className="core-header">
        <PageHeading title="Monitor" />
        {session?.user?.is_admin && (
          <Link
            className={buttonVariants({ variant: "outline" })}
            data-slot="button"
            to="/admin/workers"
          >
            Worker Monitor
          </Link>
        )}
      </header>
      <section className="core-panel tw:grid tw:gap-4 tw:p-4">
        <div>
          <h2 className="tw:m-0">Choose a project</h2>
          <p className="core-muted tw:mb-0 tw:mt-2">
            Open a project to see build status, logs, and binaries by repository
            and architecture.
          </p>
        </div>
        <search>
          <form
            className="core-toolbar"
            onSubmit={(event) => {
              event.preventDefault();
              setQuery(search.trim());
            }}
          >
            <label htmlFor="monitor-project-search">Search projects</label>
            <Input
              id="monitor-project-search"
              className="tw:w-auto tw:max-w-full"
              type="search"
              value={search}
              onChange={(event) => setSearch(event.target.value)}
            />
            <Button type="submit" variant="outline">
              Search
            </Button>
          </form>
        </search>
        {recentNames.length > 0 && (
          <div>
            <h3 className="tw:m-0">Recent projects</h3>
            <ProjectMonitorLinks names={recentNames} />
          </div>
        )}
        {otherNames.length > 0 && (
          <div>
            <h3 className="tw:m-0">
              {recentNames.length ? "Other projects" : "Projects"}
            </h3>
            <ProjectMonitorLinks names={otherNames} />
          </div>
        )}
        {projects.isPending && (
          <p role="status" className="core-muted tw:m-0">
            Loading projects…
          </p>
        )}
        {projects.isError && (
          <div className="core-toolbar">
            <p role="alert" className="core-error">
              {projects.isFetchNextPageError
                ? "Could not load more projects."
                : "Could not load projects."}
            </p>
            {!projects.isFetchNextPageError && (
              <Button
                type="button"
                variant="outline"
                disabled={projects.isFetching}
                onClick={() => void projects.refetch()}
              >
                Try again
              </Button>
            )}
          </div>
        )}
        {projects.isSuccess &&
          !projects.hasNextPage &&
          !recentNames.length &&
          !otherNames.length && (
            <p role="status" className="core-muted tw:m-0">
              {query ? "No matching projects." : "No projects available."}
            </p>
          )}
        {projects.hasNextPage && (
          <div>
            <Button
              type="button"
              variant="outline"
              disabled={projects.isFetching}
              onClick={() => void projects.fetchNextPage()}
            >
              {projects.isFetchingNextPage ? "Loading…" : "Load more"}
            </Button>
          </div>
        )}
      </section>
    </div>
  );
}
