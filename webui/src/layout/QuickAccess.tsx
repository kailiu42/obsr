import { Link, useLinkProps, useLocation } from "@tanstack/react-router";
import { Clock, Folders, House, Star } from "lucide-react";
import { useId } from "react";
import { Pagination } from "../components/Pagination";
import {
  Tooltip,
  TooltipContent,
  TooltipTrigger,
} from "../components/ui/tooltip";
import { pageSizes } from "../pagination/pageSizePreference";
import { useClientPagination } from "../pagination/usePagination";
import { homeProjectName, places } from "./places";
import { useProjectShortcuts } from "./projectShortcuts";
import "../styles/quick-access.css";

const exactPage = { exact: true, includeSearch: false };

function ProjectLinks({ projects }: { projects: readonly string[] }) {
  return (
    <ul className="quick-access-projects">
      {projects.map((project) => (
        <li key={project}>
          <Tooltip>
            <TooltipTrigger
              delay={400}
              render={
                <Link
                  to="/project/show/$project"
                  params={{ project }}
                  activeOptions={exactPage}
                  preload={false}
                />
              }
            >
              <span className="quick-access-project-name">{project}</span>
            </TooltipTrigger>
            <TooltipContent
              role="tooltip"
              side="inline-end"
              className="tw:wrap-anywhere"
            >
              <span aria-hidden="true">{project}</span>
            </TooltipContent>
          </Tooltip>
        </li>
      ))}
    </ul>
  );
}

export function QuickAccess() {
  const { identity, favorites, recent } = useProjectShortcuts();
  const { items, pagination } = useClientPagination(favorites, identity);
  const login = identity?.startsWith("user:") ? identity.slice(5) : undefined;
  const onProjectList = useLocation({
    select: ({ pathname }) => pathname === places.projects.to,
  });
  const allProjectsLink = useLinkProps({
    to: places.allProjects.to,
    activeOptions: exactPage,
    preload: false,
  });
  const favoritesHeading = useId();
  const recentHeading = useId();

  return (
    <div className="quick-access">
      <a
        {...allProjectsLink}
        aria-current={onProjectList ? "page" : undefined}
        data-status={onProjectList ? "active" : undefined}
      >
        <Folders size={17} aria-hidden="true" />
        {places.allProjects.label}
      </a>
      {login && (
        <Link
          to={places.homeProject.to}
          params={{ project: homeProjectName(login) }}
          activeOptions={exactPage}
          preload={false}
        >
          <House size={17} aria-hidden="true" />
          {places.homeProject.label}
        </Link>
      )}
      <section aria-labelledby={favoritesHeading}>
        <h2 id={favoritesHeading}>
          <Star size={14} aria-hidden="true" />
          Favorites
        </h2>
        {favorites.length ? (
          <ProjectLinks projects={items} />
        ) : (
          <p>Star a project to add it here.</p>
        )}
        {favorites.length > pageSizes[0] && (
          <Pagination {...pagination} label="Favorites" />
        )}
      </section>
      <section aria-labelledby={recentHeading}>
        <h2 id={recentHeading}>
          <Clock size={14} aria-hidden="true" />
          Recent
        </h2>
        {recent.length ? (
          <ProjectLinks projects={recent} />
        ) : (
          <p>Projects you visit appear here.</p>
        )}
      </section>
    </div>
  );
}
