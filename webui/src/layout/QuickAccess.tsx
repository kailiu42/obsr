import { Link, useLinkProps, useLocation } from "@tanstack/react-router";
import { Folders, House, X } from "lucide-react";
import { useId } from "react";
import { Pagination } from "../components/Pagination";
import { Button } from "../components/ui/button";
import { pageSizes } from "../pagination/pageSizePreference";
import { useClientPagination } from "../pagination/usePagination";
import { homeProjectName, places } from "./places";
import { useProjectShortcuts } from "./projectShortcuts";
import "../styles/quick-access.css";

const exactPage = { exact: true, includeSearch: false };

export function QuickAccess() {
  const { identity, favorites, recent, removeFavorite } = useProjectShortcuts();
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
        <h2 id={favoritesHeading}>Favorites</h2>
        {favorites.length ? (
          <ul>
            {items.map((project) => (
              <li key={project}>
                <Link
                  to="/project/show/$project"
                  params={{ project }}
                  activeOptions={exactPage}
                  preload={false}
                >
                  {project}
                </Link>
                <Button
                  variant="ghost"
                  size="icon"
                  aria-label={`Remove ${project} from favorites`}
                  onClick={() => removeFavorite(project)}
                >
                  <X aria-hidden="true" />
                </Button>
              </li>
            ))}
          </ul>
        ) : (
          <p>Star a project to add it here.</p>
        )}
        {favorites.length > pageSizes[0] && (
          <Pagination {...pagination} label="Favorites" />
        )}
      </section>
      <section aria-labelledby={recentHeading}>
        <h2 id={recentHeading}>Recent</h2>
        {recent.length ? (
          <ul>
            {recent.map((project) => (
              <li key={project}>
                <Link
                  to="/project/show/$project"
                  params={{ project }}
                  activeOptions={exactPage}
                  preload={false}
                >
                  {project}
                </Link>
              </li>
            ))}
          </ul>
        ) : (
          <p>Projects you visit appear here.</p>
        )}
      </section>
    </div>
  );
}
