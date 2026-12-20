import { Link, useMatchRoute } from "@tanstack/react-router";
import { FolderGit2, House } from "lucide-react";
import { AnimatedBackground } from "../components/motion-primitives/animated-background";
import { homeProjectName, places } from "./places";

const exactPage = { exact: true, includeSearch: false };

export function PlaceLinks({
  login,
  condensed = false,
  onNavigate,
}: {
  login?: string;
  condensed?: boolean;
  onNavigate?: () => void;
}) {
  const matchRoute = useMatchRoute();
  const homeParams = login ? { project: homeProjectName(login) } : undefined;
  const active =
    homeParams && matchRoute({ to: places.homeProject.to, params: homeParams })
      ? "home"
      : matchRoute({ to: places.projects.to })
        ? "projects"
        : null;
  const labelClass = condensed ? "tw:sr-only" : undefined;

  return (
    <ul className="shell-places">
      <AnimatedBackground value={active} className="shell-place-highlight">
        {homeParams && (
          <li data-id="home">
            <Link
              to={places.homeProject.to}
              params={homeParams}
              activeOptions={exactPage}
              onClick={onNavigate}
            >
              <House aria-hidden="true" size={17} />
              <span className={labelClass}>{places.homeProject.label}</span>
            </Link>
          </li>
        )}
        <li data-id="projects">
          <Link
            to={places.projects.to}
            activeOptions={exactPage}
            onClick={onNavigate}
          >
            <FolderGit2 aria-hidden="true" size={17} />
            <span className={labelClass}>{places.projects.label}</span>
          </Link>
        </li>
      </AnimatedBackground>
    </ul>
  );
}
