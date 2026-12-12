import { FontAwesomeIcon } from "@fortawesome/react-fontawesome";
import { Link } from "@tanstack/react-router";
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
  const labelClass = condensed ? "visually-hidden" : undefined;

  return (
    <ul className="nav places-links">
      {login && (
        <li className="nav-item">
          <Link
            className="nav-link"
            to={places.homeProject.to}
            params={{ project: homeProjectName(login) }}
            activeOptions={exactPage}
            onClick={onNavigate}
          >
            <FontAwesomeIcon icon={places.homeProject.icon} />
            <span className={labelClass}>{places.homeProject.label}</span>
          </Link>
        </li>
      )}
      <li className="nav-item">
        <Link
          className="nav-link"
          to={places.projects.to}
          activeOptions={exactPage}
          onClick={onNavigate}
        >
          <FontAwesomeIcon icon={places.projects.icon} />
          <span className={labelClass}>{places.projects.label}</span>
        </Link>
      </li>
    </ul>
  );
}
