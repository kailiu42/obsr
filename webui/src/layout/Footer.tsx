import { Link } from "@tanstack/react-router";
import { homeProjectName, places } from "./places";

export function Footer({ login }: { login?: string }) {
  return (
    <footer id="footer">
      <div className="shell-container shell-footer-links">
        <strong>OBSR</strong>
        <Link to={places.projects.to}>{places.projects.label}</Link>
        <Link to={places.components.to}>{places.components.label}</Link>
        {login && (
          <Link
            to={places.homeProject.to}
            params={{ project: homeProjectName(login) }}
          >
            {places.homeProject.label}
          </Link>
        )}
      </div>
    </footer>
  );
}
