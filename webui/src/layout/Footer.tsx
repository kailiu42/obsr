import { Link } from "@tanstack/react-router";
import { homeProjectName, places } from "./places";

export function Footer({ login }: { login?: string }) {
  return (
    <footer id="footer">
      <div className="container-xxl footer-columns">
        <div>
          <h2>User</h2>
          {login ? (
            <ul className="list-unstyled" role="list">
              <li>
                <Link
                  to={places.homeProject.to}
                  params={{ project: homeProjectName(login) }}
                >
                  {places.homeProject.label}
                </Link>
              </li>
            </ul>
          ) : (
            <p>Not logged in</p>
          )}
        </div>
        <div>
          <h2>Locations</h2>
          <ul className="list-unstyled" role="list">
            <li>
              <Link to={places.projects.to}>{places.projects.label}</Link>
            </li>
          </ul>
        </div>
        <div>
          <h2>Help</h2>
          <ul className="list-unstyled" role="list">
            <li>
              <a href="https://openbuildservice.org/">Open Build Service</a>
            </li>
            <li>
              <a href="https://openbuildservice.org/help/manuals/">
                Documentation
              </a>
            </li>
          </ul>
        </div>
        <div>
          <h2>Contact</h2>
          <ul className="list-unstyled" role="list">
            <li>
              <a href="https://openbuildservice.org/support/">Support</a>
            </li>
            <li>
              <a href="https://fosstodon.org/@obshq">@OBShq</a>
            </li>
          </ul>
        </div>
      </div>
    </footer>
  );
}
