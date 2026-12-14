import { FontAwesomeIcon } from "@fortawesome/react-fontawesome";
import { createLink, Link } from "@tanstack/react-router";
import Dropdown from "react-bootstrap/Dropdown";
import Navbar from "react-bootstrap/Navbar";
import type { Session } from "../api/client";
import { icons } from "../icons";
import { homeProjectName, places } from "./places";

const DropdownLink = createLink(Dropdown.Item);

interface TopNavigationProps {
  user?: Session["user"];
  login?: string;
  loginUnavailable: boolean;
  onLogout: () => void;
  logoutPending: boolean;
}

export function TopNavigation({
  user,
  login,
  loginUnavailable,
  onLogout,
  logoutPending,
}: TopNavigationProps) {
  return (
    <header id="top-navigation-area">
      <Navbar className="top-navigation navbar-themed-colors" aria-label="Site">
        <Link className="navbar-brand" to="/">
          OBSR
        </Link>
        {user?.is_admin === true && (
          <Dropdown className="site-admin me-auto">
            <Dropdown.Toggle variant="outline-light">
              Site Admin
            </Dropdown.Toggle>
            <Dropdown.Menu variant="dark">
              <DropdownLink to="/admin/configuration">
                Site Configuration
              </DropdownLink>
              <DropdownLink to="/admin/workers">Worker Monitor</DropdownLink>
            </Dropdown.Menu>
          </Dropdown>
        )}
        {user ? (
          <Dropdown align="end" className="account-dropdown">
            <Dropdown.Toggle variant="outline-light" className="account-toggle">
              <span className="account-avatar" aria-hidden="true">
                <FontAwesomeIcon icon={icons.user} />
              </span>
              <span className="account-login">{user.login}</span>
            </Dropdown.Toggle>
            <Dropdown.Menu variant="dark">
              {user.realname && user.realname !== user.login && (
                <Dropdown.Header as="div">{user.realname}</Dropdown.Header>
              )}
              <DropdownLink
                to={places.homeProject.to}
                params={{ project: homeProjectName(user.login) }}
              >
                <FontAwesomeIcon icon={places.homeProject.icon} />
                {places.homeProject.label}
              </DropdownLink>
              <Dropdown.Divider />
              <Dropdown.Item
                as="button"
                type="button"
                onClick={onLogout}
                disabled={logoutPending}
              >
                <FontAwesomeIcon icon={icons.logOut} />
                Log Out
              </Dropdown.Item>
            </Dropdown.Menu>
          </Dropdown>
        ) : login ? (
          <a className="btn btn-outline-light top-login" href={login}>
            <FontAwesomeIcon icon={icons.logIn} /> Log In
          </a>
        ) : loginUnavailable ? (
          <span className="login-unavailable">Log in is unavailable</span>
        ) : null}
      </Navbar>
    </header>
  );
}
