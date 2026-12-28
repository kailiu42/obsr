import { Link, useLocation } from "@tanstack/react-router";
import {
  Boxes,
  ChevronDown,
  Gauge,
  KeyRound,
  LogIn,
  LogOut,
  Menu,
  Settings2,
  Shield,
  UserRound,
  Workflow,
} from "lucide-react";
import { useRef, useState } from "react";
import type { Session } from "../api/client";
import { Button, buttonVariants } from "../components/ui/button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuGroup,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuTrigger,
} from "../components/ui/dropdown-menu";
import { ThemeMenu } from "../theme/ThemeMenu";
import { places } from "./places";

const destinations = [
  places.projects,
  places.search,
  places.monitor,
  places.components,
];
const adminDestinations = [
  { to: "/admin/configuration", label: "Site Configuration", icon: Settings2 },
  { to: "/admin/workers", label: "Worker Monitor", icon: Workflow },
  { to: "/admin/resources", label: "Resource Sizing", icon: Gauge },
  { to: "/admin/sources", label: "Source Access", icon: KeyRound },
] as const;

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
  const pathname = useLocation({ select: (location) => location.pathname });
  const [mobileOpen, setMobileOpen] = useState(false);
  const mobileTrigger = useRef<HTMLButtonElement>(null);
  const adminPopup = useRef<HTMLDivElement>(null);
  const inAdmin = pathname === "/admin" || pathname.startsWith("/admin/");

  function closeMobileMenu() {
    if (mobileOpen && mobileTrigger.current?.getClientRects().length) {
      mobileTrigger.current.focus();
    }
    setMobileOpen(false);
  }

  return (
    <header id="top-navigation-area" className="shell-header">
      <nav className="shell-top" aria-label="Site">
        <Link className="shell-brand" to="/">
          <span className="shell-brand-mark">
            <Boxes aria-hidden="true" size={18} />
          </span>
          OBSR
        </Link>
        <div
          className="shell-global"
          onBlur={(event) => {
            if (
              event.relatedTarget &&
              !event.currentTarget.contains(event.relatedTarget) &&
              !adminPopup.current?.contains(event.relatedTarget)
            ) {
              setMobileOpen(false);
            }
          }}
          onKeyDown={(event) => {
            if (
              mobileOpen &&
              event.key === "Escape" &&
              !event.defaultPrevented &&
              event.currentTarget.contains(event.target as Node)
            ) {
              event.preventDefault();
              closeMobileMenu();
            }
          }}
        >
          <Button
            ref={mobileTrigger}
            className="shell-global-toggle"
            variant="ghost"
            aria-label="Menu"
            aria-controls="shell-global-destinations"
            aria-expanded={mobileOpen}
            onClick={() => setMobileOpen(!mobileOpen)}
          >
            <Menu aria-hidden="true" />
            <span>Menu</span>
          </Button>
          <ul
            id="shell-global-destinations"
            className="shell-global-destinations"
            data-open={mobileOpen}
          >
            {destinations.map(({ to, label }) => (
              <li key={to}>
                <Link
                  className="shell-global-link"
                  to={to}
                  activeOptions={{
                    exact:
                      to !== "/project" ||
                      pathname.startsWith("/project/monitor/"),
                    includeSearch: false,
                  }}
                  activeProps={{
                    "aria-current":
                      pathname === to || pathname === `${to}/`
                        ? "page"
                        : "location",
                  }}
                  inactiveProps={{
                    "aria-current":
                      (to === "/monitor" &&
                        pathname.startsWith("/project/monitor/")) ||
                      (to === "/project" && pathname.startsWith("/package/"))
                        ? "location"
                        : undefined,
                  }}
                  onClick={closeMobileMenu}
                >
                  {label}
                </Link>
              </li>
            ))}
            {user?.is_admin === true && (
              <li>
                <DropdownMenu>
                  <DropdownMenuTrigger
                    aria-current={inAdmin ? "location" : undefined}
                    render={
                      <Button className="shell-global-link" variant="ghost" />
                    }
                  >
                    <Shield aria-hidden="true" />
                    Admin
                    <ChevronDown aria-hidden="true" />
                  </DropdownMenuTrigger>
                  <DropdownMenuContent
                    ref={adminPopup}
                    align="start"
                    className="shell-menu"
                  >
                    {adminDestinations.map(({ to, label, icon: Icon }) => (
                      <DropdownMenuItem
                        key={to}
                        render={
                          <Link
                            to={to}
                            activeOptions={{ includeSearch: false }}
                            activeProps={{
                              "aria-current":
                                pathname === to || pathname === `${to}/`
                                  ? "page"
                                  : "location",
                            }}
                          />
                        }
                        onClick={closeMobileMenu}
                      >
                        <Icon aria-hidden="true" />
                        {label}
                      </DropdownMenuItem>
                    ))}
                  </DropdownMenuContent>
                </DropdownMenu>
              </li>
            )}
          </ul>
        </div>
        <span className="shell-top-spacer" />
        {user ? (
          <DropdownMenu>
            <DropdownMenuTrigger
              render={<Button className="shell-account" variant="outline" />}
            >
              <UserRound aria-hidden="true" />
              <span className="shell-account-login">{user.login}</span>
              <ChevronDown aria-hidden="true" className="shell-chevron" />
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end" className="shell-menu">
              <DropdownMenuGroup>
                {user.realname && user.realname !== user.login && (
                  <DropdownMenuLabel className="shell-account-name">
                    {user.realname}
                  </DropdownMenuLabel>
                )}
                <DropdownMenuItem onClick={onLogout} disabled={logoutPending}>
                  <LogOut aria-hidden="true" />
                  Log Out
                </DropdownMenuItem>
              </DropdownMenuGroup>
            </DropdownMenuContent>
          </DropdownMenu>
        ) : login ? (
          <a className={buttonVariants({ variant: "outline" })} href={login}>
            <LogIn aria-hidden="true" /> Log In
          </a>
        ) : loginUnavailable ? (
          <span className="shell-login-unavailable">Log in is unavailable</span>
        ) : null}
        <ThemeMenu />
      </nav>
    </header>
  );
}
