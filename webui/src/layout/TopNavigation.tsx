import { Link } from "@tanstack/react-router";
import {
  Boxes,
  ChevronDown,
  Gauge,
  House,
  KeyRound,
  LogIn,
  LogOut,
  Settings2,
  Shield,
  UserRound,
  Workflow,
} from "lucide-react";
import type { Session } from "../api/client";
import { Button, buttonVariants } from "../components/ui/button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuGroup,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "../components/ui/dropdown-menu";
import { ThemeMenu } from "../theme/ThemeMenu";
import { homeProjectName, places } from "./places";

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
    <header id="top-navigation-area" className="shell-header">
      <nav className="shell-top" aria-label="Site">
        <Link className="shell-brand" to="/">
          <span className="shell-brand-mark">
            <Boxes aria-hidden="true" size={18} />
          </span>
          OBSR
        </Link>
        {user?.is_admin === true && (
          <DropdownMenu>
            <DropdownMenuTrigger
              aria-label="Site Admin"
              render={<Button className="shell-admin" variant="ghost" />}
            >
              <Shield aria-hidden="true" />
              <span>Site Admin</span>
              <ChevronDown aria-hidden="true" className="shell-chevron" />
            </DropdownMenuTrigger>
            <DropdownMenuContent align="start" className="shell-menu">
              <DropdownMenuItem render={<Link to="/admin/configuration" />}>
                <Settings2 aria-hidden="true" />
                Site Configuration
              </DropdownMenuItem>
              <DropdownMenuItem render={<Link to="/admin/workers" />}>
                <Workflow aria-hidden="true" />
                Worker Monitor
              </DropdownMenuItem>
              <DropdownMenuItem render={<Link to="/admin/resources" />}>
                <Gauge aria-hidden="true" />
                Resource Sizing
              </DropdownMenuItem>
              <DropdownMenuItem render={<Link to="/admin/sources" />}>
                <KeyRound aria-hidden="true" />
                Source Access
              </DropdownMenuItem>
            </DropdownMenuContent>
          </DropdownMenu>
        )}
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
                <DropdownMenuItem
                  render={
                    <Link
                      to={places.homeProject.to}
                      params={{ project: homeProjectName(user.login) }}
                    />
                  }
                >
                  <House aria-hidden="true" />
                  {places.homeProject.label}
                </DropdownMenuItem>
              </DropdownMenuGroup>
              <DropdownMenuSeparator />
              <DropdownMenuItem onClick={onLogout} disabled={logoutPending}>
                <LogOut aria-hidden="true" />
                Log Out
              </DropdownMenuItem>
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
