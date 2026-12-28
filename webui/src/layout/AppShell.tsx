import { Outlet, useLocation } from "@tanstack/react-router";
import { useEffect, useRef } from "react";
import { loginHref, useLogout, useSession, useSessionExpired } from "../auth";
import { ThemeProvider } from "../theme/ThemeProvider";
import { BottomNavigation } from "./BottomNavigation";
import { Breadcrumbs } from "./Breadcrumbs";
import { Flash } from "./Flash";
import { Footer } from "./Footer";
import { LeftNavigation } from "./LeftNavigation";
import { ProjectShortcutsProvider } from "./projectShortcuts";
import { TopNavigation } from "./TopNavigation";

export function AppShell() {
  const session = useSession();
  const expired = useSessionExpired();
  const logout = useLogout();
  const location = useLocation();
  const main = useRef<HTMLElement>(null);
  const previousPath = useRef(location.pathname);
  const user = expired ? null : session.data?.user;
  const shortcutIdentity =
    expired || !session.data || logout.isSuccess
      ? undefined
      : user
        ? `user:${user.login}`
        : "anonymous";
  const login = session.data?.login_url ? loginHref(location.href) : undefined;

  useEffect(() => {
    if (previousPath.current !== location.pathname) {
      previousPath.current = location.pathname;
      // The router handles scrolling, including history restoration.
      main.current?.focus({ preventScroll: true });
    }
  }, [location.pathname]);

  return (
    <ProjectShortcutsProvider identity={shortcutIdentity}>
      <ThemeProvider>
        <div id="grid" className="app-shell">
          <a className="shell-skip" href="#content">
            Skip to main content
          </a>
          <TopNavigation
            user={user}
            login={expired ? undefined : login}
            loginUnavailable={session.data?.login_url === null && !expired}
            onLogout={() => logout.mutate()}
            logoutPending={logout.isPending || logout.isSuccess}
          />
          <LeftNavigation />
          <div id="content-area">
            <main id="content" ref={main} tabIndex={-1}>
              <div className="shell-container">
                <Flash
                  expired={expired}
                  login={login}
                  logoutFailure={
                    logout.isError ? (user ? "retry" : "incomplete") : undefined
                  }
                  sessionFailed={session.isError && !session.data}
                  retrySession={() => void session.refetch()}
                />
                <Breadcrumbs />
                <Outlet />
              </div>
            </main>
            <Footer isAdmin={user?.is_admin === true} />
          </div>
          <BottomNavigation />
        </div>
      </ThemeProvider>
    </ProjectShortcutsProvider>
  );
}
