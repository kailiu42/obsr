import {
  createRootRoute,
  createRoute,
  createRouter,
} from "@tanstack/react-router";
import type { RouterHistory } from "@tanstack/react-router";
import { AppShell } from "./layout/AppShell";
import {
  HomePage,
  PackagePage,
  ProjectPage,
  ProjectsPage,
} from "./pages/BuildPages";
import {
  NotFoundPage,
  RootErrorPage,
  RouteErrorPage,
} from "./pages/ErrorPages";

const rootRoute = createRootRoute({
  component: AppShell,
  notFoundComponent: NotFoundPage,
  errorComponent: RootErrorPage,
});

const homeRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/",
  component: HomePage,
});

const projectsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/project",
  component: ProjectsPage,
});

const projectRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/project/show/$project",
  component: ProjectPage,
});

const packageRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/package/show/$project/$package",
  component: PackagePage,
});

const routeTree = rootRoute.addChildren([
  homeRoute,
  projectsRoute,
  projectRoute,
  packageRoute,
]);

export function createAppRouter(history?: RouterHistory) {
  return createRouter({
    routeTree,
    history,
    notFoundMode: "root",
    pathParamsAllowedCharacters: [":"],
    defaultErrorComponent: RouteErrorPage,
    scrollRestoration: true,
  });
}

declare module "@tanstack/react-router" {
  interface Register {
    router: ReturnType<typeof createAppRouter>;
  }
}
