import {
  createRootRoute,
  createRoute,
  createRouter,
  lazyRouteComponent,
  type RouterHistory,
  type SearchSchemaInput,
} from "@tanstack/react-router";
import { queryClient } from "./api/client";
import {
  projectOptions,
  projectsOptions,
  packagesOptions,
} from "./api/queries/projects";
import {
  packageOptions,
  filesOptions,
  revisionsOptions,
} from "./api/queries/packages";
import { resultsOptions } from "./api/queries/results";
import { logOptions } from "./api/queries/logs";
import { documentOptions } from "./api/queries/meta";
import { AppShell } from "./layout/AppShell";
import { HomePage } from "./pages/BuildPages";
import {
  NotFoundPage,
  RootErrorPage,
  RouteErrorPage,
} from "./pages/ErrorPages";
import { ProjectListPage } from "./pages/project/ProjectListPage";
import { ProjectOverviewPage } from "./pages/project/ProjectOverviewPage";
import { ProjectRepositoriesPage } from "./pages/project/ProjectRepositoriesPage";
import { ProjectMonitorPage } from "./pages/project/ProjectMonitorPage";
import { PackageOverviewPage } from "./pages/package/PackageOverviewPage";
import { PackageRevisionsPage } from "./pages/package/PackageRevisionsPage";
import { LiveBuildLogPage } from "./pages/package/LiveBuildLogPage";
import { withTabs } from "./components/ScrollableTabs";

const rootRoute = createRootRoute({
  component: AppShell,
  notFoundComponent: NotFoundPage,
  errorComponent: RootErrorPage,
});
const getParentRoute = () => rootRoute;
const editor = () => import("./editor/SourceDocumentPage");
function text(value: unknown) {
  return typeof value === "string" || typeof value === "number"
    ? String(value)
    : undefined;
}

const routes = [
  createRoute({ getParentRoute, path: "/", component: HomePage }),
  createRoute({
    getParentRoute,
    path: "/project",
    component: ProjectListPage,
    loader: async () => {
      await queryClient.ensureInfiniteQueryData(projectsOptions());
    },
  }),
  createRoute({
    getParentRoute,
    path: "/project/show/$project",
    component: withTabs(ProjectOverviewPage),
    loader: async ({ params: { project } }) => {
      await Promise.all([
        queryClient.ensureQueryData(projectOptions(project)),
        queryClient.ensureQueryData(packagesOptions(project)),
        queryClient.ensureQueryData(resultsOptions(project)),
      ]);
    },
  }),
  createRoute({
    getParentRoute,
    path: "/repositories/$project",
    component: withTabs(ProjectRepositoriesPage),
    loader: async ({ params: { project } }) => {
      await queryClient.ensureQueryData(projectOptions(project));
    },
  }),
  createRoute({
    getParentRoute,
    path: "/project/monitor/$project",
    component: withTabs(ProjectMonitorPage),
    validateSearch: (
      s,
    ): {
      status?: string;
      repository?: string;
      arch?: string;
      package?: string;
    } => ({
      status: text(s.status),
      repository: text(s.repository),
      arch: text(s.arch),
      package: text(s.package),
    }),
    loader: async ({ params: { project } }) => {
      await queryClient.ensureQueryData(
        resultsOptions(project, undefined, "matrix"),
      );
    },
  }),
  createRoute({
    getParentRoute,
    path: "/package/show/$project/$package",
    component: withTabs(PackageOverviewPage),
    validateSearch: (
      s: SearchSchemaInput & { rev?: number | string },
    ): { rev?: string } => ({ rev: text(s.rev) }),
    loaderDeps: ({ search }) => ({ rev: search.rev }),
    loader: async ({ params: { project, package: pkg }, deps }) => {
      await Promise.all([
        queryClient
          .ensureQueryData(packageOptions(project, pkg))
          .then(async (data) => {
            if (
              data.permissions.source_access &&
              (data.current || deps.rev !== undefined)
            )
              await queryClient.ensureQueryData(
                filesOptions(project, pkg, deps.rev),
              );
          }),
        queryClient.ensureQueryData(resultsOptions(project, pkg)),
      ]);
    },
  }),
  createRoute({
    getParentRoute,
    path: "/package/revisions/$project/$package",
    component: withTabs(PackageRevisionsPage),
    loader: async ({ params: { project, package: pkg } }) => {
      const data = await queryClient.ensureQueryData(
        packageOptions(project, pkg),
      );
      if (data.permissions.source_access)
        await queryClient.ensureInfiniteQueryData(
          revisionsOptions(project, pkg),
        );
    },
  }),
  createRoute({
    getParentRoute,
    path: "/package/live_build_log/$project/$package/$repository/$arch",
    component: withTabs(LiveBuildLogPage),
    loader: async ({ params }) => {
      await queryClient.ensureQueryData(logOptions(params));
    },
  }),
  createRoute({
    getParentRoute,
    path: "/projects/$project/prjconf",
    component: withTabs(lazyRouteComponent(editor, "ProjectConfigPage")),
    loader: async ({ params: { project } }) => {
      await Promise.all([
        queryClient.ensureQueryData(projectOptions(project)),
        queryClient.ensureQueryData(
          documentOptions(project, undefined, "prjconf"),
        ),
      ]);
    },
  }),
  createRoute({
    getParentRoute,
    path: "/projects/$project/meta",
    component: withTabs(lazyRouteComponent(editor, "ProjectMetaPage")),
    loader: async ({ params: { project } }) => {
      await Promise.all([
        queryClient.ensureQueryData(projectOptions(project)),
        queryClient.ensureQueryData(
          documentOptions(project, undefined, "meta"),
        ),
      ]);
    },
  }),
  createRoute({
    getParentRoute,
    path: "/projects/$project/packages/$package/meta",
    component: withTabs(lazyRouteComponent(editor, "PackageMetaPage")),
    loader: async ({ params: { project, package: pkg } }) => {
      await Promise.all([
        queryClient.ensureQueryData(packageOptions(project, pkg)),
        queryClient.ensureQueryData(documentOptions(project, pkg, "meta")),
      ]);
    },
  }),
] as const;
const routeTree = rootRoute.addChildren(routes);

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
