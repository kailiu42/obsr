import {
  createRootRoute,
  createRoute,
  createRouter,
  lazyRouteComponent,
  useNavigate,
  useParams,
  useSearch,
  type RouterHistory,
  type SearchSchemaInput,
} from "@tanstack/react-router";
import type { ReactElement } from "react";
import { queryClient, sessionOptions } from "./api/client";
import { architecturesOptions } from "./api/queries/create";
import { NewProjectPage } from "./pages/project/NewProjectPage";
import { NewPackagePage } from "./pages/package/NewPackagePage";
import { UploadFilesPage } from "./pages/package/UploadFilesPage";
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
import { binariesOptions } from "./api/queries/binaries";
import { rolesOptions } from "./api/queries/assignments";
import { logOptions } from "./api/queries/logs";
import { documentOptions } from "./api/queries/meta";
import { AppShell } from "./layout/AppShell";
import { places } from "./layout/places";
import { HomePage } from "./pages/BuildPages";
import {
  NotFoundPage,
  RootErrorPage,
  RouteErrorPage,
} from "./pages/ErrorPages";
import { ProjectListPage } from "./pages/project/ProjectListPage";
import {
  parseProjectListAll,
  readProjectListPreference,
} from "./pages/project/projectListPreference";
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
const roles = withTabs(
  lazyRouteComponent(() => import("./pages/RolesPage"), "RolesPage"),
);
const sourceFile = withTabs(
  lazyRouteComponent(() => import("./editor/SourceFilePage"), "SourceFilePage"),
);
const resourcesPath = "/package/resources/$project/$package";
const ResourcesPage = lazyRouteComponent(
  () => import("./pages/package/ResourcesPage"),
  "ResourcesPage",
);
function ResourcesRoute(): ReactElement {
  const { project, package: pkg } = useParams({ from: resourcesPath });
  const { repository, arch } = useSearch({ from: resourcesPath });
  const navigate = useNavigate({ from: resourcesPath });
  return (
    <ResourcesPage
      project={project}
      pkg={pkg}
      repository={repository}
      arch={arch}
      onTargetChange={(repository, arch) => {
        void navigate({ to: resourcesPath, search: { repository, arch } });
      }}
    />
  );
}
ResourcesRoute.preload = () => ResourcesPage.preload?.();
const packageResources = withTabs(ResourcesRoute);

async function loadPackage(params: { project: string; package: string }) {
  await queryClient.ensureQueryData(
    packageOptions(params.project, params.package),
  );
}
function text(value: unknown) {
  return typeof value === "string" || typeof value === "number"
    ? String(value)
    : undefined;
}

function revisionSearch(s: SearchSchemaInput & { rev?: number | string }): {
  rev?: string;
} {
  return { rev: text(s.rev) };
}

const routes = [
  createRoute({ getParentRoute, path: "/", component: HomePage }),
  createRoute({
    getParentRoute,
    path: places.components.to,
    component: lazyRouteComponent(
      () => import("./pages/ComponentsPage"),
      "ComponentsPage",
    ),
  }),
  createRoute({
    getParentRoute,
    path: "/admin/configuration",
    component: lazyRouteComponent(
      () => import("./pages/admin/ConfigurationPage"),
      "ConfigurationPage",
    ),
  }),
  createRoute({
    getParentRoute,
    path: "/admin/workers",
    component: lazyRouteComponent(
      () => import("./pages/admin/WorkerMonitorPage"),
      "WorkerMonitorPage",
    ),
  }),
  createRoute({
    getParentRoute,
    path: "/admin/resources",
    component: lazyRouteComponent(
      () => import("./pages/admin/ResourceSizingPage"),
      "ResourceSizingPage",
    ),
  }),
  createRoute({
    getParentRoute,
    path: "/project/key/$project",
    component: withTabs(
      lazyRouteComponent(
        () => import("./pages/project/ProjectKeyPage"),
        "ProjectKeyPage",
      ),
    ),
  }),
  createRoute({
    getParentRoute,
    path: "/project/roles/$project",
    component: roles,
    loader: async ({ params: { project } }) => {
      await Promise.all([
        queryClient.ensureQueryData(projectOptions(project)),
        queryClient.ensureQueryData(rolesOptions(project)),
      ]);
    },
  }),
  createRoute({
    getParentRoute,
    path: "/package/roles/$project/$package",
    component: roles,
    loader: async ({ params }) => {
      await Promise.all([
        loadPackage(params),
        queryClient.ensureQueryData(
          rolesOptions(params.project, params.package),
        ),
      ]);
    },
  }),
  createRoute({
    getParentRoute,
    path: "/package/binaries/$project/$package/$repository/$arch",
    component: withTabs(
      lazyRouteComponent(
        () => import("./pages/package/BinariesPage"),
        "BinariesPage",
      ),
    ),
    loader: async ({ params }) => {
      await queryClient.ensureQueryData(binariesOptions(params));
    },
  }),
  createRoute({
    getParentRoute,
    path: resourcesPath,
    component: packageResources,
    validateSearch: (s): { repository?: string; arch?: string } => ({
      repository: text(s.repository),
      arch: text(s.arch),
    }),
    loader: async ({ params }) => {
      await queryClient.ensureQueryData(projectOptions(params.project));
    },
  }),
  createRoute({
    getParentRoute,
    path: "/project/new",
    component: NewProjectPage,
    validateSearch: (s): { namespace?: string } => ({
      namespace: text(s.namespace),
    }),
    loaderDeps: ({ search }) => ({ namespace: search.namespace }),
    loader: async ({ deps: { namespace } }) => {
      const { user } = await queryClient.ensureQueryData(sessionOptions);
      if (!user) return;
      if (namespace) {
        const parent = await queryClient.ensureQueryData(
          projectOptions(namespace),
        );
        if (!parent.permissions.create_subproject) return;
      }
      await queryClient.prefetchQuery(architecturesOptions());
    },
  }),
  createRoute({
    getParentRoute,
    path: "/package/new/$project",
    component: withTabs(NewPackagePage),
    loader: async ({ params: { project } }) => {
      await queryClient.ensureQueryData(projectOptions(project));
    },
  }),
  createRoute({
    getParentRoute,
    path: "/projects/$project/packages/$package/files/new",
    component: withTabs(UploadFilesPage),
    loader: ({ params }) => loadPackage(params),
  }),
  createRoute({
    getParentRoute,
    path: "/projects/$project/packages/$package/files/$filename",
    component: sourceFile,
    validateSearch: revisionSearch,
    loader: ({ params }) => loadPackage(params),
  }),
  // A source named "new" would otherwise open the upload form.
  createRoute({
    getParentRoute,
    path: "/projects/$project/packages/$package/files/show/$filename",
    component: sourceFile,
    validateSearch: revisionSearch,
    loader: ({ params }) => loadPackage(params),
  }),
  createRoute({
    getParentRoute,
    path: "/project",
    component: ProjectListPage,
    validateSearch: (search): { all?: unknown } => ({ all: search.all }),
    loaderDeps: ({ search }) => ({ all: parseProjectListAll(search.all) }),
    loader: async ({ deps: { all } }) => {
      await queryClient.ensureInfiniteQueryData(
        projectsOptions("", all ?? readProjectListPreference()),
      );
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
    validateSearch: revisionSearch,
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
