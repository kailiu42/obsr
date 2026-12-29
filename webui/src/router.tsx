import {
  createRootRouteWithContext,
  createRoute,
  createRouter,
  lazyRouteComponent,
  redirect,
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
import { historySearch } from "./api/queries/history";
import { documentOptions } from "./api/queries/meta";
import { projectScmsyncOptions } from "./api/queries/scmsync";
import { yoctoRoleOptions } from "./api/queries/yocto";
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
import {
  packageListRequest,
  validatePackageListSearch,
} from "./pages/project/packageListSearch";
import {
  readPackagePageSize,
  type PackagePageSize,
} from "./pages/project/packagePageSizePreference";
import { ProjectRepositoriesPage } from "./pages/project/ProjectRepositoriesPage";
import { ProjectMonitorPage } from "./pages/project/ProjectMonitorPage";
import { PackageFlagsPage } from "./pages/package/PackageFlagsPage";
import { PackageOverviewPage } from "./pages/package/PackageOverviewPage";
import { PackageRevisionsPage } from "./pages/package/PackageRevisionsPage";
import { LiveBuildLogPage } from "./pages/package/LiveBuildLogPage";
import { withTabs } from "./components/ScrollableTabs";
import { isLayerProject } from "./pages/project/isLayerProject";

type AppRouterContext = {
  packagePagination: { unsaved?: { pathname: string; size: PackagePageSize } };
};

const rootRoute = createRootRouteWithContext<AppRouterContext>()({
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
  const [data, role] = await Promise.all([
    queryClient.ensureQueryData(packageOptions(params.project, params.package)),
    loadYoctoRole(params.project),
  ]);
  return { data, role };
}

async function loadYoctoRole(project: string) {
  const options = yoctoRoleOptions(project);
  await queryClient.prefetchQuery(options);
  return queryClient.getQueryData(options.queryKey)?.role;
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

function snapshotId(value: unknown) {
  const id =
    typeof value === "string" && /^\d+$/.test(value) ? Number(value) : value;
  return typeof id === "number" && Number.isSafeInteger(id) && id > 0
    ? id
    : undefined;
}

function sourcePath(value: unknown) {
  // Generated links preserve JSON-like names, but a hand-written URL
  // such as ?path=true can already have been decoded as a primitive.
  return typeof value === "boolean" || value === null
    ? String(value)
    : text(value);
}

type SourceAccessTab = "domains" | "credentials" | "egress";

const routes = [
  createRoute({ getParentRoute, path: "/", component: HomePage }),
  createRoute({
    getParentRoute,
    path: places.search.to,
    validateSearch: (
      s,
    ): { q?: string; kind?: "project" | "package"; page?: number } => {
      return {
        q: sourcePath(s.q)?.trim() || undefined,
        kind: s.kind === "package" ? "package" : undefined,
        page: snapshotId(s.page),
      };
    },
    component: lazyRouteComponent(
      () => import("./pages/SearchPage"),
      "SearchPage",
    ),
  }),
  createRoute({
    getParentRoute,
    path: "/monitor",
    component: lazyRouteComponent(
      () => import("./pages/MonitorPage"),
      "MonitorPage",
    ),
  }),
  createRoute({
    getParentRoute,
    path: "/about",
    component: lazyRouteComponent(
      () => import("./pages/SiteInfoPages"),
      "AboutPage",
    ),
  }),
  createRoute({
    getParentRoute,
    path: "/docs",
    component: lazyRouteComponent(
      () => import("./pages/SiteInfoPages"),
      "DocsPage",
    ),
  }),
  createRoute({
    getParentRoute,
    path: "/api-docs",
    component: lazyRouteComponent(
      () => import("./pages/SiteInfoPages"),
      "ApiDocsPage",
    ),
  }),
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
    path: "/admin/sources",
    validateSearch: (s): { tab?: SourceAccessTab } => ({
      tab:
        s.tab === "credentials" || s.tab === "egress" || s.tab === "domains"
          ? s.tab
          : undefined,
    }),
    component: lazyRouteComponent(
      () => import("./pages/admin/SourceAccessPage"),
      "SourceAccessPage",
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
      if (isLayerProject(await loadYoctoRole(project))) {
        throw redirect({ to: "/project/show/$project", params: { project } });
      }
      await queryClient.ensureQueryData(projectOptions(project));
    },
  }),
  createRoute({
    getParentRoute,
    path: "/projects/$project/packages/$package/files/new",
    component: withTabs(UploadFilesPage),
    loader: async ({ params }) => {
      if (isLayerProject((await loadPackage(params)).role)) {
        throw redirect({ to: "/package/show/$project/$package", params });
      }
    },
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
    path: places.allProjects.to,
    validateSearch: (search): { all?: unknown } => ({ all: search.all }),
    beforeLoad: ({ search, location }) => {
      throw redirect({
        to: places.projects.to,
        search,
        hash: location.hash,
        replace: true,
      });
    },
  }),
  createRoute({
    getParentRoute,
    path: places.projects.to,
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
    validateSearch: validatePackageListSearch,
    beforeLoad: async ({ location, params, search, context }) => {
      if (Object.hasOwn(location.search, "pageSize")) {
        throw redirect({
          to: "/project/show/$project",
          params,
          search: validatePackageListSearch(location.search),
          hash: location.hash,
          replace: true,
        });
      }
      const { project } = params;
      const { unsaved } = context.packagePagination;
      // Resolve the visit preference for each navigation, even at the same URL.
      const request = packageListRequest(
        search,
        unsaved?.pathname === location.pathname
          ? unsaved.size
          : readPackagePageSize(),
      );
      const [, , , role] = await Promise.all([
        queryClient.ensureQueryData(projectOptions(project)),
        queryClient.ensureQueryData(packagesOptions(project, request)),
        queryClient.prefetchQuery(projectScmsyncOptions(project)),
        loadYoctoRole(project),
      ]);
      if (role === "composition") {
        await queryClient.prefetchQuery(
          documentOptions(project, undefined, "yocto"),
        );
      }
      return { packageRequest: request };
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
    loader: async ({ params, deps }) => {
      const { project, package: pkg } = params;
      const { data, role } = await loadPackage(params);
      await Promise.all([
        data.permissions.source_access &&
          (role === "layer" || data.current || deps.rev !== undefined) &&
          queryClient.ensureQueryData(filesOptions(project, pkg, deps.rev)),
        !isLayerProject(role) &&
          queryClient.ensureQueryData(resultsOptions(project, pkg)),
      ]);
    },
  }),
  createRoute({
    getParentRoute,
    path: "/package/flags/$project/$package",
    component: withTabs(PackageFlagsPage),
    loader: async ({ params }) => {
      if (isLayerProject((await loadPackage(params)).role)) {
        throw redirect({ to: "/package/show/$project/$package", params });
      }
      await queryClient.ensureQueryData(projectOptions(params.project));
    },
  }),
  createRoute({
    getParentRoute,
    path: "/package/revisions/$project/$package",
    component: withTabs(PackageRevisionsPage),
    validateSearch: (
      search,
    ): {
      rev?: number;
      orev?: number;
      mode?: "diff" | "linkdiff";
    } => {
      const rev = snapshotId(search.rev);
      if (rev === undefined) return {};
      if (search.mode === "linkdiff") return { rev, mode: "linkdiff" };
      const orev =
        search.orev === 0 || search.orev === "0" ? 0 : snapshotId(search.orev);
      return { rev, orev };
    },
    loaderDeps: ({ search }) => ({ comparing: search.rev !== undefined }),
    loader: async ({ params, deps }) => {
      const { project, package: pkg } = params;
      const { data, role } = await loadPackage(params);
      if (isLayerProject(role)) {
        throw redirect({
          to: "/projects/$project/layer/snapshots",
          params: { project },
        });
      }
      if (data.permissions.source_access && !deps.comparing)
        await queryClient.ensureInfiniteQueryData(
          revisionsOptions(project, pkg),
        );
    },
  }),
  createRoute({
    getParentRoute,
    path: "/project/job_history/$project",
    validateSearch: historySearch,
    component: withTabs(
      lazyRouteComponent(
        () => import("./pages/project/JobHistoryPage"),
        "JobHistoryPage",
      ),
    ),
  }),
  createRoute({
    getParentRoute,
    path: "/package/build_history/$project/$package",
    validateSearch: historySearch,
    component: withTabs(
      lazyRouteComponent(
        () => import("./pages/package/BuildHistoryPage"),
        "BuildHistoryPage",
      ),
    ),
  }),
  createRoute({
    getParentRoute,
    path: "/package/live_build_log/$project/$package/$repository/$arch",
    component: withTabs(LiveBuildLogPage),
    validateSearch: (search): { jobId?: number; attempt?: number } => {
      if (search.jobId === undefined && search.attempt === undefined) return {};
      const jobId = snapshotId(search.jobId);
      const attempt =
        search.attempt === 0 || search.attempt === "0"
          ? 0
          : snapshotId(search.attempt);
      if (
        jobId === undefined ||
        attempt === undefined ||
        attempt > 2_147_483_647
      ) {
        throw new Error("Invalid archived build attempt.");
      }
      return { jobId, attempt };
    },
    loaderDeps: ({ search }) => ({ archive: search.jobId !== undefined }),
    loader: async ({ params, deps }) => {
      if (!deps.archive) await queryClient.ensureQueryData(logOptions(params));
    },
  }),
  createRoute({
    getParentRoute,
    path: "/projects/$project/prjconf",
    component: withTabs(lazyRouteComponent(editor, "ProjectConfigPage")),
    loader: async ({ params: { project } }) => {
      await Promise.all([
        queryClient.ensureQueryData(projectOptions(project)),
        loadYoctoRole(project),
        queryClient.ensureQueryData(
          documentOptions(project, undefined, "prjconf"),
        ),
      ]);
    },
  }),
  createRoute({
    getParentRoute,
    path: "/projects/$project/layer",
    validateSearch: (s): { snapshot?: number; path?: string } => ({
      snapshot: snapshotId(s.snapshot),
      path: sourcePath(s.path),
    }),
    loader: ({ params }) => loadYoctoRole(params.project),
    component: withTabs(
      lazyRouteComponent(
        () => import("./pages/layer/LayerBrowserPage"),
        "LayerBrowserPage",
      ),
    ),
  }),
  createRoute({
    getParentRoute,
    path: "/projects/$project/layer/snapshots",
    loader: ({ params }) => loadYoctoRole(params.project),
    component: withTabs(
      lazyRouteComponent(
        () => import("./pages/layer/LayerSnapshotsPage"),
        "LayerSnapshotsPage",
      ),
    ),
  }),
  createRoute({
    getParentRoute,
    path: "/projects/$project/layer/diff",
    validateSearch: (s): { from?: number; to?: number; path?: string } => ({
      from: snapshotId(s.from),
      to: snapshotId(s.to),
      path: sourcePath(s.path),
    }),
    loader: ({ params }) => loadYoctoRole(params.project),
    component: withTabs(
      lazyRouteComponent(
        () => import("./pages/layer/LayerDiffPage"),
        "LayerDiffPage",
      ),
    ),
  }),
  createRoute({
    getParentRoute,
    path: "/projects/$project/yocto",
    validateSearch: (s): { rev?: number | string } => ({
      rev: snapshotId(s.rev) ?? sourcePath(s.rev),
    }),
    loaderDeps: ({ search }) => ({ rev: search.rev }),
    loader: async ({ params: { project }, deps: { rev } }) => {
      await Promise.all([
        queryClient.ensureQueryData(projectOptions(project)),
        loadYoctoRole(project),
        queryClient.ensureQueryData(
          documentOptions(project, undefined, "yocto", text(rev)),
        ),
      ]);
    },
    component: withTabs(lazyRouteComponent(editor, "YoctoConfigPage")),
  }),
  createRoute({
    getParentRoute,
    path: "/projects/$project/yocto/revisions",
    loader: ({ params }) => loadYoctoRole(params.project),
    component: withTabs(
      lazyRouteComponent(
        () => import("./pages/project/YoctoRevisionsPage"),
        "YoctoRevisionsPage",
      ),
    ),
  }),
  createRoute({
    getParentRoute,
    path: "/projects/$project/yocto-builds",
    component: withTabs(
      lazyRouteComponent(
        () => import("./pages/yocto/CompositionPage"),
        "CompositionTargetsPage",
      ),
    ),
  }),
  createRoute({
    getParentRoute,
    path: "/projects/$project/yocto-builds/$repository/$arch",
    component: withTabs(
      lazyRouteComponent(
        () => import("./pages/yocto/CompositionPage"),
        "CompositionPage",
      ),
    ),
  }),
  createRoute({
    getParentRoute,
    path: "/projects/$project/yocto-builds/$repository/$arch/units/$unit",
    component: withTabs(
      lazyRouteComponent(() => import("./pages/yocto/UnitPage"), "UnitPage"),
    ),
  }),
  createRoute({
    getParentRoute,
    path: "/projects/$project/meta",
    component: withTabs(lazyRouteComponent(editor, "ProjectMetaPage")),
    loader: async ({ params: { project } }) => {
      await Promise.all([
        queryClient.ensureQueryData(projectOptions(project)),
        loadYoctoRole(project),
        queryClient.prefetchQuery(projectScmsyncOptions(project)),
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
        loadPackage({ project, package: pkg }),
        queryClient.ensureQueryData(documentOptions(project, pkg, "meta")),
      ]);
    },
  }),
] as const;
const routeTree = rootRoute.addChildren(routes);

export function createAppRouter(history?: RouterHistory) {
  const packagePagination: AppRouterContext["packagePagination"] = {};
  const router = createRouter({
    routeTree,
    history,
    context: { packagePagination },
    notFoundMode: "root",
    pathParamsAllowedCharacters: [":"],
    defaultErrorComponent: RouteErrorPage,
    scrollRestoration: true,
  });
  router.subscribe("onBeforeNavigate", ({ toLocation }) => {
    if (packagePagination.unsaved?.pathname !== toLocation.pathname) {
      delete packagePagination.unsaved;
    }
  });
  return router;
}
declare module "@tanstack/react-router" {
  interface Register {
    router: ReturnType<typeof createAppRouter>;
  }
}
