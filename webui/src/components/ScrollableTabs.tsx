import { useQuery } from "@tanstack/react-query";
import {
  Link,
  type RouteComponent,
  useMatches,
  useParams,
} from "@tanstack/react-router";
import { yoctoRoleOptions } from "../api/queries/yocto";
import { sourcePackageName } from "../build/sourcePackage";
import { PageHeading } from "../pages/PageHeading";
import { isLayerProject } from "../pages/project/isLayerProject";

const metaTab = ["/projects/$project/meta", "Meta"] as const;
const projectRolesTab = ["/project/roles/$project", "Users & Roles"] as const;
const packageOverviewTab = [
  "/package/show/$project/$package",
  "Overview",
] as const;
const packageManagementTabs = [
  ["/package/roles/$project/$package", "Users & Roles"],
  ["/projects/$project/packages/$package/meta", "Meta"],
] as const;
const projectTabs = [
  ["/project/show/$project", "Overview"],
  ["/project/monitor/$project", "Monitor"],
  ["/project/job_history/$project", "Job History"],
  ["/repositories/$project", "Repositories & Flags"],
  projectRolesTab,
  ["/project/key/$project", "Signing Key"],
  ["/projects/$project/prjconf", "Project Config"],
] as const;
const standardTabs = [...projectTabs, metaTab] as const;
const packageTabs = [
  packageOverviewTab,
  ["/package/resources/$project/$package", "Resources"],
  ["/package/revisions/$project/$package", "Revisions"],
  ["/package/build_history/$project/$package", "Build History"],
  ["/package/flags/$project/$package", "Flags"],
  ...packageManagementTabs,
] as const;
const layerPackageTabs = [
  packageOverviewTab,
  ...packageManagementTabs,
] as const;
const layerTabs = [
  ["/project/show/$project", "Overview"],
  ["/projects/$project/layer", "Source"],
  ["/projects/$project/layer/snapshots", "Snapshots"],
  projectRolesTab,
  metaTab,
] as const;
const compositionTabs = [
  ...projectTabs,
  ["/projects/$project/yocto", "Yocto Config"],
  metaTab,
] as const;

export function withTabs(Page: RouteComponent): RouteComponent {
  function ResourceLayout() {
    const { project, package: name } = useParams({ strict: false });
    const route = useMatches({ select: (matches) => matches.at(-1)?.routeId });
    if (!project) throw new Error("Missing project");
    return <ProjectTabs project={project} name={name} route={route} />;
  }

  function ProjectTabs({
    project,
    name,
    route,
  }: {
    project: string;
    name?: string;
    route?: string;
  }) {
    const { data, isError } = useQuery(yoctoRoleOptions(project));
    const role = isError ? null : data?.role;
    const layer = isLayerProject(role);
    const tabs = layer
      ? layerTabs
      : role === "composition"
        ? compositionTabs
        : standardTabs;
    const pkg = name && sourcePackageName(name);
    return (
      <>
        <PageHeading title={name ?? project} />
        <nav className="resource-tabs" aria-label={pkg ? "Package" : "Project"}>
          {pkg ? (
            <>
              {(layer ? layerPackageTabs : packageTabs).map(([to, label]) => (
                <Link
                  key={to}
                  to={to}
                  params={{ project, package: pkg }}
                  aria-current={route === to ? "page" : undefined}
                  activeOptions={{ includeSearch: false }}
                >
                  {label}
                </Link>
              ))}
              {layer && (
                <Link
                  to="/projects/$project/layer/snapshots"
                  params={{ project }}
                >
                  Snapshots
                </Link>
              )}
            </>
          ) : (
            tabs.map(([to, label]) => (
              <Link
                key={to}
                to={to}
                params={{ project }}
                activeOptions={{
                  exact: to === "/projects/$project/layer",
                  includeSearch: false,
                }}
              >
                {label}
              </Link>
            ))
          )}
        </nav>
        <Page />
      </>
    );
  }

  // Let the router load the lazy page alongside its data.
  ResourceLayout.preload = () => Page.preload?.();
  return ResourceLayout;
}
