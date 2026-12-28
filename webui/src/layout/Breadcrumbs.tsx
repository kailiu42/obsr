import { Link, useMatches, useParams } from "@tanstack/react-router";
import { sourcePackageName } from "../build/sourcePackage";
import {
  Breadcrumb,
  BreadcrumbItem,
  BreadcrumbList,
  BreadcrumbPage,
  BreadcrumbSeparator,
} from "../components/ui/breadcrumb";
import { places } from "./places";

const sections: Record<string, string> = {
  [places.components.to]: places.components.label,
  [places.search.to]: places.search.label,
  "/monitor": "Monitor",
  "/about": "About",
  "/docs": "Documentation",
  "/api-docs": "API Documentation",
  "/admin/configuration": "Site Configuration",
  "/admin/workers": "Worker Monitor",
  "/admin/resources": "Resource Sizing",
  "/admin/sources": "Source Access",
  "/project/key/$project": "Signing Key",
  "/project/roles/$project": "Users & Roles",
  "/package/roles/$project/$package": "Users & Roles",
  "/package/binaries/$project/$package/$repository/$arch": "Binaries",
  "/package/resources/$project/$package": "Resources",
  "/package/flags/$project/$package": "Flags",
  "/project/new": "Create Project",
  "/package/new/$project": "Create Package",
  "/projects/$project/packages/$package/files/new": "Add File",
  "/repositories/$project": "Repositories",
  "/project/monitor/$project": "Monitor",
  "/project/job_history/$project": "Job History",
  "/projects/$project/prjconf": "Project Config",
  "/projects/$project/layer": "Source",
  "/projects/$project/layer/snapshots": "Snapshots",
  "/projects/$project/layer/diff": "Snapshot Diff",
  "/projects/$project/yocto": "Yocto Config",
  "/projects/$project/yocto/revisions": "Yocto Revisions",
  "/projects/$project/meta": "Meta",
  "/projects/$project/packages/$package/meta": "Meta",
  "/package/revisions/$project/$package": "Revisions",
  "/package/build_history/$project/$package": "Build History",
  "/package/live_build_log/$project/$package/$repository/$arch": "Build Log",
};

export function Breadcrumbs() {
  const route = useMatches({
    select: (matches) => matches.at(-1)?.routeId,
  });
  const { project, package: name, filename } = useParams({ strict: false });
  const packageName = name && sourcePackageName(name);
  const section = filename ?? (route && sections[route]);

  return (
    <Breadcrumb id="breadcrumbs" aria-label="Breadcrumb">
      <BreadcrumbList className="shell-breadcrumbs">
        <BreadcrumbItem>
          <Link to="/" activeOptions={{ exact: true, includeSearch: false }}>
            Home
          </Link>
        </BreadcrumbItem>
        {(route === places.projects.to ||
          route === "/project/new" ||
          project) && (
          <>
            <BreadcrumbSeparator />
            <BreadcrumbItem>
              <Link
                to={places.projects.to}
                activeOptions={{ exact: true, includeSearch: false }}
              >
                {places.projects.label}
              </Link>
            </BreadcrumbItem>
          </>
        )}
        {project && (
          <>
            <BreadcrumbSeparator />
            <BreadcrumbItem>
              <Link
                to="/project/show/$project"
                params={{ project }}
                activeOptions={{ exact: true, includeSearch: false }}
              >
                {project}
              </Link>
            </BreadcrumbItem>
          </>
        )}
        {project && packageName && (
          <>
            <BreadcrumbSeparator />
            <BreadcrumbItem>
              <Link
                to="/package/show/$project/$package"
                params={{ project, package: packageName }}
                activeOptions={{ exact: true, includeSearch: false }}
              >
                {packageName}
              </Link>
            </BreadcrumbItem>
          </>
        )}
        {section && (
          <>
            <BreadcrumbSeparator />
            <BreadcrumbItem>
              <BreadcrumbPage>{section}</BreadcrumbPage>
            </BreadcrumbItem>
          </>
        )}
      </BreadcrumbList>
    </Breadcrumb>
  );
}
