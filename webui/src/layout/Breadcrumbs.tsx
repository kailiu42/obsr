import { Link, useMatches, useParams } from "@tanstack/react-router";
import { sourcePackageName } from "../build/sourcePackage";
import { places } from "./places";

const sections: Record<string, string> = {
  "/admin/configuration": "Site Configuration",
  "/admin/workers": "Worker Monitor",
  "/project/key/$project": "Signing Key",
  "/project/roles/$project": "Users & Roles",
  "/package/roles/$project/$package": "Users & Roles",
  "/package/binaries/$project/$package/$repository/$arch": "Binaries",
  "/project/new": "Create Project",
  "/package/new/$project": "Create Package",
  "/projects/$project/packages/$package/files/new": "Add File",
  "/repositories/$project": "Repositories",
  "/project/monitor/$project": "Monitor",
  "/projects/$project/prjconf": "Project Config",
  "/projects/$project/meta": "Meta",
  "/projects/$project/packages/$package/meta": "Meta",
  "/package/revisions/$project/$package": "Revisions",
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
    <nav id="breadcrumbs" aria-label="Breadcrumb">
      <ol className="breadcrumb">
        <li className="breadcrumb-item">
          <Link to="/" activeOptions={{ exact: true, includeSearch: false }}>
            Home
          </Link>
        </li>
        {(route === places.projects.to ||
          route === "/project/new" ||
          project) && (
          <li className="breadcrumb-item">
            <Link
              to={places.projects.to}
              activeOptions={{ exact: true, includeSearch: false }}
            >
              {places.projects.label}
            </Link>
          </li>
        )}
        {project && (
          <li className="breadcrumb-item">
            <Link
              to="/project/show/$project"
              params={{ project }}
              activeOptions={{ exact: true, includeSearch: false }}
            >
              {project}
            </Link>
          </li>
        )}
        {project && packageName && (
          <li className="breadcrumb-item">
            <Link
              to="/package/show/$project/$package"
              params={{ project, package: packageName }}
              activeOptions={{ exact: true, includeSearch: false }}
            >
              {packageName}
            </Link>
          </li>
        )}
        {section && (
          <li className="breadcrumb-item" aria-current="page">
            {section}
          </li>
        )}
      </ol>
    </nav>
  );
}
