import { Link, useMatches, useParams } from "@tanstack/react-router";
import { places } from "./places";

export function Breadcrumbs() {
  const onProjectList = useMatches({
    select: (matches) => matches.at(-1)?.routeId === places.projects.to,
  });
  const { project, package: packageName } = useParams({ strict: false });

  return (
    <nav id="breadcrumbs" aria-label="Breadcrumb">
      <ol className="breadcrumb">
        <li className="breadcrumb-item">
          <Link to="/" activeOptions={{ exact: true, includeSearch: false }}>
            Home
          </Link>
        </li>
        {(onProjectList || project) && (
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
      </ol>
    </nav>
  );
}
