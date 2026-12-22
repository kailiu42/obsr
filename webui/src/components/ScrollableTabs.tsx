import {
  Link,
  type RouteComponent,
  useMatches,
  useParams,
} from "@tanstack/react-router";
import { sourcePackageName } from "../build/sourcePackage";
import { PageHeading } from "../pages/PageHeading";

const projectTabs = [
  ["/project/show/$project", "Overview"],
  ["/project/monitor/$project", "Monitor"],
  ["/repositories/$project", "Repositories"],
  ["/project/roles/$project", "Users & Roles"],
  ["/project/key/$project", "Signing Key"],
  ["/projects/$project/prjconf", "Project Config"],
  ["/projects/$project/meta", "Meta"],
] as const;
const packageTabs = [
  ["/package/show/$project/$package", "Overview"],
  ["/package/resources/$project/$package", "Resources"],
  ["/package/revisions/$project/$package", "Revisions"],
  ["/package/roles/$project/$package", "Users & Roles"],
  ["/projects/$project/packages/$package/meta", "Meta"],
] as const;

export function withTabs(Page: RouteComponent): RouteComponent {
  function ResourceLayout() {
    const { project, package: name } = useParams({ strict: false });
    const route = useMatches({ select: (matches) => matches.at(-1)?.routeId });
    if (!project) throw new Error("Missing project");
    const pkg = name && sourcePackageName(name);
    return (
      <>
        <PageHeading title={name ?? project} />
        <nav className="resource-tabs" aria-label={pkg ? "Package" : "Project"}>
          {pkg
            ? packageTabs.map(([to, label]) => (
                <Link
                  key={to}
                  to={to}
                  params={{ project, package: pkg }}
                  aria-current={route === to ? "page" : undefined}
                  activeOptions={{ includeSearch: false }}
                >
                  {label}
                </Link>
              ))
            : projectTabs.map(([to, label]) => (
                <Link
                  key={to}
                  to={to}
                  params={{ project }}
                  activeOptions={{ includeSearch: false }}
                >
                  {label}
                </Link>
              ))}
        </nav>
        <Page />
      </>
    );
  }

  // Let the router load the lazy page alongside its data.
  ResourceLayout.preload = () => Page.preload?.();
  return ResourceLayout;
}
