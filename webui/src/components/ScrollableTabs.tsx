import { Link, type RouteComponent, useParams } from "@tanstack/react-router";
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
  ["/package/revisions/$project/$package", "Revisions"],
  ["/package/roles/$project/$package", "Users & Roles"],
  ["/projects/$project/packages/$package/meta", "Meta"],
] as const;

export function withTabs(Page: RouteComponent): RouteComponent {
  function ResourceLayout() {
    const { project, package: pkg } = useParams({ strict: false });
    if (!project) throw new Error("Missing project");
    return (
      <>
        <PageHeading title={pkg ?? project} />
        <nav
          className="resource-tabs nav nav-tabs"
          aria-label={pkg ? "Package" : "Project"}
        >
          {pkg
            ? packageTabs.map(([to, label]) => (
                <Link
                  key={to}
                  className="nav-link"
                  to={to}
                  params={{ project, package: pkg }}
                  activeOptions={{ includeSearch: false }}
                >
                  {label}
                </Link>
              ))
            : projectTabs.map(([to, label]) => (
                <Link
                  key={to}
                  className="nav-link"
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
