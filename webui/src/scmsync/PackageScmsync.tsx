import { useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { problemMessage } from "../api/problemMessage";
import { projectScmsyncOptions } from "../api/queries/scmsync";
import { yoctoRoleOptions } from "../api/queries/yocto";
import { isLayerProject } from "../pages/project/isLayerProject";
import { ScmsyncSettings } from "./ScmsyncSettings";
import { ScmsyncDetails, ScmsyncStatus } from "./ScmsyncStatus";

export function PackageScmsync({
  project,
  pkg,
  view,
}: {
  project: string;
  pkg: string;
  view: "meta" | "overview";
}) {
  const role = useQuery(yoctoRoleOptions(project));
  const composition = role.data?.role === "composition";
  const parent = useQuery({
    ...projectScmsyncOptions(project),
    enabled: role.isSuccess && !composition,
  });
  if (composition) return null;

  const error = role.error ?? parent.data?.denied ?? parent.error;
  if (error)
    return (
      <p role="alert" className="browse-note browse-note-warning">
        Could not load source status: {problemMessage(error)}
      </p>
    );
  if (!role.isSuccess || !parent.isSuccess)
    return view === "meta" ? <p role="status">Loading source status…</p> : null;

  const source = parent.data.source;
  if (source || isLayerProject(role.data.role))
    return (
      <section className="tw:grid tw:min-w-0 tw:gap-3 tw:rounded-lg tw:border tw:border-border tw:bg-card tw:p-4">
        <h2 className="tw:m-0 tw:text-lg tw:font-semibold">
          Source synchronization
        </h2>
        <p className="tw:m-0 tw:text-sm">
          This package is synchronized from its project.{" "}
          <Link
            className="body-link"
            to="/project/show/$project"
            params={{ project }}
          >
            View project source
          </Link>
        </p>
        {source ? (
          <ScmsyncDetails source={source} />
        ) : (
          <p className="tw:m-0 tw:text-sm tw:text-muted-foreground">
            No Git source configured for this project.
          </p>
        )}
      </section>
    );

  // The Package endpoint reports direct registrations, including ones that
  // are dormant under a Project source. Do not observe them until ownership
  // is known, and unmount the draft and poll when the Project takes over.
  const key = JSON.stringify([project, pkg]);
  return view === "meta" ? (
    <ScmsyncSettings key={key} project={project} pkg={pkg} />
  ) : (
    <ScmsyncStatus key={key} project={project} pkg={pkg} />
  );
}
