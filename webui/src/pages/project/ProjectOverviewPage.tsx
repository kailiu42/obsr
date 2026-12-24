import { useQuery, useSuspenseQuery } from "@tanstack/react-query";
import { Link, useParams } from "@tanstack/react-router";
import { FolderPlus, LockKeyhole, PackagePlus } from "lucide-react";
import { useMemo, useRef, useState } from "react";
import type { Schema } from "../../api/client";
import { documentOptions } from "../../api/queries/meta";
import { packagesOptions, projectOptions } from "../../api/queries/projects";
import { yoctoRoleOptions } from "../../api/queries/yocto";
import { useSession } from "../../auth";
import { ProjectBuildResults } from "../../build/BuildResultsBox";
import { RebuildButton } from "../../build/RebuildButton";
import { useProjectResultsStream } from "../../build/useResultsStream";
import { DeleteResourceDialog } from "../../components/DeleteResourceDialog";
import { Badge } from "../../components/ui/badge";
import { buttonVariants } from "../../components/ui/button";
import { Card, CardContent } from "../../components/ui/card";
import { Input } from "../../components/ui/input";
import { VirtualTable } from "../../components/VirtualTable";
import { ScmsyncStatus } from "../../scmsync/ScmsyncStatus";
import { useCreationReturnFocus } from "../CreationDialog";
import { isLayerProject } from "./isLayerProject";
import { PackageBuildStatus } from "./PackageBuildStatus";
import { isKirkstone, kirkstoneAdvisory } from "./yoctoRelease";

type PackageItem = Schema["SourceSummary"];

function Packages({
  project,
  results,
}: {
  project: string;
  results: ReturnType<typeof useProjectResultsStream>["data"];
}) {
  const {
    data: { items },
  } = useSuspenseQuery(packagesOptions(project));
  const [filter, setFilter] = useState("");
  const query = filter.trim().toLowerCase();
  const rows = useMemo(
    () =>
      query
        ? items.filter(
            ({ name, title }) =>
              name.toLowerCase().includes(query) ||
              title.toLowerCase().includes(query),
          )
        : items,
    [items, query],
  );
  const columns = useMemo(
    () => [
      {
        header: "Package",
        cell: ({ name }: PackageItem) => (
          <Link
            className="body-link"
            to="/package/show/$project/$package"
            params={{ project, package: name }}
          >
            {name}
          </Link>
        ),
      },
      { header: "Title", cell: ({ title }: PackageItem) => title },
      ...(results?.targets.length
        ? [
            {
              header: "Status",
              cell: ({ name }: PackageItem) => {
                const index = results.rowIndex.get(name);
                return (
                  <PackageBuildStatus
                    project={project}
                    row={index === undefined ? undefined : results.rows[index]}
                    targets={results.targets}
                  />
                );
              },
            },
          ]
        : []),
    ],
    [project, results],
  );

  return (
    <section className="core-panel browse-panel browse-packages">
      <div className="browse-panel-head">
        <h2 tabIndex={-1} data-create-return>
          Packages
        </h2>
        {items.length > 0 ? (
          <search className="core-toolbar">
            <label htmlFor="package-filter">Filter packages</label>
            <Input
              type="search"
              id="package-filter"
              className="browse-filter"
              value={filter}
              onChange={(event) => setFilter(event.target.value)}
            />
            <span role="status" className="core-muted browse-status">
              {rows.length} of {items.length}
            </span>
          </search>
        ) : (
          <p className="core-muted browse-empty">
            This project has no packages.
          </p>
        )}
        {items.length > 0 && !rows.length && (
          <p className="core-muted browse-empty">No matching packages.</p>
        )}
      </div>
      {rows.length > 0 && (
        <VirtualTable label="Packages" data={rows} columns={columns} />
      )}
    </section>
  );
}

export function ProjectOverviewPage() {
  const { project } = useParams({ from: "/project/show/$project" });
  const { data } = useSuspenseQuery(projectOptions(project));
  const { data: session } = useSession();
  const { data: yocto } = useQuery(yoctoRoleOptions(project));
  const layer = isLayerProject(yocto?.role);
  const results = useProjectResultsStream(project, !layer);
  const { data: config, isSuccess: configReadable } = useQuery({
    ...documentOptions(project, undefined, "yocto"),
    enabled: yocto?.role === "composition",
  });
  const {
    create_package,
    create_subproject,
    rebuild,
    delete: canDelete,
  } = data.permissions;
  const signedIn = Boolean(session?.user);
  const canCreatePackage = !layer && create_package;
  const canRebuild = !layer && rebuild;
  const showActions =
    signedIn &&
    (canCreatePackage || create_subproject || canRebuild || canDelete);
  const root = useRef<HTMLDivElement>(null);
  useCreationReturnFocus(root, "overview");
  return (
    <div className="core-page core-browse" ref={root}>
      {(data.title || data.description || data.locked) && (
        <Card className="core-panel browse-intro" size="sm">
          <CardContent>
            {(data.title || data.locked) && (
              <div className="core-header">
                {data.title && <h2>{data.title}</h2>}
                {data.locked && (
                  <Badge variant="outline" className="browse-lock">
                    <LockKeyhole aria-hidden="true" />
                    This project is locked.
                  </Badge>
                )}
              </div>
            )}
            {data.description && (
              <p className="core-muted browse-description">
                {data.description}
              </p>
            )}
          </CardContent>
        </Card>
      )}
      {configReadable && isKirkstone(config.content) && (
        <p className="core-panel browse-note browse-note-warning">
          {kirkstoneAdvisory}
        </p>
      )}
      <ScmsyncStatus key={project} project={project} />
      {showActions && (
        <div className="core-toolbar">
          {canCreatePackage && (
            <Link
              className={buttonVariants()}
              data-slot="button"
              data-create-trigger="package"
              to="/package/new/$project"
              params={{ project }}
            >
              <PackagePlus aria-hidden="true" />
              Create Package
            </Link>
          )}
          {create_subproject && (
            <Link
              className={buttonVariants({ variant: "outline" })}
              data-slot="button"
              data-create-trigger="subproject"
              to="/project/new"
              search={{ namespace: project }}
            >
              <FolderPlus aria-hidden="true" />
              Create Subproject
            </Link>
          )}
          <RebuildButton
            key={`rebuild/${project}`}
            project={project}
            canRebuild={canRebuild ?? false}
          />
          <DeleteResourceDialog
            key={`delete/${project}`}
            project={project}
            canDelete={canDelete === true}
          />
        </div>
      )}
      <div className={layer ? "browse-stack" : "browse-overview"}>
        {!layer && (
          <Card className="core-panel browse-results" size="sm">
            <ProjectBuildResults project={project} stream={results} />
          </Card>
        )}
        <Packages
          key={project}
          project={project}
          results={layer ? undefined : results.data}
        />
      </div>
    </div>
  );
}
