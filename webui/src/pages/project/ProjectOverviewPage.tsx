import { useSuspenseQuery } from "@tanstack/react-query";
import { Link, useParams } from "@tanstack/react-router";
import { FolderPlus, LockKeyhole, PackagePlus } from "lucide-react";
import { useMemo, useRef, useState } from "react";
import type { Schema } from "../../api/client";
import { packagesOptions, projectOptions } from "../../api/queries/projects";
import { useSession } from "../../auth";
import { BuildResultsBox } from "../../build/BuildResultsBox";
import { RebuildButton } from "../../build/RebuildButton";
import { DeleteResourceDialog } from "../../components/DeleteResourceDialog";
import { Badge } from "../../components/ui/badge";
import { buttonVariants } from "../../components/ui/button";
import { Card, CardContent } from "../../components/ui/card";
import { Input } from "../../components/ui/input";
import { VirtualTable } from "../../components/VirtualTable";
import { useCreationReturnFocus } from "../CreationDialog";

type PackageItem = Schema["SourceSummary"];

function Packages({ project }: { project: string }) {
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
            className="core-link"
            to="/package/show/$project/$package"
            params={{ project, package: name }}
          >
            {name}
          </Link>
        ),
      },
      { header: "Title", cell: ({ title }: PackageItem) => title },
    ],
    [project],
  );

  return (
    <section className="core-panel browse-panel">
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
  const {
    create_package,
    create_subproject,
    rebuild,
    delete: canDelete,
  } = data.permissions;
  const signedIn = Boolean(session?.user);
  const showActions =
    signedIn && (create_package || create_subproject || rebuild || canDelete);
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
      <div className="core-toolbar" hidden={!showActions}>
        {signedIn && create_package && (
          <Link
            className={buttonVariants({ className: "core-primary-link" })}
            data-slot="button"
            data-create-trigger="package"
            to="/package/new/$project"
            params={{ project }}
          >
            <PackagePlus aria-hidden="true" />
            Create Package
          </Link>
        )}
        {signedIn && create_subproject && (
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
        {signedIn && (
          <RebuildButton
            key={`rebuild/${project}`}
            project={project}
            canRebuild={rebuild ?? false}
          />
        )}
        <DeleteResourceDialog
          key={`delete/${project}`}
          project={project}
          canDelete={signedIn && canDelete === true}
        />
      </div>
      <div className="browse-overview">
        <Card className="core-panel browse-results" size="sm">
          <BuildResultsBox project={project} />
        </Card>
        <Packages key={project} project={project} />
      </div>
    </div>
  );
}
