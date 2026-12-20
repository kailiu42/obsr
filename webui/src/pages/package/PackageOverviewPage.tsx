import { useSuspenseQuery } from "@tanstack/react-query";
import { Link, useParams, useSearch } from "@tanstack/react-router";
import { FilePlus } from "lucide-react";
import { filesOptions, packageOptions } from "../../api/queries/packages";
import { useSession } from "../../auth";
import { BuildResultsBox } from "../../build/BuildResultsBox";
import { RebuildButton } from "../../build/RebuildButton";
import { DeleteResourceDialog } from "../../components/DeleteResourceDialog";
import { buttonVariants } from "../../components/ui/button";
import { Card, CardContent } from "../../components/ui/card";
import { DeleteFileButton } from "./DeleteFileButton";
import { SourceServices } from "./SourceServices";

const from = "/package/show/$project/$package";
const modified = new Intl.DateTimeFormat(undefined, {
  dateStyle: "medium",
  timeStyle: "short",
});
const bytes = new Intl.NumberFormat();

function SourceTime({ seconds }: { seconds: number }) {
  const date = new Date(seconds * 1000);
  return <time dateTime={date.toISOString()}>{modified.format(date)}</time>;
}

function SourceFiles({
  canEdit: editable,
  baseRev,
}: {
  canEdit: boolean;
  baseRev: number;
}) {
  const params = useParams({ from });
  const { rev } = useSearch({ from });
  const { data } = useSuspenseQuery(
    filesOptions(params.project, params.package, rev),
  );
  // The listing and package can refetch independently. Never delete a
  // version the user hasn't seen.
  const canEdit = editable && data.rev === String(baseRev);
  const selectedRev = rev === undefined ? undefined : (data.rev ?? rev);
  const fileSearch = {
    rev:
      selectedRev && /^\d+$/.test(selectedRev)
        ? Number(selectedRev)
        : selectedRev,
  };
  return (
    <>
      {rev !== undefined && (
        <p className="browse-note">
          Showing revision {data.rev ?? rev}.{" "}
          <Link className="core-link" to={from} params={params} search={{}}>
            View latest files
          </Link>
        </p>
      )}
      {data.files.length ? (
        <div
          className="core-scroll"
          tabIndex={0}
          role="region"
          aria-label="Source files"
        >
          <table className="core-table browse-files">
            <caption className="visually-hidden">
              {data.rev === null
                ? "Source files"
                : `Source files at revision ${data.rev}`}
            </caption>
            <thead>
              <tr>
                <th scope="col">File</th>
                <th scope="col" className="browse-bytes">
                  Bytes
                </th>
                <th scope="col">Modified</th>
                <th scope="col">MD5</th>
                {canEdit && <th scope="col">Actions</th>}
              </tr>
            </thead>
            <tbody>
              {data.files.map((file) => (
                <tr key={file.name}>
                  <th scope="row">
                    <Link
                      className="core-link"
                      to={
                        file.name.toLowerCase() === "new"
                          ? "/projects/$project/packages/$package/files/show/$filename"
                          : "/projects/$project/packages/$package/files/$filename"
                      }
                      params={{ ...params, filename: file.name }}
                      search={fileSearch}
                    >
                      {file.name}
                    </Link>
                  </th>
                  <td className="browse-bytes">{bytes.format(file.size)}</td>
                  <td>
                    <SourceTime seconds={file.mtime} />
                  </td>
                  <td className="browse-md5">{file.md5}</td>
                  {rev === undefined && (
                    <td hidden={!canEdit}>
                      <DeleteFileButton
                        project={params.project}
                        pkg={params.package}
                        filename={file.name}
                        baseRev={baseRev}
                        canDelete={canEdit}
                      />
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <p className="core-muted browse-empty browse-files-empty">
          No files in this revision.
        </p>
      )}
    </>
  );
}

export function PackageOverviewPage() {
  const { project, package: pkg } = useParams({ from });
  const { rev } = useSearch({ from });
  const {
    data: {
      title,
      description,
      current,
      linkinfo,
      permissions: {
        source_access: sourceAccess,
        edit_sources,
        rebuild,
        delete: canDelete,
      },
    },
  } = useSuspenseQuery(packageOptions(project, pkg));
  const { data: session } = useSession();
  const login = session?.user?.login ?? null;
  const canEdit = Boolean(
    session?.user && sourceAccess && edit_sources && rev === undefined,
  );
  const showActions =
    session?.user && (canEdit || (rev === undefined && rebuild) || canDelete);
  return (
    <div className="core-page core-browse">
      {(title || description) && (
        <Card className="core-panel browse-intro" size="sm">
          <CardContent>
            {title && <h2>{title}</h2>}
            {description && (
              <p className="core-muted browse-description">{description}</p>
            )}
          </CardContent>
        </Card>
      )}
      {sourceAccess && linkinfo && (
        <p
          className={`browse-source-link browse-note${linkinfo.error ? " browse-note-warning" : ""}`}
        >
          {linkinfo.project && linkinfo.package ? (
            <>
              Linked to{" "}
              <Link
                className="core-link"
                to={from}
                params={{
                  project: linkinfo.project,
                  package: linkinfo.package,
                }}
                search={{ rev: linkinfo.rev ?? undefined }}
              >
                {linkinfo.project}/{linkinfo.package}
                {linkinfo.rev && ` at revision ${linkinfo.rev}`}
              </Link>
            </>
          ) : (
            "Source link"
          )}
          {linkinfo.error && `: ${linkinfo.error}`}
        </p>
      )}
      <div className="core-toolbar" hidden={!showActions}>
        {canEdit && (
          <Link
            className={buttonVariants({ className: "core-primary-link" })}
            data-slot="button"
            to="/projects/$project/packages/$package/files/new"
            params={{ project, package: pkg }}
          >
            <FilePlus aria-hidden="true" />
            Add File
          </Link>
        )}
        {session?.user && rev === undefined && (
          <RebuildButton
            key={`${project}/${pkg}`}
            project={project}
            pkg={pkg}
            canRebuild={rebuild ?? false}
          />
        )}
        <DeleteResourceDialog
          key={`delete/${project}/${pkg}`}
          project={project}
          pkg={pkg}
          canDelete={Boolean(session?.user) && canDelete === true}
        />
      </div>
      <div className="browse-overview">
        <Card className="core-panel browse-results" size="sm">
          <BuildResultsBox project={project} pkg={pkg} />
        </Card>
        <div className="browse-stack">
          <section className="core-panel browse-panel">
            <div className="browse-panel-head">
              <h2>Source Files</h2>
              {!sourceAccess ? (
                <p className="core-muted">
                  Access to this package's source is restricted.
                </p>
              ) : current ? (
                <p className="core-muted browse-status">
                  Current revision: <strong>{current.rev}</strong>
                  {current.version && ` (version ${current.version})`} by{" "}
                  {current.user}
                  {" on "}
                  <SourceTime seconds={current.time} />
                </p>
              ) : rev === undefined ? (
                <p className="core-muted browse-empty">
                  This package has no revisions.
                </p>
              ) : null}
            </div>
            {sourceAccess && (current || rev !== undefined) && (
              <SourceFiles
                key={`${project}/${pkg}`}
                canEdit={canEdit}
                baseRev={current?.rev ?? 0}
              />
            )}
          </section>
          {session && sourceAccess && rev === undefined && (
            <SourceServices
              key={JSON.stringify([project, pkg, login])}
              project={project}
              pkg={pkg}
              login={login}
            />
          )}
        </div>
      </div>
    </div>
  );
}
