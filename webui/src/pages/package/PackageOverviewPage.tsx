import { useSuspenseQuery } from "@tanstack/react-query";
import { Link, useParams, useSearch } from "@tanstack/react-router";
import { filesOptions, packageOptions } from "../../api/queries/packages";
import { BuildResultsBox } from "../../build/BuildResultsBox";
import { RebuildButton } from "../../build/RebuildButton";
import { useSession } from "../../auth";
import { DeleteResourceDialog } from "../../components/DeleteResourceDialog";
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
        <p>
          Showing revision {data.rev ?? rev}.{" "}
          <Link to={from} params={params} search={{}}>
            View latest files
          </Link>
        </p>
      )}
      {data.files.length ? (
        <div
          className="table-responsive"
          tabIndex={0}
          role="region"
          aria-label="Source files"
        >
          <table className="table">
            <caption className="visually-hidden">
              {data.rev === null
                ? "Source files"
                : `Source files at revision ${data.rev}`}
            </caption>
            <thead>
              <tr>
                <th scope="col">File</th>
                <th scope="col" className="text-end text-nowrap">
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
                  <td className="text-end text-nowrap">
                    {bytes.format(file.size)}
                  </td>
                  <td>
                    <SourceTime seconds={file.mtime} />
                  </td>
                  <td className="font-monospace small text-break">
                    {file.md5}
                  </td>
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
        <p>No files in this revision.</p>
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
  return (
    <>
      {title && <h2>{title}</h2>}
      {description && <p className="browse-description">{description}</p>}
      {sourceAccess && linkinfo && (
        <p
          className={`alert ${linkinfo.error ? "alert-warning" : "alert-info"}`}
        >
          {linkinfo.project && linkinfo.package ? (
            <>
              Linked to{" "}
              <Link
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
      <div className="page-actions mb-3">
        {canEdit && (
          <Link
            className="btn btn-primary"
            to="/projects/$project/packages/$package/files/new"
            params={{ project, package: pkg }}
          >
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
        <div className="browse-results">
          <BuildResultsBox project={project} pkg={pkg} />
        </div>
        <div>
          <section>
            <h2>Source Files</h2>
            {!sourceAccess ? (
              <p>Access to this package's source is restricted.</p>
            ) : current || rev !== undefined ? (
              <>
                {current && (
                  <p>
                    Current revision: <strong>{current.rev}</strong>
                    {current.version && ` (version ${current.version})`} by{" "}
                    {current.user}
                    {" on "}
                    <SourceTime seconds={current.time} />
                  </p>
                )}
                <SourceFiles
                  key={`${project}/${pkg}`}
                  canEdit={canEdit}
                  baseRev={current?.rev ?? 0}
                />
              </>
            ) : (
              <p>This package has no revisions.</p>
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
    </>
  );
}
