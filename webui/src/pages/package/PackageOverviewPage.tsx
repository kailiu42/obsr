import { useSuspenseQuery } from "@tanstack/react-query";
import { Link, useParams, useSearch } from "@tanstack/react-router";
import { filesOptions, packageOptions } from "../../api/queries/packages";
import { BuildResultsBox } from "../../build/BuildResultsBox";

const from = "/package/show/$project/$package";
const modified = new Intl.DateTimeFormat(undefined, {
  dateStyle: "medium",
  timeStyle: "short",
});
const bytes = new Intl.NumberFormat();

function SourceFiles() {
  const params = useParams({ from });
  const { rev } = useSearch({ from });
  const { data } = useSuspenseQuery(
    filesOptions(params.project, params.package, rev),
  );
  return (
    <>
      {rev && (
        <p>
          Showing revision {data.rev}.{" "}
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
              Source files at revision {data.rev}
            </caption>
            <thead>
              <tr>
                <th scope="col">File</th>
                <th scope="col" className="text-end">
                  Bytes
                </th>
                <th scope="col">Modified</th>
                <th scope="col">MD5</th>
              </tr>
            </thead>
            <tbody>
              {data.files.map((file) => (
                <tr key={file.name}>
                  <th scope="row">{file.name}</th>
                  <td className="text-end text-nowrap">
                    {bytes.format(file.size)}
                  </td>
                  <td>
                    <time dateTime={file.mtime}>
                      {modified.format(new Date(file.mtime))}
                    </time>
                  </td>
                  <td className="font-monospace small">{file.md5}</td>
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
    data: { title, description, current, linkinfo },
  } = useSuspenseQuery(packageOptions(project, pkg));
  return (
    <>
      {title && <h2>{title}</h2>}
      {description && <p className="browse-description">{description}</p>}
      {linkinfo && (
        <p
          className={`alert ${linkinfo.error ? "alert-warning" : "alert-info"}`}
        >
          Linked to{" "}
          <Link
            to={from}
            params={{ project: linkinfo.project, package: linkinfo.package }}
            search={{ rev: linkinfo.rev }}
          >
            {linkinfo.project}/{linkinfo.package}
            {linkinfo.rev && ` at revision ${linkinfo.rev}`}
          </Link>
          {linkinfo.error && `: ${linkinfo.error}`}
        </p>
      )}
      <div className="browse-overview">
        <div className="browse-results">
          <BuildResultsBox project={project} pkg={pkg} />
        </div>
        <section>
          <h2>Source Files</h2>
          {current && (
            <p>
              Current revision: <strong>{current.rev}</strong>
              {current.version && ` (version ${current.version})`} by{" "}
              {current.user}
              {" on "}
              <time dateTime={current.time}>
                {modified.format(new Date(current.time))}
              </time>
            </p>
          )}
          {current || rev ? (
            <SourceFiles />
          ) : (
            <p>This package has no revisions.</p>
          )}
        </section>
      </div>
    </>
  );
}
