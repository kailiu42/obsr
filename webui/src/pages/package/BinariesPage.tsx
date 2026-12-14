import { useMutation, useSuspenseQuery } from "@tanstack/react-query";
import { useParams } from "@tanstack/react-router";
import type { Schema } from "../../api/client";
import { downloadBlob } from "../../api/download";
import { ProblemError } from "../../api/problem";
import {
  invalidatePermissions,
  problemMessage,
} from "../../api/problemMessage";
import { binariesOptions, fetchBinary } from "../../api/queries/binaries";

const from = "/package/binaries/$project/$package/$repository/$arch";
const bytes = new Intl.NumberFormat();
const modified = new Intl.DateTimeFormat(undefined, {
  dateStyle: "medium",
  timeStyle: "short",
});

function downloadMessage(error: Error) {
  if (error instanceof ProblemError) {
    if (error.status === 403)
      return "You do not have permission to download this binary.";
    if (error.status === 404)
      return "This binary is no longer available. Reload the page to check the current list.";
  }
  return problemMessage(error);
}

function BinaryList({
  target,
  binaries,
}: {
  target: Parameters<typeof fetchBinary>[0];
  binaries: Schema["BuildBinary"][];
}) {
  const download = useMutation({
    async mutationFn(filename: string) {
      downloadBlob(await fetchBinary(target, filename), filename);
    },
    onError(error) {
      invalidatePermissions(error);
    },
  });

  return (
    <>
      {download.isPending && (
        <p className="text-break">Downloading {download.variables}…</p>
      )}
      {download.isError && (
        <p role="alert" className="alert alert-danger text-break">
          Could not download <strong>{download.variables}</strong>.{" "}
          {downloadMessage(download.error)}
        </p>
      )}
      <div
        className="table-responsive"
        tabIndex={0}
        role="region"
        aria-label="Build artifacts"
      >
        <table className="table">
          <caption className="visually-hidden">Build artifacts</caption>
          <thead>
            <tr>
              <th scope="col">File</th>
              <th scope="col" className="text-end text-nowrap">
                Bytes
              </th>
              <th scope="col">Modified</th>
              <th scope="col">Actions</th>
            </tr>
          </thead>
          <tbody>
            {binaries.map(({ filename, size, mtime }) => {
              const date = new Date(mtime * 1000);
              return (
                <tr key={filename}>
                  <th scope="row" className="text-break">
                    {filename}
                  </th>
                  <td className="text-end text-nowrap">{bytes.format(size)}</td>
                  <td>
                    <time dateTime={date.toISOString()}>
                      {modified.format(date)}
                    </time>
                  </td>
                  <td>
                    <button
                      type="button"
                      className="btn btn-sm btn-outline-secondary"
                      aria-label={`Download ${filename}`}
                      aria-disabled={download.isPending}
                      onClick={() => {
                        if (!download.isPending) download.mutate(filename);
                      }}
                    >
                      Download
                    </button>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </>
  );
}

export function BinariesPage() {
  const target = useParams({ from });
  const options = binariesOptions(target);
  const { data: binaries } = useSuspenseQuery(options);
  return (
    <>
      <h2>Binaries</h2>
      <p className="text-break">
        {target.repository} / {target.arch}
      </p>
      {binaries.length ? (
        <BinaryList
          key={JSON.stringify(options.queryKey)}
          target={target}
          binaries={binaries}
        />
      ) : (
        <p>No binaries are available for this build target.</p>
      )}
    </>
  );
}
