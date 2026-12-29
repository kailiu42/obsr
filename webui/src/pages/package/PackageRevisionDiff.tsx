import { useQuery } from "@tanstack/react-query";
import { Link, useLocation, useNavigate } from "@tanstack/react-router";
import { useEffect, useEffectEvent } from "react";
import type { Schema } from "../../api/client";
import { ProblemError } from "../../api/problem";
import { packageDiffOptions } from "../../api/queries/packages";
import { Pagination } from "../../components/Pagination";
import { useClientPagination } from "../../pagination/usePagination";

const noFiles: readonly Schema["PackageDiff"]["files"][number][] = [];

function describeError(error: Error) {
  if (error instanceof ProblemError) {
    if (error.code === "not_link") return "This revision is not a source link.";
    if (error.status === 401 || error.status === 403)
      return "Access to this source comparison is restricted.";
    if (error.status === 404) return "A source revision could not be found.";
    if (error.status === 413)
      return "This comparison exceeds the diff size limit.";
    if (error.status === 409)
      return "The source changed during comparison. Try again.";
  }
  return "Could not load this source comparison.";
}

function revision(side: Schema["PackageDiff"]["old"]) {
  return `${side.project}/${side.package} · ${side.rev === "0" ? "Empty tree (revision 0)" : `revision ${side.rev}`}`;
}

function fileName(file: Schema["PackageDiff"]["files"][number]) {
  return file.oldName && file.newName && file.oldName !== file.newName
    ? `${file.oldName} → ${file.newName}`
    : (file.newName ?? file.oldName);
}

const states = {
  added: "Added",
  deleted: "Deleted",
  changed: "Modified",
  renamed: "Renamed",
};

export function PackageRevisionDiff({
  project,
  packageName,
  mode,
  rev,
  orev,
}: {
  project: string;
  packageName: string;
  mode: "diff" | "linkdiff";
  rev: number;
  orev?: number;
}) {
  const { hash, state } = useLocation();
  const navigate = useNavigate();
  const result = useQuery(
    packageDiffOptions(project, packageName, mode, rev, orev),
  );
  const scope = JSON.stringify([project, packageName, mode, rev, orev]);
  const { items, pagination, page, pageSize, goToPage } = useClientPagination(
    result.data?.files ?? noFiles,
    scope,
  );
  const loading =
    result.isPending || (mode === "linkdiff" && result.isFetching);
  const fileNumber = Number(/^diff-file-([1-9]\d*)$/.exec(hash)?.[1]);
  const anchorPage =
    !loading &&
    !result.isError &&
    fileNumber <= (result.data?.files.length ?? 0)
      ? Math.ceil(fileNumber / pageSize)
      : undefined;
  const selectAnchorPage = useEffectEvent(goToPage);
  useEffect(() => {
    if (anchorPage === undefined) return;
    if (page !== anchorPage) selectAnchorPage(anchorPage);
    else document.getElementById(hash)?.scrollIntoView();
  }, [anchorPage, hash, page, pageSize, scope, state.__TSR_key]);

  async function changePage(nextPage: number) {
    if (nextPage === page) return;
    if (anchorPage !== undefined) {
      // Remove the old target before changing pages so it cannot restore itself.
      await navigate({
        search: true,
        hash: "",
        replace: true,
        resetScroll: false,
      });
    }
    goToPage(nextPage);
  }
  if (result.isError)
    return (
      <p className="core-error" role="alert">
        {describeError(result.error)}
      </p>
    );
  if (loading)
    return (
      <p className="core-muted" role="status">
        Loading comparison…
      </p>
    );
  const { old, new: target, files } = result.data;
  return (
    <section
      aria-labelledby="revision-comparison"
      className="grid min-w-0 gap-4"
    >
      <div>
        <h3 id="revision-comparison">
          {mode === "diff" ? "Revision diff" : "Linkdiff"}
        </h3>
        <p className="core-muted wrap-anywhere">
          {revision(old)} → {revision(target)}
        </p>
      </div>
      {files.length === 0 ? (
        <p className="core-muted" role="status">
          No file differences.
        </p>
      ) : (
        <>
          <nav aria-label="Changed files" className="core-panel p-4">
            <ul className="grid gap-1" role="list">
              {items.map((file, index) => {
                const number = (page - 1) * pageSize + index + 1;
                const id = `diff-file-${number}`;
                return (
                  <li key={number} className="wrap-anywhere">
                    <Link
                      className="body-link"
                      to="."
                      search={true}
                      hash={id}
                      resetScroll={false}
                      hashScrollIntoView={false}
                      onClick={(event) => {
                        if (
                          event.button !== 0 ||
                          event.metaKey ||
                          event.altKey ||
                          event.ctrlKey ||
                          event.shiftKey
                        )
                          return;
                        const heading = document.getElementById(id);
                        heading?.focus({ preventScroll: true });
                        if (hash === id) {
                          event.preventDefault();
                          heading?.scrollIntoView();
                        }
                      }}
                    >
                      {fileName(file)}
                    </Link>{" "}
                    <span className="core-muted">({states[file.state]})</span>
                  </li>
                );
              })}
            </ul>
          </nav>
          <Pagination
            {...pagination}
            label="Changed files"
            onPageChange={(nextPage) => void changePage(nextPage)}
            onPrevious={
              pagination.onPrevious
                ? () => void changePage(page - 1)
                : undefined
            }
            onNext={
              pagination.onNext ? () => void changePage(page + 1) : undefined
            }
          />
          {items.map((file, index) => {
            const id = `diff-file-${(page - 1) * pageSize + index + 1}`;
            return (
              <article
                key={id}
                aria-labelledby={id}
                className="core-panel grid min-w-0 gap-2 p-4"
              >
                <h4
                  id={id}
                  tabIndex={-1}
                  className="scroll-mt-24 wrap-anywhere"
                >
                  <span className="core-muted">{states[file.state]}:</span>{" "}
                  <code>{fileName(file)}</code>
                </h4>
                {file.truncated && (
                  <p className="core-muted">
                    Diff truncated
                    {file.shown !== null && file.lines !== null
                      ? ` (${file.shown} of ${file.lines} lines shown)`
                      : ""}
                    .
                  </p>
                )}
                {file.binary ? (
                  <p className="core-muted">Binary file; no text diff.</p>
                ) : file.diff ? (
                  <pre
                    aria-labelledby={id}
                    role="region"
                    tabIndex={0}
                    className="max-h-96 overflow-auto rounded border p-3 text-sm"
                  >
                    <code>{file.diff}</code>
                  </pre>
                ) : (
                  <p className="core-muted">No text diff available.</p>
                )}
              </article>
            );
          })}
        </>
      )}
    </section>
  );
}
