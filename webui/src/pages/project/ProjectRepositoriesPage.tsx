import { useQuery, useSuspenseQuery } from "@tanstack/react-query";
import { Link, useParams } from "@tanstack/react-router";
import { useEffect, useId, useRef, useState } from "react";
import type { Schema } from "../../api/client";
import { ProblemError } from "../../api/problem";
import { problemMessage } from "../../api/problemMessage";
import { useReplaceRepositories } from "../../api/queries/create";
import { projectOptions } from "../../api/queries/projects";
import { yoctoRoleOptions } from "../../api/queries/yocto";
import { useSession } from "../../auth";
import { Pagination } from "../../components/Pagination";
import { Button } from "../../components/ui/button";
import {
  TableBody,
  TableCaption,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "../../components/ui/table";
import { pageSizes } from "../../pagination/pageSizePreference";
import { useClientPagination } from "../../pagination/usePagination";
import { FlagMatrix } from "./FlagMatrix";
import {
  type RepositoryDraft,
  RepositoriesEditor,
  repositoryDraftError,
  repositoryDrafts,
  repositoryInputs,
} from "./RepositoriesEditor";

export function ProjectRepositoriesPage() {
  const { project } = useParams({ from: "/repositories/$project" });
  return <ProjectRepositories key={project} project={project} />;
}

function RepositoryPaths({
  name,
  paths,
}: {
  name: string;
  paths: Schema["ProjectRepository"]["paths"];
}) {
  const { items, page, pageSize, pagination } = useClientPagination(paths);
  return paths.length ? (
    <>
      <ol
        className="tw:m-0 tw:list-decimal tw:ps-5"
        start={(page - 1) * pageSize + 1}
      >
        {items.map((path) => (
          <li key={`${path.project}/${path.repository}`}>
            <Link
              className="body-link tw:font-mono"
              to="/repositories/$project"
              params={{ project: path.project }}
            >
              {path.project}/{path.repository}
            </Link>
          </li>
        ))}
      </ol>
      {paths.length > pageSizes[0] && (
        <Pagination {...pagination} label={`${name} dependency paths`} />
      )}
    </>
  ) : (
    <span className="tw:text-muted-foreground">None</span>
  );
}

function ProjectRepositories({ project }: { project: string }) {
  const source = useSuspenseQuery(projectOptions(project));
  const role = useQuery(yoctoRoleOptions(project));
  const { repositories, permissions, meta_etag: etag } = source.data;
  const { items, pagination } = useClientPagination(repositories);
  const session = useSession();
  const save = useReplaceRepositories(project);
  const headingId = useId();
  const editButton = useRef<HTMLButtonElement>(null);
  const form = useRef<HTMLFormElement>(null);
  const editStatus = useRef<HTMLSpanElement>(null);
  const wasEditing = useRef(false);
  const [draft, setDraft] = useState<{
    etag: string;
    repositories: RepositoryDraft[];
  } | null>(null);
  const [draftError, setDraftError] = useState<string>();
  const editableEtag =
    session.data?.user && permissions.edit_meta ? etag : undefined;
  const canEdit = Boolean(editableEtag);
  const conflict =
    save.error instanceof ProblemError && save.error.status === 412;
  const busy = save.isPending || (conflict && source.isFetching);
  const editing = draft !== null;

  useEffect(() => {
    if (editing) form.current?.focus();
    else if (wasEditing.current)
      (editButton.current ?? editStatus.current)?.focus();
    wasEditing.current = editing;
  }, [editing]);

  function cancel() {
    save.reset();
    setDraft(null);
    setDraftError(undefined);
  }

  async function reload() {
    const latest = await source.refetch();
    if (latest.isSuccess) cancel();
  }

  return (
    <div className="tw:grid tw:min-w-0 tw:gap-7 tw:text-foreground">
      <section className="tw:grid tw:min-w-0 tw:gap-3">
        <h2 id={headingId} className="tw:m-0 tw:text-lg tw:font-semibold">
          Repositories
        </h2>
        {conflict ? (
          <div
            className="tw:space-y-3 tw:rounded-lg tw:border tw:border-border tw:bg-muted tw:p-4 tw:text-sm"
            role="alert"
          >
            <p className="tw:m-0">
              Save conflict: someone changed the project. Reloading will discard
              your repository edits. Copy any changes you want to keep first.
            </p>
            {source.isRefetchError && (
              <p className="tw:m-0">
                Could not load the latest version. Your edits are still here.
              </p>
            )}
            <Button
              type="button"
              variant="outline"
              disabled={busy}
              onClick={reload}
            >
              {source.isFetching ? "Reloading…" : "Reload latest"}
            </Button>
          </div>
        ) : save.error ? (
          <div
            className="tw:rounded-lg tw:border tw:border-destructive/35 tw:bg-destructive/5 tw:p-4 tw:text-sm"
            role="alert"
          >
            {problemMessage(save.error)}
          </div>
        ) : null}
        <div className="core-toolbar">
          <span
            className="tw:text-sm tw:text-muted-foreground tw:empty:sr-only tw:focus-visible:outline-2 tw:focus-visible:outline-offset-2 tw:focus-visible:outline-focus"
            role="status"
            ref={editStatus}
            tabIndex={-1}
          >
            {save.isPending
              ? "Saving repositories…"
              : save.isSuccess
                ? "Changes saved"
                : session.isPending
                  ? "Checking permissions…"
                  : !canEdit
                    ? "Read-only"
                    : draft
                      ? "Editing repositories"
                      : null}
          </span>
          {!draft && editableEtag && (
            <Button
              type="button"
              ref={editButton}
              onClick={() => {
                save.reset();
                // The repository list and its version are one draft snapshot.
                setDraft({
                  etag: editableEtag,
                  repositories: repositoryDrafts(repositories),
                });
              }}
            >
              Edit
            </Button>
          )}
        </div>
        {draft ? (
          <form
            aria-label="Edit repositories"
            className="tw:grid tw:min-w-0 tw:gap-4 tw:focus-visible:outline-2 tw:focus-visible:outline-offset-4 tw:focus-visible:outline-focus"
            method="post"
            ref={form}
            tabIndex={-1}
            onSubmit={(event) => {
              event.preventDefault();
              if (!canEdit || busy || conflict) return;
              const error = repositoryDraftError(draft.repositories);
              setDraftError(error);
              if (error) return;
              save.mutate(
                {
                  etag: draft.etag,
                  repositories: repositoryInputs(draft.repositories),
                },
                { onSuccess: () => setDraft(null) },
              );
            }}
          >
            <fieldset
              className="tw:m-0 tw:grid tw:min-w-0 tw:justify-items-start tw:gap-4 tw:border-0 tw:p-0"
              disabled={!canEdit || busy}
            >
              <legend className="tw:sr-only">Repository settings</legend>
              <RepositoriesEditor
                repositories={draft.repositories}
                onChange={(repositories) => {
                  setDraft({ etag: draft.etag, repositories });
                  setDraftError(undefined);
                }}
              />
            </fieldset>
            {draftError && <p role="alert">{draftError}</p>}
            <div className="core-toolbar">
              {canEdit && (
                <Button type="submit" disabled={busy || conflict}>
                  {save.isPending ? "Saving…" : "Save"}
                </Button>
              )}
              <Button
                type="button"
                variant="outline"
                disabled={busy}
                onClick={cancel}
              >
                Cancel
              </Button>
            </div>
          </form>
        ) : repositories.length ? (
          <div
            aria-labelledby={headingId}
            className="tw:max-w-full tw:overflow-x-auto tw:rounded-lg tw:border tw:border-border tw:bg-card tw:focus-visible:outline-2 tw:focus-visible:outline-offset-2 tw:focus-visible:outline-focus"
            role="region"
            tabIndex={0}
          >
            <table className="tw:w-full tw:border-collapse tw:text-sm">
              <TableCaption className="tw:sr-only">
                Repositories for {project}
              </TableCaption>
              <TableHeader className="tw:bg-muted">
                <TableRow>
                  <TableHead scope="col" className="tw:px-3">
                    Repository
                  </TableHead>
                  <TableHead scope="col" className="tw:px-3">
                    Paths
                  </TableHead>
                  <TableHead scope="col" className="tw:px-3">
                    Architectures
                  </TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {items.map(({ name, paths, archs }) => (
                  <TableRow key={name}>
                    <TableHead scope="row" className="tw:px-3 tw:font-mono">
                      {name}
                    </TableHead>
                    <TableCell className="tw:px-3">
                      <RepositoryPaths name={name} paths={paths} />
                    </TableCell>
                    <TableCell className="tw:px-3">
                      {archs.length ? (
                        <span className="tw:font-mono">{archs.join(", ")}</span>
                      ) : (
                        <span className="tw:text-muted-foreground">None</span>
                      )}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </table>
          </div>
        ) : (
          <p className="tw:m-0 tw:rounded-lg tw:border tw:border-border tw:bg-muted tw:p-4 tw:text-sm tw:text-muted-foreground">
            No repositories configured.
          </p>
        )}
        {!draft && repositories.length > 0 && (
          <Pagination {...pagination} label="Repositories" />
        )}
      </section>
      <FlagMatrix
        project={project}
        repositories={repositories}
        showCheck={role.isSuccess && role.data.role !== "layer"}
        mayEdit={!source.isRefetchError && permissions.edit_meta}
        refreshPermissions={async () => {
          const latest = await source.refetch();
          return latest.isSuccess
            ? latest.data.permissions.edit_meta
            : undefined;
        }}
      />
    </div>
  );
}
