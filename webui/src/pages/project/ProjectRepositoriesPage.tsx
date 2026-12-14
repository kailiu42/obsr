import { useSuspenseQuery } from "@tanstack/react-query";
import { Link, useParams } from "@tanstack/react-router";
import { useState } from "react";
import { ProblemError } from "../../api/problem";
import { problemMessage } from "../../api/problemMessage";
import { useReplaceRepositories } from "../../api/queries/create";
import { projectOptions } from "../../api/queries/projects";
import { useSession } from "../../auth";
import { FlagMatrix } from "./FlagMatrix";
import {
  type RepositoryDraft,
  RepositoriesEditor,
  repositoryDrafts,
  repositoryInputs,
} from "./RepositoriesEditor";

export function ProjectRepositoriesPage() {
  const { project } = useParams({ from: "/repositories/$project" });
  return <ProjectRepositories key={project} project={project} />;
}

function ProjectRepositories({ project }: { project: string }) {
  const source = useSuspenseQuery(projectOptions(project));
  const { repositories, permissions, meta_etag: etag } = source.data;
  const session = useSession();
  const save = useReplaceRepositories(project);
  const [draft, setDraft] = useState<{
    etag: string;
    repositories: RepositoryDraft[];
  } | null>(null);
  const editableEtag =
    session.data?.user && permissions.edit_meta ? etag : undefined;
  const canEdit = Boolean(editableEtag);
  const conflict =
    save.error instanceof ProblemError && save.error.status === 412;
  const busy = save.isPending || (conflict && source.isFetching);

  function cancel() {
    save.reset();
    setDraft(null);
  }

  async function reload() {
    const latest = await source.refetch();
    if (latest.isSuccess) cancel();
  }

  return (
    <>
      <h2>Repositories</h2>
      {conflict ? (
        <div className="alert alert-warning" role="alert">
          <p>
            Save conflict: someone changed the project. Reloading will discard
            your repository edits. Copy any changes you want to keep first.
          </p>
          {source.isRefetchError && (
            <p>Could not load the latest version. Your edits are still here.</p>
          )}
          <button
            type="button"
            className="btn btn-secondary"
            disabled={busy}
            onClick={reload}
          >
            Reload latest
          </button>
        </div>
      ) : save.error ? (
        <div className="alert alert-danger" role="alert">
          {problemMessage(save.error)}
        </div>
      ) : null}
      <div className="page-actions mb-3">
        <span className="me-auto" role="status">
          {save.isSuccess
            ? "Changes saved"
            : session.isPending
              ? "Checking permissions…"
              : !canEdit
                ? "Read-only"
                : draft
                  ? "Editing"
                  : null}
        </span>
        {!draft && editableEtag && (
          <button
            type="button"
            className="btn btn-primary"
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
          </button>
        )}
      </div>
      {draft ? (
        <form
          method="post"
          onSubmit={(event) => {
            event.preventDefault();
            if (!canEdit || busy || conflict) return;
            save.mutate(
              {
                etag: draft.etag,
                repositories: repositoryInputs(draft.repositories),
              },
              { onSuccess: () => setDraft(null) },
            );
          }}
        >
          <fieldset className="mb-3" disabled={!canEdit || busy}>
            <legend className="visually-hidden">Edit repositories</legend>
            <RepositoriesEditor
              repositories={draft.repositories}
              onChange={(repositories) =>
                setDraft({ etag: draft.etag, repositories })
              }
            />
          </fieldset>
          <div className="page-actions">
            {canEdit && (
              <button
                type="submit"
                className="btn btn-primary"
                disabled={busy || conflict}
              >
                {save.isPending ? "Saving…" : "Save"}
              </button>
            )}
            <button
              type="button"
              className="btn btn-outline-secondary"
              disabled={busy}
              onClick={cancel}
            >
              Cancel
            </button>
          </div>
        </form>
      ) : repositories.length ? (
        <table className="table">
          <caption className="visually-hidden">
            Repositories for {project}
          </caption>
          <thead>
            <tr>
              <th scope="col">Repository</th>
              <th scope="col">Paths</th>
              <th scope="col">Architectures</th>
            </tr>
          </thead>
          <tbody>
            {repositories.map(({ name, paths, archs }) => (
              <tr key={name}>
                <th scope="row">{name}</th>
                <td>
                  {paths.length ? (
                    <ol className="mb-0 ps-3">
                      {paths.map((path) => (
                        <li key={`${path.project}/${path.repository}`}>
                          <Link
                            to="/repositories/$project"
                            params={{ project: path.project }}
                          >
                            {path.project}/{path.repository}
                          </Link>
                        </li>
                      ))}
                    </ol>
                  ) : (
                    "None"
                  )}
                </td>
                <td>{archs.join(", ") || "None"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : (
        <p>No repositories configured.</p>
      )}
      <FlagMatrix
        project={project}
        repositories={repositories}
        mayEdit={!source.isRefetchError && permissions.edit_meta}
        refreshPermissions={async () => (await source.refetch()).isSuccess}
      />
    </>
  );
}
