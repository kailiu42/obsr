import type { UseMutationResult, UseQueryResult } from "@tanstack/react-query";
import { type ReactNode, useEffect, useRef, useState } from "react";
import { ProblemError } from "../api/problem";
import { problemMessage } from "../api/problemMessage";
import type {
  AssignmentSnapshot,
  AssignmentWrite,
} from "../api/queries/assignments";

type Props<T> = {
  title: "Flags" | "Roles";
  source: Pick<
    UseQueryResult<AssignmentSnapshot<T>>,
    "data" | "error" | "isPending" | "isFetching" | "refetch"
  >;
  save: UseMutationResult<AssignmentSnapshot<T>, Error, AssignmentWrite<T>>;
  mayEdit: boolean;
  refreshPermissions: () => Promise<boolean>;
  children: (body: T, update?: (change: (body: T) => T) => void) => ReactNode;
};

export function AssignmentEditor<T>({
  title,
  source,
  save,
  mayEdit,
  refreshPermissions,
  children,
}: Props<T>) {
  const [draft, setDraft] = useState<AssignmentWrite<T> | null>(null);
  const [reloading, setReloading] = useState(false);
  const [reloadFailed, setReloadFailed] = useState(false);
  const panel = useRef<HTMLFieldSetElement>(null);
  const editButton = useRef<HTMLButtonElement>(null);
  const errorSummary = useRef<HTMLDivElement>(null);
  const wasEditing = useRef(false);
  const editing = draft !== null;
  const busy = save.isPending || reloading;
  const status = save.error instanceof ProblemError ? save.error.status : null;
  const needsReload = status === 412 || status === 428;
  const snapshot = source.data;
  const canEdit = mayEdit && Boolean(snapshot?.etag);
  const label = title.toLowerCase();

  useEffect(() => {
    if (editing) panel.current?.focus();
    else if (wasEditing.current) editButton.current?.focus();
    wasEditing.current = editing;
  }, [editing]);

  useEffect(() => {
    if (save.error) errorSummary.current?.focus();
  }, [save.error]);

  function cancel() {
    if (!needsReload) save.reset();
    setReloadFailed(false);
    setDraft(null);
  }

  async function reload() {
    setReloading(true);
    setReloadFailed(false);
    const [latest, permissionsLoaded] = await Promise.all([
      source.refetch(),
      refreshPermissions(),
    ]);
    setReloading(false);
    if (latest.isSuccess && permissionsLoaded && latest.data.etag) {
      save.reset();
      setDraft(null);
    } else {
      setReloadFailed(true);
    }
  }

  if (!snapshot)
    return source.isPending ? (
      <p>Loading {label}…</p>
    ) : (
      <div className="alert alert-danger" role="alert">
        <p>{problemMessage(source.error)}</p>
        <button
          type="button"
          className="btn btn-secondary"
          disabled={source.isFetching}
          onClick={() => void source.refetch()}
        >
          Retry loading {label}
        </button>
      </div>
    );

  return (
    <>
      {(needsReload || (mayEdit && !snapshot.etag)) && (
        <div
          className="alert alert-warning"
          role="alert"
          tabIndex={-1}
          ref={errorSummary}
        >
          <p>
            {status === 412
              ? `Save conflict: someone changed the metadata. Reload the latest ${label} before saving.`
              : `The ${label} version is unavailable. Reload the latest version before saving.`}
            {editing && " Reloading will discard your edits."}
          </p>
          {reloadFailed && <p>Could not load a new version. Try again.</p>}
          <button
            type="button"
            className="btn btn-secondary"
            disabled={busy}
            onClick={() => void reload()}
          >
            Reload latest {label}
          </button>
        </div>
      )}
      {save.error && !needsReload && (
        <div
          className="alert alert-danger"
          role="alert"
          tabIndex={-1}
          ref={mayEdit && !snapshot.etag ? undefined : errorSummary}
        >
          {problemMessage(save.error)}
        </div>
      )}
      <div className="page-actions mb-3">
        <span className="me-auto" role="status">
          {save.isSuccess
            ? `${title} saved`
            : !canEdit
              ? `${title} are read-only`
              : editing
                ? `Editing ${label}`
                : null}
        </span>
        {!editing && canEdit && !needsReload && (
          <button
            type="button"
            className="btn btn-primary"
            ref={editButton}
            onClick={() => {
              if (!snapshot.etag) return;
              save.reset();
              setDraft({ body: snapshot.body, etag: snapshot.etag });
            }}
          >
            Edit {label}
          </button>
        )}
      </div>
      {draft ? (
        <>
          <fieldset disabled={!canEdit || busy} tabIndex={-1} ref={panel}>
            <legend className="visually-hidden">Edit {label}</legend>
            {children(draft.body, (change) =>
              setDraft(
                (current) =>
                  current && { ...current, body: change(current.body) },
              ),
            )}
          </fieldset>
          <div className="page-actions">
            {canEdit && (
              <button
                type="button"
                className="btn btn-primary"
                disabled={busy || needsReload}
                onClick={() =>
                  save.mutate(draft, { onSuccess: () => setDraft(null) })
                }
              >
                {save.isPending ? "Saving…" : `Save ${label}`}
              </button>
            )}
            <button
              type="button"
              className="btn btn-outline-secondary"
              disabled={busy}
              onClick={cancel}
            >
              Cancel {label} edits
            </button>
          </div>
        </>
      ) : (
        children(snapshot.body)
      )}
    </>
  );
}
