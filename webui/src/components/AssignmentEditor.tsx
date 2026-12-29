import type { UseMutationResult, UseQueryResult } from "@tanstack/react-query";
import {
  type ReactNode,
  useEffect,
  useLayoutEffect,
  useRef,
  useState,
} from "react";
import { ProblemError } from "../api/problem";
import { problemMessage } from "../api/problemMessage";
import type {
  AssignmentSnapshot,
  AssignmentWrite,
} from "../api/queries/assignments";
import { useSession } from "../auth";
import { Button } from "./ui/button";

type Props<T> = {
  title: "Flags" | "Roles" | "Resource limits";
  source: Pick<
    UseQueryResult<AssignmentSnapshot<T>>,
    "data" | "error" | "isPending" | "isFetching" | "refetch"
  >;
  save: UseMutationResult<AssignmentSnapshot<T>, Error, AssignmentWrite<T>>;
  mayEdit: boolean;
  baselineVersion?: string;
  refreshBaseline?: () => Promise<string | undefined>;
  refreshPermissions: () => Promise<boolean | undefined>;
  children: (body: T, update?: (change: (body: T) => T) => void) => ReactNode;
};

export function AssignmentEditor<T>({
  title,
  source,
  save,
  mayEdit,
  baselineVersion,
  refreshBaseline,
  refreshPermissions,
  children,
}: Props<T>) {
  const session = useSession();
  const [draft, setDraft] = useState<
    (AssignmentWrite<T> & { baselineVersion?: string }) | null
  >(null);
  const [reloading, setReloading] = useState(false);
  const [reloadFailed, setReloadFailed] = useState(false);
  const [checkingBaseline, setCheckingBaseline] = useState(false);
  const [baselineFailed, setBaselineFailed] = useState(false);
  const panel = useRef<HTMLFieldSetElement>(null);
  const editButton = useRef<HTMLButtonElement>(null);
  const reloadButton = useRef<HTMLButtonElement>(null);
  const editStatus = useRef<HTMLSpanElement>(null);
  const errorSummary = useRef<HTMLDivElement>(null);
  const wasEditing = useRef(false);
  const reloadFocus = useRef<"edit" | "status" | "retry" | null>(null);
  const editing = draft !== null;
  const busy = save.isPending || reloading || checkingBaseline;
  const problem = save.error instanceof ProblemError ? save.error : null;
  const status = problem?.status;
  const outdatedSchema =
    title === "Flags" &&
    status === 409 &&
    problem?.code === "flag_schema_outdated";
  const preconditionFailed = status === 412 || status === 428;
  const snapshot = source.data;
  const mayWrite =
    mayEdit &&
    !session.isError &&
    Boolean(session.data?.user) &&
    (title !== "Flags" || Boolean(session.data?.csrf_token));
  const canEdit = mayWrite && !source.error && Boolean(snapshot?.etag);
  const baselineChanged =
    draft !== null &&
    baselineVersion !== undefined &&
    draft.baselineVersion !== baselineVersion;
  const needsReload =
    preconditionFailed ||
    reloadFailed ||
    Boolean(mayWrite && snapshot && !canEdit);
  const label = title.toLowerCase();
  const writeAllowed = useRef(false);

  useLayoutEffect(() => {
    writeAllowed.current = canEdit && !needsReload && !outdatedSchema;
    return () => {
      writeAllowed.current = false;
    };
  }, [canEdit, needsReload, outdatedSchema]);

  useEffect(() => {
    if (editing && !wasEditing.current) panel.current?.focus();
    else if (
      !editing &&
      wasEditing.current &&
      !reloading &&
      !reloadFocus.current
    )
      (
        reloadButton.current ??
        editButton.current ??
        editStatus.current
      )?.focus();
    wasEditing.current = editing;
  }, [editing, reloading]);

  useLayoutEffect(() => {
    const destination = reloadFocus.current;
    if (reloading || !destination) return;
    const target =
      destination === "retry"
        ? reloadButton.current
        : needsReload || editing || canEdit !== (destination === "edit")
          ? null
          : destination === "edit"
            ? editButton.current
            : editStatus.current;
    if (!target) return;
    reloadFocus.current = null;
    target.focus();
  }, [reloading, needsReload, editing, canEdit]);

  useEffect(() => {
    if (save.error) errorSummary.current?.focus();
  }, [save.error]);

  function cancel() {
    if (!preconditionFailed) save.reset();
    setBaselineFailed(false);
    setDraft(null);
  }

  async function submit() {
    if (!draft || busy || !canEdit || needsReload || outdatedSchema) return;
    if (refreshBaseline) {
      setCheckingBaseline(true);
      const latest = await refreshBaseline().finally(() =>
        setCheckingBaseline(false),
      );
      setBaselineFailed(latest === undefined);
      if (
        latest === undefined ||
        latest !== draft.baselineVersion ||
        !writeAllowed.current
      )
        return;
    }
    save.mutate(
      { body: draft.body, etag: draft.etag },
      { onSuccess: () => setDraft(null) },
    );
  }

  async function reload() {
    setReloading(true);
    setReloadFailed(false);
    const [latest, editAllowed, latestSession] = await Promise.all([
      source.refetch(),
      refreshPermissions(),
      session.refetch(),
    ]);
    if (
      latest.isSuccess &&
      latest.data.etag &&
      editAllowed !== undefined &&
      latestSession.isSuccess
    ) {
      save.reset();
      setBaselineFailed(false);
      setDraft(null);
      reloadFocus.current =
        editAllowed && latestSession.data.user ? "edit" : "status";
    } else {
      setReloadFailed(true);
      reloadFocus.current = "retry";
    }
    setReloading(false);
  }

  if (!snapshot)
    return source.isPending ? (
      <p className="tw:m-0 tw:text-sm tw:text-muted-foreground">
        Loading {label}…
      </p>
    ) : (
      <div
        className="tw:space-y-3 tw:rounded-lg tw:border tw:border-destructive/35 tw:bg-destructive/5 tw:p-4 tw:text-sm"
        role="alert"
      >
        <p className="tw:m-0">{problemMessage(source.error)}</p>
        <Button
          type="button"
          variant="outline"
          disabled={source.isFetching}
          onClick={() => void source.refetch()}
        >
          Retry loading {label}
        </Button>
      </div>
    );

  return (
    <div className="tw:grid tw:min-w-0 tw:gap-4">
      {(needsReload || reloading) && (
        <div
          className="tw:space-y-3 tw:rounded-lg tw:border tw:border-border tw:bg-muted tw:p-4 tw:text-sm tw:focus-visible:outline-2 tw:focus-visible:outline-offset-2 tw:focus-visible:outline-focus"
          role="alert"
          tabIndex={-1}
          ref={errorSummary}
        >
          <p className="tw:m-0">
            {status === 412
              ? `Save conflict: someone changed the ${label} or a related setting. Reload the latest ${label} before saving.`
              : `The ${label} version is unavailable. Reload the latest version before saving.`}
            {editing && " Reloading will discard your edits."}
          </p>
          {reloadFailed && (
            <p className="tw:m-0">
              Could not reload the latest {label} and permissions. Try again.
            </p>
          )}
          <Button
            type="button"
            variant="outline"
            ref={reloadButton}
            disabled={busy}
            onClick={() => void reload()}
          >
            {reloading ? "Reloading…" : `Reload latest ${label}`}
          </Button>
        </div>
      )}
      {save.error && !preconditionFailed && (
        <div
          className="tw:rounded-lg tw:border tw:border-destructive/35 tw:bg-destructive/5 tw:p-4 tw:text-sm tw:focus-visible:outline-2 tw:focus-visible:outline-offset-2 tw:focus-visible:outline-focus"
          role="alert"
          tabIndex={-1}
          ref={needsReload || reloading ? undefined : errorSummary}
        >
          {outdatedSchema
            ? "This page uses an older flags schema. Refresh the page before editing flags again; refreshing discards this draft."
            : title === "Flags" &&
                status === 409 &&
                problem?.code === "check_writes_disabled"
              ? "Check changes are not enabled on this server. No flags were saved."
              : problemMessage(save.error)}
        </div>
      )}
      <div className="core-toolbar">
        <span
          className="tw:text-sm tw:text-muted-foreground tw:empty:sr-only tw:focus-visible:outline-2 tw:focus-visible:outline-offset-2 tw:focus-visible:outline-focus"
          role="status"
          ref={editStatus}
          tabIndex={-1}
        >
          {save.isPending
            ? `Saving ${label}…`
            : save.isSuccess
              ? `${title} saved`
              : !canEdit
                ? `${title} are read-only`
                : editing
                  ? `Editing ${label}`
                  : null}
        </span>
        {!editing &&
          canEdit &&
          !needsReload &&
          !busy &&
          (!refreshBaseline || baselineVersion !== undefined) && (
            <Button
              type="button"
              ref={editButton}
              onClick={() => {
                if (!snapshot.etag) return;
                save.reset();
                setDraft({
                  body: snapshot.body,
                  etag: snapshot.etag,
                  baselineVersion,
                });
              }}
            >
              Edit {label}
            </Button>
          )}
      </div>
      {draft ? (
        <>
          {baselineChanged && (
            <div className="tw:space-y-2">
              <p role="status" className="tw:m-0 tw:text-sm">
                Project flags changed while you were editing. Review the updated
                inherited values before saving.
              </p>
              {refreshBaseline && (
                <Button
                  type="button"
                  variant="outline"
                  disabled={busy}
                  onClick={() => {
                    setDraft({ ...draft, baselineVersion });
                    panel.current?.focus();
                  }}
                >
                  Confirm updated inherited values
                </Button>
              )}
            </div>
          )}
          {baselineFailed && (
            <p role="alert" className="tw:m-0 tw:text-sm">
              Could not verify current project flags. Retry after the project
              flags have reloaded; your edits are kept.
            </p>
          )}
          <fieldset
            className="tw:m-0 tw:grid tw:min-w-0 tw:gap-4 tw:border-0 tw:p-0 tw:focus-visible:outline-2 tw:focus-visible:outline-offset-4 tw:focus-visible:outline-focus"
            disabled={!mayWrite || busy}
            tabIndex={-1}
            ref={panel}
          >
            <legend className="tw:sr-only">Edit {label}</legend>
            {children(draft.body, (change) =>
              setDraft(
                (current) =>
                  current && { ...current, body: change(current.body) },
              ),
            )}
          </fieldset>
          <div className="core-toolbar">
            {mayWrite && (
              <Button
                type="button"
                disabled={
                  !canEdit ||
                  busy ||
                  needsReload ||
                  outdatedSchema ||
                  Boolean(
                    refreshBaseline &&
                    (baselineChanged || baselineVersion === undefined),
                  )
                }
                onClick={() => void submit()}
              >
                {save.isPending ? "Saving…" : `Save ${label}`}
              </Button>
            )}
            <Button
              type="button"
              variant="outline"
              disabled={busy}
              onClick={cancel}
            >
              Cancel {label} edits
            </Button>
          </div>
        </>
      ) : (
        children(snapshot.body)
      )}
    </div>
  );
}
