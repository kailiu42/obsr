import { useQuery } from "@tanstack/react-query";
import { useId, useRef, useState, type FormEvent } from "react";
import { problemMessage } from "../api/problemMessage";
import {
  packageScmsyncOptions,
  projectScmsyncOptions,
  useScmsyncAction,
} from "../api/queries/scmsync";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogTrigger,
} from "../components/ui/alert-dialog";
import { Button } from "../components/ui/button";
import { Input } from "../components/ui/input";
import { ScmsyncDetails, SyncNowButton } from "./ScmsyncStatus";

export function ScmsyncSettings({
  project,
  pkg,
  layer = false,
}: {
  project: string;
  pkg?: string;
  layer?: boolean;
}) {
  const id = useId();
  const status = useQuery(
    pkg === undefined
      ? projectScmsyncOptions(project)
      : packageScmsyncOptions(project, pkg),
  );
  const action = useScmsyncAction(project, pkg);
  const cancel = useRef<HTMLButtonElement>(null);
  const input = useRef<HTMLInputElement>(null);
  const remove = useRef<HTMLButtonElement>(null);
  const result = useRef<HTMLDivElement>(null);
  const [draft, setDraft] = useState<string | null>(null);
  const [removing, setRemoving] = useState<string | null>(null);
  const readError = status.data?.denied ?? status.error;
  const unavailable = pkg !== undefined && Boolean(readError);
  const source = unavailable ? undefined : status.data?.source;
  const canEdit = !unavailable && status.data?.can_edit === true;
  const canRemove = canEdit && source?.url === removing;
  const busy = action.isPending;
  const isRemoval =
    action.variables?.kind === "save" && action.variables.url === null;
  const url = draft ?? source?.url ?? "";

  function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!canEdit || busy) return;
    action.mutate(
      { kind: "save", url: url.trim() },
      { onSuccess: () => setDraft(null) },
    );
  }

  return (
    <section className="tw:grid tw:min-w-0 tw:gap-4 tw:rounded-lg tw:border tw:border-border tw:bg-card tw:p-4">
      <h2 id={`${id}-heading`} className="tw:m-0 tw:text-lg tw:font-semibold">
        Source synchronization
      </h2>
      {status.isPending && <p className="tw:m-0">Loading source status…</p>}
      {readError && (
        <p
          role="alert"
          className="tw:m-0 tw:wrap-anywhere tw:text-status-failed-foreground"
        >
          Could not load source status: {problemMessage(readError)}
        </p>
      )}
      {source ? (
        <ScmsyncDetails source={source} />
      ) : source === null ? (
        <p className="tw:m-0 tw:text-sm tw:text-muted-foreground">
          No Git source configured.
        </p>
      ) : null}

      {canEdit && (
        <form
          aria-labelledby={`${id}-heading`}
          method="post"
          className="tw:grid tw:gap-3"
          onSubmit={save}
        >
          <div className="tw:grid tw:gap-1.5">
            <label htmlFor={`${id}-url`} className="tw:text-sm tw:font-medium">
              Git URL (required)
            </label>
            <p
              id={`${id}-hint`}
              className="tw:m-0 tw:text-sm tw:text-muted-foreground"
            >
              Enter a Git URL with an optional ref and subdirectory. Saving a
              changed URL queues synchronization.
            </p>
            <Input
              id={`${id}-url`}
              ref={input}
              name="url"
              type="text"
              inputMode="url"
              autoCapitalize="none"
              autoCorrect="off"
              spellCheck={false}
              required
              pattern={String.raw`.*\S.*`}
              aria-describedby={`${id}-hint`}
              value={url}
              onChange={(event) => setDraft(event.currentTarget.value)}
              disabled={busy}
            />
          </div>
          <div>
            <Button type="submit" disabled={busy}>
              {busy && action.variables?.kind === "save" && !isRemoval
                ? "Saving…"
                : "Save Git source"}
            </Button>
          </div>
        </form>
      )}

      <div className="tw:flex tw:flex-wrap tw:gap-2 tw:empty:hidden">
        {pkg === undefined && source && status.data?.can_sync && (
          <SyncNowButton
            source={source}
            busy={busy}
            onSync={() => action.mutate({ kind: "sync" })}
          />
        )}
        <AlertDialog
          open={removing !== null}
          onOpenChange={(open, details) => {
            if (busy) {
              details.cancel();
              return;
            }
            if (open && source) {
              action.reset();
              setRemoving(source.url);
            } else {
              setRemoving(null);
            }
          }}
        >
          {source && canEdit && (
            <AlertDialogTrigger
              render={
                <Button
                  type="button"
                  variant="outline"
                  disabled={busy}
                  ref={remove}
                />
              }
            >
              Remove Git source
            </AlertDialogTrigger>
          )}
          <AlertDialogContent
            initialFocus={cancel}
            finalFocus={() => remove.current ?? input.current ?? result.current}
          >
            <AlertDialogHeader>
              <AlertDialogTitle>Remove Git source?</AlertDialogTitle>
              <AlertDialogDescription>
                {layer
                  ? "This stops synchronization. The last Layer snapshot stays available, and source files remain read-only."
                  : "This stops synchronization. Previously synchronized files are kept."}
              </AlertDialogDescription>
            </AlertDialogHeader>
            {!canRemove && (
              <p
                role="alert"
                className="tw:m-0 tw:text-status-failed-foreground"
              >
                The Git source or your permissions have changed. Review the
                settings before removing it.
              </p>
            )}
            {action.error && (
              <p
                role="alert"
                className="tw:m-0 tw:wrap-anywhere tw:text-status-failed-foreground"
              >
                {problemMessage(action.error)}
              </p>
            )}
            <AlertDialogFooter>
              <AlertDialogCancel type="button" ref={cancel} disabled={busy}>
                Cancel
              </AlertDialogCancel>
              <AlertDialogAction
                type="button"
                variant="destructive"
                disabled={busy || !canRemove}
                onClick={() =>
                  action.mutate(
                    { kind: "save", url: null },
                    {
                      onSuccess: () => {
                        setRemoving(null);
                        setDraft(null);
                      },
                    },
                  )
                }
              >
                {busy ? "Removing…" : "Remove Git source"}
              </AlertDialogAction>
            </AlertDialogFooter>
          </AlertDialogContent>
        </AlertDialog>
      </div>

      <div
        ref={result}
        tabIndex={-1}
        role="status"
        className="tw:text-sm tw:text-muted-foreground"
      >
        {action.isSuccess &&
          (action.variables?.kind === "sync"
            ? "Synchronization requested."
            : isRemoval
              ? "Git source removed."
              : "Git source saved.")}
      </div>
      {removing === null && action.error && (
        <p
          role="alert"
          className="tw:m-0 tw:wrap-anywhere tw:text-status-failed-foreground"
        >
          {problemMessage(action.error)}
        </p>
      )}
    </section>
  );
}
