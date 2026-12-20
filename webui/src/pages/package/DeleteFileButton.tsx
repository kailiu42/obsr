import { type FormEvent, type RefObject, useRef, useState } from "react";
import { problemMessage } from "../../api/problemMessage";
import {
  isStaleSourceRevision,
  isWritableSourceFile,
  reloadSourceHead,
  useCommitSources,
} from "../../api/queries/sources";
import { Button } from "../../components/ui/button";
import {
  Dialog,
  DialogClose,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "../../components/ui/dialog";
import { CommitMessageField } from "./CommitMessageField";

type Props = {
  project: string;
  pkg: string;
  filename: string;
  baseRev: number;
  canDelete?: boolean;
};

export function DeleteFileButton({
  project,
  pkg,
  filename,
  baseRev,
  canDelete = true,
}: Props) {
  const [dialog, setDialog] = useState({ open: false, rev: baseRev, key: 0 });
  const cancelButton = useRef<HTMLButtonElement>(null);
  const operation = useRef(false);
  if (!isWritableSourceFile(filename)) return null;

  function close() {
    setDialog((current) => ({ ...current, open: false }));
  }

  return (
    <Dialog
      open={dialog.open}
      disablePointerDismissal
      onOpenChange={(open, details) => {
        if (operation.current || (open && !canDelete)) {
          details.cancel();
        } else if (open) {
          setDialog((current) => ({
            open: true,
            rev: baseRev,
            key: current.key + 1,
          }));
        } else {
          close();
        }
      }}
    >
      {canDelete && (
        <DialogTrigger
          aria-label={`Delete ${filename}`}
          render={<Button type="button" size="sm" variant="destructive" />}
        >
          Delete
        </DialogTrigger>
      )}
      <DialogContent
        className="core-dialog"
        initialFocus={cancelButton}
        showCloseButton={false}
      >
        <DeleteFileForm
          key={dialog.key}
          project={project}
          pkg={pkg}
          filename={filename}
          initialRev={dialog.rev}
          canDelete={canDelete}
          operation={operation}
          cancelButton={cancelButton}
          close={close}
        />
      </DialogContent>
    </Dialog>
  );
}

function DeleteFileForm({
  project,
  pkg,
  filename,
  initialRev,
  canDelete,
  operation,
  cancelButton,
  close,
}: {
  project: string;
  pkg: string;
  filename: string;
  initialRev: number;
  canDelete: boolean;
  operation: RefObject<boolean>;
  cancelButton: RefObject<HTMLButtonElement | null>;
  close: () => void;
}) {
  const commit = useCommitSources(project, pkg);
  const [draftRev, setDraftRev] = useState(initialRev);
  const [comment, setComment] = useState("");
  const [reloadError, setReloadError] = useState("");
  const [reloading, setReloading] = useState(false);
  const stale = isStaleSourceRevision(commit.error);
  const busy = commit.isPending || commit.isSuccess || reloading;

  async function reload() {
    if (operation.current || !canDelete) return;
    operation.current = true;
    setReloadError("");
    setReloading(true);
    try {
      setDraftRev(await reloadSourceHead(project, pkg));
      commit.reset();
    } catch (error) {
      setReloadError(problemMessage(error));
    } finally {
      operation.current = false;
      setReloading(false);
    }
  }

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (operation.current || !canDelete || busy || stale) return;
    operation.current = true;
    commit.mutate(
      {
        base_rev: draftRev,
        comment: comment.trim(),
        delete: [filename],
        uploads: [],
      },
      {
        onSuccess: close,
        onSettled() {
          operation.current = false;
        },
      },
    );
  }

  return (
    <form method="post" onSubmit={submit} className="tw:grid tw:gap-4">
      <DialogHeader>
        <DialogTitle render={<h2 />}>Delete file?</DialogTitle>
        <DialogDescription>
          This deletes <strong className="tw:font-mono">{filename}</strong>{" "}
          based on revision {draftRev}. It remains available in earlier
          revisions.
        </DialogDescription>
      </DialogHeader>
      {commit.error && (
        <div
          className={`source-alert ${stale ? "source-warning" : "core-error"}`}
        >
          <p role="alert">{problemMessage(commit.error)}</p>
          {stale && canDelete && (
            <Button
              type="button"
              variant="secondary"
              disabled={busy}
              onClick={() => void reload()}
            >
              Reload latest
            </Button>
          )}
        </div>
      )}
      {reloadError && (
        <div className="source-alert core-error">
          <p role="alert">{reloadError}</p>
        </div>
      )}
      <CommitMessageField
        disabled={busy || !canDelete}
        value={comment}
        onChange={setComment}
      />
      <DialogFooter className="tw:flex-col tw:sm:flex-row">
        <DialogClose
          render={<Button type="button" variant="outline" />}
          ref={cancelButton}
          disabled={busy}
        >
          Cancel
        </DialogClose>
        {canDelete && (
          <Button type="submit" variant="destructive" disabled={busy || stale}>
            {commit.isPending || commit.isSuccess ? "Deleting…" : "Delete file"}
          </Button>
        )}
      </DialogFooter>
    </form>
  );
}
