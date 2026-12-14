import { type FormEvent, useId, useRef, useState } from "react";
import Modal from "react-bootstrap/Modal";
import { problemMessage } from "../../api/problemMessage";
import {
  isStaleSourceRevision,
  isWritableSourceFile,
  reloadSourceHead,
  useCommitSources,
} from "../../api/queries/sources";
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
  const [draftRev, setDraftRev] = useState<number | null>(null);
  if (!isWritableSourceFile(filename)) return null;

  return (
    <>
      {canDelete && (
        <button
          type="button"
          className="btn btn-sm btn-outline-danger"
          onClick={() => setDraftRev(baseRev)}
          aria-label={`Delete ${filename}`}
        >
          Delete
        </button>
      )}
      {draftRev !== null && (
        <DeleteFileDialog
          project={project}
          pkg={pkg}
          filename={filename}
          initialRev={draftRev}
          canDelete={canDelete}
          close={() => setDraftRev(null)}
        />
      )}
    </>
  );
}

function DeleteFileDialog({
  project,
  pkg,
  filename,
  initialRev,
  canDelete,
  close,
}: {
  project: string;
  pkg: string;
  filename: string;
  initialRev: number;
  canDelete: boolean;
  close: () => void;
}) {
  const id = useId();
  const cancelButton = useRef<HTMLButtonElement>(null);
  const commit = useCommitSources(project, pkg);
  const [draftRev, setDraftRev] = useState(initialRev);
  const [comment, setComment] = useState("");
  const [reloadError, setReloadError] = useState("");
  const [reloading, setReloading] = useState(false);
  const stale = isStaleSourceRevision(commit.error);
  const busy = commit.isPending || reloading;

  async function reload() {
    setReloadError("");
    setReloading(true);
    try {
      setDraftRev(await reloadSourceHead(project, pkg));
      commit.reset();
    } catch (error) {
      setReloadError(problemMessage(error));
    } finally {
      setReloading(false);
    }
  }

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!canDelete || busy || stale) return;
    commit.mutate(
      {
        base_rev: draftRev,
        comment: comment.trim(),
        delete: [filename],
        uploads: [],
      },
      { onSuccess: close },
    );
  }

  return (
    <Modal
      show
      onHide={() => {
        if (!busy) close();
      }}
      onShow={() => cancelButton.current?.focus()}
      backdrop="static"
      keyboard={!busy}
      aria-labelledby={`${id}-title`}
      animation={false}
    >
      <form method="post" onSubmit={submit}>
        <Modal.Header>
          <Modal.Title as="h2" id={`${id}-title`}>
            Delete file?
          </Modal.Title>
        </Modal.Header>
        <Modal.Body>
          <p>
            This deletes <strong className="text-break">{filename}</strong>{" "}
            based on revision {draftRev}. It remains available in earlier
            revisions.
          </p>
          {commit.error && (
            <div
              className={`alert alert-${stale ? "warning" : "danger"}`}
              role="alert"
            >
              <p className={stale && canDelete ? undefined : "mb-0"}>
                {problemMessage(commit.error)}
              </p>
              {stale && canDelete && (
                <button
                  type="button"
                  className="btn btn-secondary"
                  disabled={busy}
                  onClick={() => void reload()}
                >
                  Reload latest
                </button>
              )}
            </div>
          )}
          {reloadError && (
            <p className="alert alert-danger" role="alert">
              {reloadError}
            </p>
          )}
          <CommitMessageField
            disabled={busy || !canDelete}
            value={comment}
            onChange={setComment}
          />
        </Modal.Body>
        <Modal.Footer>
          <button
            type="button"
            className="btn btn-outline-secondary"
            ref={cancelButton}
            disabled={busy}
            onClick={close}
          >
            Cancel
          </button>
          {canDelete && (
            <button
              type="submit"
              className="btn btn-danger"
              disabled={busy || stale}
            >
              {commit.isPending ? "Deleting…" : "Delete file"}
            </button>
          )}
        </Modal.Footer>
      </form>
    </Modal>
  );
}
