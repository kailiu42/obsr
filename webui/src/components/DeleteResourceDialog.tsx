import { useRouter } from "@tanstack/react-router";
import { useId, useRef, useState, type FormEvent } from "react";
import Modal from "react-bootstrap/Modal";
import { problemMessage } from "../api/problemMessage";
import { useDeleteResource } from "../api/queries/delete";

export function DeleteResourceDialog({
  project,
  pkg,
  canDelete,
}: {
  project: string;
  pkg?: string;
  canDelete: boolean;
}) {
  const id = useId();
  const router = useRouter();
  const cancel = useRef<HTMLButtonElement>(null);
  const [show, setShow] = useState(false);
  const [confirmation, setConfirmation] = useState("");
  const [comment, setComment] = useState("");
  const deletion = useDeleteResource(project, pkg);
  const kind = pkg === undefined ? "project" : "package";
  const name = pkg ?? project;
  const action = `Delete ${kind}`;
  const busy = deletion.isPending || deletion.isSuccess;
  const error = deletion.error
    ? problemMessage(deletion.error)
    : !canDelete
      ? `You no longer have permission to delete this ${kind}.`
      : null;

  function open() {
    setConfirmation("");
    setComment("");
    deletion.reset();
    setShow(true);
  }

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy || !canDelete || confirmation !== name) return;
    const href = router.state.location.href;
    deletion.mutate({
      comment,
      async onDeleted() {
        if (router.state.location.href !== href) return;
        if (pkg === undefined) {
          await router.navigate({ to: "/project", replace: true });
        } else {
          await router.navigate({
            to: "/project/show/$project",
            params: { project },
            replace: true,
          });
        }
      },
    });
  }

  return (
    <>
      {canDelete && (
        <button type="button" className="btn btn-outline-danger" onClick={open}>
          {action}
        </button>
      )}
      <Modal
        show={show}
        onHide={() => {
          if (!busy) setShow(false);
        }}
        onShow={() => cancel.current?.focus()}
        backdrop="static"
        keyboard={!busy}
        aria-labelledby={`${id}-title`}
        aria-describedby={`${id}-impact`}
        animation={false}
      >
        <form method="post" onSubmit={submit}>
          <Modal.Header>
            <Modal.Title as="h1" className="fs-5" id={`${id}-title`}>
              {action}?
            </Modal.Title>
          </Modal.Header>
          <Modal.Body>
            <p id={`${id}-impact`}>
              {pkg === undefined ? (
                <>
                  This removes <strong>{project}</strong>, all its packages, and
                  their build results from OBS.
                </>
              ) : (
                <>
                  This removes <strong>{pkg}</strong> from{" "}
                  <strong>{project}</strong>. Its source files and build results
                  will no longer be available in this project.
                </>
              )}{" "}
              You cannot undo this here.
            </p>
            {error && (
              <p className="alert alert-danger" role="alert">
                {error}
              </p>
            )}
            <div className="mb-3">
              <label className="form-label" htmlFor={`${id}-confirmation`}>
                Type <strong>{name}</strong> to confirm
              </label>
              <input
                className="form-control"
                id={`${id}-confirmation`}
                autoCapitalize="none"
                autoComplete="off"
                spellCheck={false}
                required
                value={confirmation}
                onChange={(event) => setConfirmation(event.target.value)}
                disabled={busy || !canDelete}
              />
            </div>
            <div>
              <label className="form-label" htmlFor={`${id}-comment`}>
                Comment (optional)
              </label>
              <textarea
                className="form-control"
                id={`${id}-comment`}
                rows={2}
                value={comment}
                onChange={(event) => setComment(event.target.value)}
                disabled={busy || !canDelete}
              />
            </div>
          </Modal.Body>
          <Modal.Footer>
            <button
              type="button"
              className="btn btn-outline-secondary"
              ref={cancel}
              disabled={busy}
              onClick={() => setShow(false)}
            >
              Cancel
            </button>
            {canDelete && (
              <button
                type="submit"
                className="btn btn-danger"
                disabled={busy || confirmation !== name}
              >
                {busy ? "Deleting…" : action}
              </button>
            )}
          </Modal.Footer>
        </form>
      </Modal>
    </>
  );
}
