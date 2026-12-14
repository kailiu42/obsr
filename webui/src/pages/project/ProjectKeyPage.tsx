import { useQuery } from "@tanstack/react-query";
import { useParams } from "@tanstack/react-router";
import { useId, useRef, useState, type FormEvent } from "react";
import Modal from "react-bootstrap/Modal";
import type { Schema } from "../../api/client";
import { downloadBlob } from "../../api/download";
import { problemMessage } from "../../api/problemMessage";
import { projectKeyOptions, useChangeProjectKey } from "../../api/queries/keys";
import { useSession, useSessionExpired } from "../../auth";

type KeyAction = keyof Schema["KeyPermissions"];

const replaceLabel = "Replace signing key";
const confirmation = {
  create: {
    label: "Generate signing key",
    description:
      "Generating a new signing key will replace any existing key owned by this project. Anyone verifying newly signed builds will need the new public key.",
  },
  extend: {
    label: "Extend signing key",
    description: "Extend the expiration of the project’s own signing key.",
  },
  delete: {
    label: "Delete signing key",
    description:
      "This retires the project’s own key. Future builds will use an inherited key if one is available.",
  },
} satisfies Record<KeyAction, { label: string; description: string }>;

const success = {
  create: "Signing key generated.",
  extend: "Signing key extended.",
  delete: "Signing key deleted.",
} satisfies Record<KeyAction, string>;

const expirationFormat = new Intl.DateTimeFormat(undefined, {
  dateStyle: "medium",
  timeStyle: "short",
});

function KeyDetails({ publicKey }: { publicKey: Schema["PublicProjectKey"] }) {
  const { source, source_project, fingerprint, algorithm, expires_at } =
    publicKey;
  const expiration = expires_at === null ? null : new Date(expires_at * 1000);
  return (
    <dl className="row mb-3">
      <dt className="col-sm-3 col-lg-2">Source</dt>
      <dd className="col-sm-9 col-lg-10 text-break">
        {source === "project"
          ? "This project’s own key"
          : source === "ancestor"
            ? `Inherited from ${source_project}`
            : "Global fallback key"}
      </dd>
      <dt className="col-sm-3 col-lg-2">Fingerprint</dt>
      <dd className="col-sm-9 col-lg-10">
        <code className="text-body text-break">{fingerprint}</code>
      </dd>
      <dt className="col-sm-3 col-lg-2">Algorithm</dt>
      <dd className="col-sm-9 col-lg-10">{algorithm}</dd>
      <dt className="col-sm-3 col-lg-2">Expires</dt>
      <dd className="col-sm-9 col-lg-10">
        {expiration ? (
          <time dateTime={expiration.toISOString()}>
            {expirationFormat.format(expiration)}
          </time>
        ) : (
          "Never expires"
        )}
      </dd>
    </dl>
  );
}

export function ProjectKeyPage() {
  const { project } = useParams({ from: "/project/key/$project" });
  return <ProjectKey key={project} project={project} />;
}

function ProjectKey({ project }: { project: string }) {
  const source = useQuery(projectKeyOptions(project));
  const session = useSession();
  const expired = useSessionExpired();
  const change = useChangeProjectKey(project);
  const [dialog, setDialog] = useState<{
    action: KeyAction;
    fingerprint: string | null;
  } | null>(null);
  const id = useId();
  const cancel = useRef<HTMLButtonElement>(null);
  const duration = useRef<HTMLInputElement>(null);
  const publicKey = source.data?.key;
  const ownKey = publicKey?.source === "project" ? publicKey : null;
  const fingerprint = ownKey?.fingerprint ?? null;
  const permissions =
    session.data?.user && !expired && !source.isError
      ? source.data?.permissions
      : undefined;
  const refreshing = source.fetchStatus !== "idle";
  const writesBlocked = refreshing || change.isPending;
  const canConfirm =
    !writesBlocked &&
    dialog !== null &&
    permissions?.[dialog.action] &&
    fingerprint === dialog.fingerprint;
  const dialogLabel =
    dialog?.action === "create" && dialog.fingerprint !== null
      ? replaceLabel
      : dialog && confirmation[dialog.action].label;
  const error = change.error && problemMessage(change.error);

  function open(action: KeyAction) {
    if (writesBlocked || !permissions?.[action]) return;
    change.reset();
    setDialog({ action, fingerprint });
  }

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!dialog || !canConfirm) return;
    const { action } = dialog;
    const days = duration.current?.valueAsNumber;
    change.mutate(
      action === "extend"
        ? days === undefined || Number.isNaN(days)
          ? { action }
          : { action, days }
        : { action },
      { onSuccess: () => setDialog(null) },
    );
  }

  return (
    <>
      <h2 className="h4 mb-3">Signing Key</h2>
      <div
        role="status"
        className={change.isSuccess ? "alert alert-success" : "visually-hidden"}
      >
        {change.isSuccess && success[change.variables.action]}
      </div>
      {!dialog && error && (
        <p role="alert" className="alert alert-danger">
          {error}
        </p>
      )}
      {source.isPending ? (
        <p>Loading signing key…</p>
      ) : source.isError ? (
        <>
          <p role="alert" className="alert alert-danger">
            Could not load the signing key. {problemMessage(source.error)}
          </p>
          <button
            type="button"
            className="btn btn-outline-secondary"
            disabled={source.isFetching}
            onClick={() => void source.refetch()}
          >
            Retry loading signing key
          </button>
        </>
      ) : (
        <>
          {publicKey ? (
            <KeyDetails publicKey={publicKey} />
          ) : (
            <p>No signing key is available for this project.</p>
          )}
          {permissions && refreshing && !dialog && (
            <p>Refreshing signing key and permissions…</p>
          )}
          <div className="d-flex flex-wrap gap-2">
            {publicKey && (
              <button
                type="button"
                className="btn btn-outline-primary"
                disabled={change.isPending}
                onClick={() =>
                  downloadBlob(
                    new Blob([publicKey.armored], {
                      type: "application/pgp-keys",
                    }),
                    `${project.replaceAll(":", "-")}.asc`,
                  )
                }
              >
                Download public key (.asc)
              </button>
            )}
            {permissions?.create && (
              <button
                type="button"
                className={`btn ${ownKey ? "btn-outline-danger" : "btn-primary"}`}
                disabled={writesBlocked}
                onClick={() => open("create")}
              >
                {ownKey ? replaceLabel : confirmation.create.label}
              </button>
            )}
            {permissions?.extend && ownKey && (
              <button
                type="button"
                className="btn btn-outline-secondary"
                disabled={writesBlocked}
                onClick={() => open("extend")}
              >
                {confirmation.extend.label}
              </button>
            )}
            {permissions?.delete && ownKey && (
              <button
                type="button"
                className="btn btn-outline-danger"
                disabled={writesBlocked}
                onClick={() => open("delete")}
              >
                {confirmation.delete.label}
              </button>
            )}
          </div>
        </>
      )}
      {dialog && (
        <Modal
          show
          animation={false}
          backdrop="static"
          keyboard={!change.isPending}
          onHide={() => {
            if (!change.isPending) setDialog(null);
          }}
          onShow={() =>
            (dialog.action === "extend" ? duration : cancel).current?.focus()
          }
          aria-labelledby={`${id}-title`}
          aria-describedby={`${id}-description`}
        >
          <form method="post" onSubmit={submit}>
            <Modal.Header>
              <Modal.Title as="h2" id={`${id}-title`}>
                {dialogLabel}
              </Modal.Title>
            </Modal.Header>
            <Modal.Body>
              <p id={`${id}-description`}>
                {confirmation[dialog.action].description}
              </p>
              {dialog.action === "extend" && (
                <>
                  <label className="form-label" htmlFor={`${id}-days`}>
                    Days to extend (optional)
                  </label>
                  <p className="form-text mt-0" id={`${id}-days-help`}>
                    Enter a whole number from 0 to 99,999. Leave blank or enter
                    0 to use the signer’s default.
                  </p>
                  <input
                    className="form-control"
                    id={`${id}-days`}
                    name="days"
                    type="number"
                    min={0}
                    max={99999}
                    step={1}
                    ref={duration}
                    aria-describedby={`${id}-days-help`}
                    disabled={!canConfirm}
                  />
                </>
              )}
              {error ? (
                <p role="alert" className="alert alert-danger mt-3 mb-0">
                  {error}
                </p>
              ) : refreshing && !change.isPending ? (
                <p className="mb-0">Refreshing signing key and permissions…</p>
              ) : !canConfirm && !change.isPending ? (
                <p role="alert" className="alert alert-warning mb-0">
                  The signing key or your permissions have changed. Cancel and
                  review the current key before trying again.
                </p>
              ) : null}
            </Modal.Body>
            <Modal.Footer>
              <button
                type="button"
                className="btn btn-outline-secondary"
                ref={cancel}
                disabled={change.isPending}
                onClick={() => setDialog(null)}
              >
                Cancel
              </button>
              <button
                type="submit"
                className={`btn ${dialog.action === "extend" ? "btn-primary" : "btn-danger"}`}
                disabled={!canConfirm}
              >
                {change.isPending ? "Updating signing key…" : dialogLabel}
              </button>
            </Modal.Footer>
          </form>
        </Modal>
      )}
    </>
  );
}
