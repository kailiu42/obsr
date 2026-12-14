import { useQuery } from "@tanstack/react-query";
import { useId, useState, type FormEvent } from "react";
import Modal from "react-bootstrap/Modal";
import { problemMessage } from "../api/problemMessage";
import { projectOptions } from "../api/queries/projects";
import { useRebuild } from "../api/queries/rebuild";

export function RebuildButton({
  project,
  pkg,
  canRebuild,
}: {
  project: string;
  pkg?: string;
  canRebuild: boolean;
}) {
  const id = useId();
  const [show, setShow] = useState(false);
  const [repository, setRepository] = useState("");
  const [arch, setArch] = useState("");
  const details = useQuery({
    ...projectOptions(project),
    enabled: show && canRebuild,
  });
  const rebuild = useRebuild(project);
  const repositories = show ? details.data?.repositories : undefined;
  const archs =
    repositories &&
    (repository
      ? repositories.find(({ name }) => name === repository)?.archs
      : [...new Set(repositories.flatMap((repo) => repo.archs))]);

  function open() {
    rebuild.reset();
    setRepository("");
    setArch("");
    setShow(true);
  }

  const unavailable = !canRebuild || rebuild.isPending;
  const error = rebuild.isError
    ? problemMessage(rebuild.error)
    : !canRebuild
      ? "You no longer have permission to trigger this rebuild."
      : null;

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!repositories || unavailable) return;
    rebuild.mutate(
      { pkg, repository: repository || undefined, arch: arch || undefined },
      { onSuccess: () => setShow(false) },
    );
  }

  return (
    <>
      {canRebuild && (
        <button
          type="button"
          className="btn btn-outline-primary"
          onClick={open}
        >
          Trigger Rebuild
        </button>
      )}
      <span
        role="status"
        className={rebuild.isSuccess ? undefined : "visually-hidden"}
      >
        {rebuild.isSuccess ? "Rebuild accepted." : null}
      </span>
      <Modal
        show={show}
        onHide={() => !rebuild.isPending && setShow(false)}
        aria-labelledby={`${id}-title`}
        animation={false}
      >
        <Modal.Header>
          <Modal.Title as="h1" className="fs-5" id={`${id}-title`}>
            Trigger Rebuild
          </Modal.Title>
        </Modal.Header>
        <form method="post" onSubmit={submit}>
          <Modal.Body>
            <p>
              {pkg === undefined
                ? `Rebuild packages in ${project}.`
                : `Rebuild ${pkg} in ${project}.`}
            </p>
            {!repositories ? (
              !canRebuild ? null : details.isError ? (
                <>
                  <p role="alert" className="alert alert-danger">
                    {problemMessage(details.error)}
                  </p>
                  <button
                    type="button"
                    className="btn btn-outline-secondary"
                    disabled={details.isFetching}
                    onClick={() => void details.refetch()}
                  >
                    Retry loading repositories
                  </button>
                </>
              ) : (
                <p role="status">Loading repositories…</p>
              )
            ) : (
              <fieldset disabled={unavailable}>
                <legend className="visually-hidden">Build targets</legend>
                <div className="mb-3">
                  <label className="form-label" htmlFor={`${id}-repository`}>
                    Repository
                  </label>
                  <select
                    className="form-select"
                    id={`${id}-repository`}
                    name="repository"
                    value={repository}
                    onChange={(event) => {
                      const name = event.target.value;
                      setRepository(name);
                      if (
                        arch &&
                        name &&
                        !repositories
                          .find((repo) => repo.name === name)
                          ?.archs.includes(arch)
                      ) {
                        setArch("");
                      }
                    }}
                  >
                    <option value="">All repositories</option>
                    {repositories.map(({ name }) => (
                      <option key={name} value={name}>
                        {name}
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="form-label" htmlFor={`${id}-arch`}>
                    Architecture
                  </label>
                  <select
                    className="form-select"
                    id={`${id}-arch`}
                    name="arch"
                    value={arch}
                    onChange={(event) => setArch(event.target.value)}
                  >
                    <option value="">All architectures</option>
                    {archs?.map((option) => (
                      <option key={option} value={option}>
                        {option}
                      </option>
                    ))}
                  </select>
                </div>
              </fieldset>
            )}
            {error && (
              <p role="alert" className="alert alert-danger mt-3 mb-0">
                {error}
              </p>
            )}
          </Modal.Body>
          <Modal.Footer>
            <button
              type="button"
              className="btn btn-outline-secondary"
              disabled={rebuild.isPending}
              onClick={() => setShow(false)}
            >
              Cancel
            </button>
            <button
              type="submit"
              className="btn btn-primary"
              disabled={!repositories || unavailable}
            >
              {rebuild.isPending ? "Triggering rebuild…" : "Trigger Rebuild"}
            </button>
          </Modal.Footer>
        </form>
      </Modal>
    </>
  );
}
