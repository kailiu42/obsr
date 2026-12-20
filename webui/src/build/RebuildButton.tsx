import { useQuery } from "@tanstack/react-query";
import { RotateCw } from "lucide-react";
import { useId, useRef, useState, type FormEvent } from "react";
import { problemMessage } from "../api/problemMessage";
import { projectOptions } from "../api/queries/projects";
import { useRebuild } from "../api/queries/rebuild";
import { Button } from "../components/ui/button";
import {
  Dialog,
  DialogClose,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "../components/ui/dialog";
import "./build-workflow.css";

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
  const repositoryField = useRef<HTMLSelectElement>(null);
  const details = useQuery({
    ...projectOptions(project),
    enabled: show && canRebuild,
  });
  const rebuild = useRebuild(project);
  const repositories = show ? details.data?.repositories : undefined;
  const needsRepositories = canRebuild && !repositories;
  const archs =
    repositories &&
    (repository
      ? repositories.find(({ name }) => name === repository)?.archs
      : [...new Set(repositories.flatMap((repo) => repo.archs))]);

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
    <Dialog
      open={show}
      onOpenChange={(open, event) => {
        if (rebuild.isPending) {
          event.cancel();
          return;
        }
        if (open) {
          rebuild.reset();
          setRepository("");
          setArch("");
        }
        setShow(open);
      }}
    >
      {canRebuild && (
        <DialogTrigger
          render={
            <Button
              type="button"
              variant="outline"
              className="build-action-outline build-rebuild-trigger"
            />
          }
        >
          <RotateCw aria-hidden="true" />
          Trigger Rebuild
        </DialogTrigger>
      )}
      <span
        role="status"
        className={`build-rebuild-feedback${rebuild.isSuccess ? "" : " tw:sr-only"}`}
      >
        {rebuild.isSuccess ? "Rebuild accepted." : null}
      </span>
      <DialogContent
        className="core-dialog core-rebuild-dialog"
        showCloseButton={false}
        initialFocus={repositoryField}
      >
        <DialogHeader>
          <DialogTitle>Trigger Rebuild</DialogTitle>
          <DialogDescription>
            {pkg === undefined
              ? `Rebuild packages in ${project}.`
              : `Rebuild ${pkg} in ${project}.`}
          </DialogDescription>
        </DialogHeader>
        <form method="post" onSubmit={submit}>
          <fieldset disabled={unavailable}>
            <legend className="tw:sr-only">Build targets</legend>
            <div className="build-filter-field">
              <label htmlFor={`${id}-repository`}>Repository</label>
              <select
                ref={repositoryField}
                id={`${id}-repository`}
                name="repository"
                value={repository}
                onChange={(event) => {
                  const name = event.currentTarget.value;
                  setRepository(name);
                  if (
                    arch &&
                    name &&
                    !repositories
                      ?.find((repo) => repo.name === name)
                      ?.archs.includes(arch)
                  ) {
                    setArch("");
                  }
                }}
              >
                <option value="">All repositories</option>
                {repositories?.map(({ name }) => (
                  <option key={name} value={name}>
                    {name}
                  </option>
                ))}
              </select>
            </div>
            <div className="build-filter-field">
              <label htmlFor={`${id}-arch`}>Architecture</label>
              <select
                id={`${id}-arch`}
                name="arch"
                value={arch}
                onChange={(event) => setArch(event.currentTarget.value)}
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
          {needsRepositories &&
            (details.isError ? (
              <div className="rebuild-query-error">
                <p role="alert" className="core-error">
                  {problemMessage(details.error)}
                </p>
                <Button
                  type="button"
                  variant="outline"
                  className="build-action-outline"
                  disabled={details.isFetching}
                  onClick={() => void details.refetch()}
                >
                  Retry loading repositories
                </Button>
              </div>
            ) : (
              <p role="status" className="core-muted">
                Loading repositories…
              </p>
            ))}
          {error && (
            <p role="alert" className="core-error">
              {error}
            </p>
          )}
          <DialogFooter>
            <DialogClose
              render={
                <Button
                  type="button"
                  variant="outline"
                  className="build-action-outline"
                />
              }
              disabled={rebuild.isPending}
            >
              Cancel
            </DialogClose>
            <Button type="submit" disabled={!repositories || unavailable}>
              {rebuild.isPending ? "Triggering rebuild…" : "Trigger Rebuild"}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
