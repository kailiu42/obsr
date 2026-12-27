import { useIsMutating, useQueryClient } from "@tanstack/react-query";
import { useId, useRef, useState } from "react";
import { problemMessage } from "../api/problemMessage";
import { useBuildControl } from "../api/queries/buildControl";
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

const actions = ["abortbuild", "restartbuild", "wipebinaries"] as const;
type Action = (typeof actions)[number];

const labels = {
  abortbuild: "Abort build",
  restartbuild: "Restart build",
  wipebinaries: "Wipe binaries",
} satisfies Record<Action, string>;

type Props = {
  project: string;
  packageName: string;
  target?: { repository: string; arch: string };
  canWrite: boolean;
  running?: boolean;
  wipe?: boolean;
};

export function BuildControls(props: Props) {
  const { project, packageName, target } = props;
  // Never carry a confirmation over to a different package or build target.
  return (
    <ScopedBuildControls
      key={JSON.stringify([
        project,
        packageName,
        target?.repository,
        target?.arch,
      ])}
      {...props}
    />
  );
}

function ScopedBuildControls({
  project,
  packageName,
  target,
  canWrite,
  running,
  wipe,
}: Props) {
  const id = useId();
  const [open, setOpen] = useState(false);
  const [action, setAction] = useState<Action>();
  const cancelButton = useRef<HTMLButtonElement>(null);
  const mutation = useBuildControl(project, packageName);
  const client = useQueryClient();
  const mutationFilter = {
    mutationKey: ["build-control", project, packageName],
    exact: true,
  };
  const pending = useIsMutating(mutationFilter) > 0;

  function allowed(command: Action) {
    return (
      canWrite === true &&
      (command === "wipebinaries"
        ? wipe === true
        : running === true && !!target)
    );
  }

  function confirm() {
    // Check the cache directly: its pending state changes before React rerenders.
    if (
      !open ||
      !action ||
      !allowed(action) ||
      client.isMutating(mutationFilter)
    )
      return;
    const options = { onSuccess: () => setOpen(false) };
    if (action === "wipebinaries") {
      mutation.mutate({ project, packageName, action, target }, options);
    } else if (target) {
      mutation.mutate({ project, packageName, action, target }, options);
    }
  }

  if (!open && !mutation.isSuccess && !actions.some(allowed)) return null;

  const scope = target
    ? `${packageName} in ${project} for ${target.repository} / ${target.arch}`
    : `${packageName} in ${project} across all repositories and architectures`;
  const error = mutation.isError
    ? problemMessage(mutation.error)
    : !canWrite
      ? "You no longer have permission to perform this action."
      : action && !allowed(action)
        ? action === "wipebinaries"
          ? "Wiping binaries is no longer available here."
          : "This build is no longer reported as running."
        : null;

  return (
    <Dialog
      open={open}
      triggerId={action ? `${id}-${action}` : undefined}
      disablePointerDismissal
      onOpenChange={(nextOpen, event) => {
        if (nextOpen) {
          const nextAction = actions.find(
            (command) => event.trigger?.id === `${id}-${command}`,
          );
          if (
            !nextAction ||
            !allowed(nextAction) ||
            client.isMutating(mutationFilter)
          ) {
            event.cancel();
            return;
          }
          mutation.reset();
          setAction(nextAction);
        } else if (mutation.isPending) {
          event.cancel();
          return;
        }
        setOpen(nextOpen);
      }}
    >
      {actions.map((command) =>
        allowed(command) ? (
          <DialogTrigger
            key={command}
            id={`${id}-${command}`}
            disabled={pending}
            render={
              <Button
                type="button"
                variant="outline"
                className="build-action-outline"
              />
            }
          >
            {labels[command]}
          </DialogTrigger>
        ) : null,
      )}
      <span
        role="status"
        className={
          mutation.isSuccess
            ? "tw:text-status-succeeded-foreground"
            : "tw:sr-only"
        }
      >
        {mutation.isSuccess &&
          "Request accepted. The operation may still be in progress."}
      </span>
      {action && (
        <DialogContent
          className="core-dialog"
          showCloseButton={false}
          initialFocus={cancelButton}
        >
          <DialogHeader>
            <DialogTitle>{labels[action]}</DialogTitle>
            <DialogDescription>
              {action === "wipebinaries"
                ? `Delete built binaries for ${scope}? This cannot be undone and will not cancel builds.`
                : `${labels[action]} for ${scope}?`}
            </DialogDescription>
          </DialogHeader>
          {error && (
            <p role="alert" className="core-error">
              {error}
            </p>
          )}
          {pending && (
            <p className="core-muted">
              {mutation.isPending
                ? "Sending request…"
                : "Another request for this package is in progress."}
            </p>
          )}
          <DialogFooter>
            <DialogClose
              ref={cancelButton}
              disabled={mutation.isPending}
              render={
                <Button
                  type="button"
                  variant="outline"
                  className="build-action-outline"
                />
              }
            >
              Cancel
            </DialogClose>
            <Button
              type="button"
              variant={action === "restartbuild" ? "default" : "destructive"}
              disabled={!allowed(action) || pending}
              onClick={confirm}
            >
              {labels[action]}
            </Button>
          </DialogFooter>
        </DialogContent>
      )}
    </Dialog>
  );
}
