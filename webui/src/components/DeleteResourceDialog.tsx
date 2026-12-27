import { useRouter } from "@tanstack/react-router";
import { useId, useRef, useState, type FormEvent } from "react";
import { problemMessage } from "../api/problemMessage";
import { useDeleteResource } from "../api/queries/delete";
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
} from "./ui/alert-dialog";
import { Button } from "./ui/button";
import { Input } from "./ui/input";
import { Textarea } from "./ui/textarea";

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
  const submitting = useRef(false);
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

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (submitting.current || busy || !canDelete || confirmation !== name)
      return;
    submitting.current = true;
    const href = router.state.location.href;
    deletion.mutate(
      {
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
      },
      {
        onSettled() {
          submitting.current = false;
        },
      },
    );
  }

  return (
    <AlertDialog
      open={show}
      onOpenChange={(open, details) => {
        if (submitting.current || busy || (open && !canDelete)) {
          details.cancel();
          return;
        }
        if (open) {
          setConfirmation("");
          setComment("");
          deletion.reset();
        }
        setShow(open);
      }}
    >
      {canDelete && (
        <AlertDialogTrigger
          render={<Button type="button" variant="destructive-outline" />}
        >
          {action}
        </AlertDialogTrigger>
      )}
      <AlertDialogContent
        className="tw:overscroll-contain"
        initialFocus={cancel}
      >
        <form method="post" onSubmit={submit} className="tw:grid tw:gap-4">
          <AlertDialogHeader className="tw:place-items-start tw:text-left">
            <AlertDialogTitle>{action}?</AlertDialogTitle>
            <AlertDialogDescription className="tw:[&_strong]:font-mono tw:[&_strong]:[overflow-wrap:anywhere]">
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
            </AlertDialogDescription>
          </AlertDialogHeader>
          <div className="tw:grid tw:gap-1.5">
            <label
              className="tw:text-sm tw:font-medium tw:[overflow-wrap:anywhere]"
              htmlFor={`${id}-confirmation`}
            >
              Type <strong className="tw:font-mono">{name}</strong> to confirm
            </label>
            <Input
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
          <div className="tw:grid tw:gap-1.5">
            <label
              className="tw:text-sm tw:font-medium"
              htmlFor={`${id}-comment`}
            >
              Reason (optional)
            </label>
            <Textarea
              id={`${id}-comment`}
              rows={2}
              value={comment}
              onChange={(event) => setComment(event.target.value)}
              disabled={busy || !canDelete}
            />
          </div>
          <p
            role="status"
            className={
              busy ? "tw:m-0 tw:text-sm tw:text-muted-foreground" : "tw:sr-only"
            }
          >
            {busy && `Deleting ${kind}…`}
          </p>
          {error && (
            <p
              className="tw:m-0 tw:text-sm tw:text-status-failed-foreground"
              role="alert"
            >
              {error}
            </p>
          )}
          <AlertDialogFooter className="tw:flex-col tw:sm:flex-row">
            <AlertDialogCancel type="button" ref={cancel} disabled={busy}>
              Cancel
            </AlertDialogCancel>
            {canDelete && (
              <AlertDialogAction
                type="submit"
                variant="destructive"
                disabled={busy || confirmation !== name}
              >
                {action}
              </AlertDialogAction>
            )}
          </AlertDialogFooter>
        </form>
      </AlertDialogContent>
    </AlertDialog>
  );
}
