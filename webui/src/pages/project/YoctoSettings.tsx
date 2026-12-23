import { useMutation, useQuery } from "@tanstack/react-query";
import { useId, useRef, useState, type FormEvent } from "react";
import { sessionOptions, type Schema } from "../../api/client";
import { keys } from "../../api/keys";
import {
  invalidatePermissions,
  problemMessage,
} from "../../api/problemMessage";
import { projectScmsyncOptions } from "../../api/queries/scmsync";
import { setYoctoRole, yoctoRoleOptions } from "../../api/queries/yocto";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "../../components/ui/alert-dialog";
import { Button } from "../../components/ui/button";
import { ProjectTrustDomain } from "../admin/ProjectTrustDomain";

type Role = Schema["YoctoRoleName"];
const roleLabels = {
  layer: "Layer",
  bitbake: "BitBake",
  composition: "Composition",
} satisfies Record<Role, string>;
const roles = Object.keys(roleLabels) as Role[];

export function YoctoSettings({
  project,
  canEdit,
}: {
  project: string;
  canEdit: boolean;
}) {
  const id = useId();
  const options = yoctoRoleOptions(project);
  const current = useQuery(options);
  const [selected, setSelected] = useState<Role | null>(null);
  const [confirming, setConfirming] = useState(false);
  const cancel = useRef<HTMLButtonElement>(null);
  const submit = useRef<HTMLButtonElement>(null);
  const result = useRef<HTMLDivElement>(null);
  const install = useMutation({
    async mutationFn(role: Role, { client }) {
      const { csrf_token } = await client.ensureQueryData(sessionOptions);
      if (!csrf_token) throw new Error("Sign in again to set the Yocto role.");
      return setYoctoRole(project, role, csrf_token);
    },
    async onSuccess(saved, _role, _previous, { client }) {
      await client.cancelQueries({ queryKey: options.queryKey, exact: true });
      setConfirming(false);
      client.setQueryData(options.queryKey, saved);
      await client.invalidateQueries({
        queryKey: keys.document(project, undefined, "meta"),
        exact: true,
      });
      void client.invalidateQueries({ queryKey: keys.project(project) });
      void client.invalidateQueries({
        queryKey: projectScmsyncOptions(project).queryKey,
      });
    },
    onError(error, _role, _previous, { client }) {
      invalidatePermissions(error, project);
      void client.invalidateQueries({
        queryKey: options.queryKey,
        exact: true,
      });
    },
  });
  const role = current.data?.role;
  const canInstall = role === null && canEdit;

  function review(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (canInstall && selected) setConfirming(true);
  }

  return (
    <section className="tw:grid tw:min-w-0 tw:gap-4 tw:rounded-lg tw:border tw:border-border tw:bg-card tw:p-4">
      <h2 id={`${id}-heading`} className="tw:m-0 tw:text-lg tw:font-semibold">
        Yocto settings
      </h2>
      {current.isPending && <p className="tw:m-0">Loading Yocto role…</p>}
      {current.error && (
        <p
          role="alert"
          className="tw:m-0 tw:wrap-anywhere tw:text-status-failed-foreground"
        >
          Could not load the Yocto role: {problemMessage(current.error)}
        </p>
      )}
      {role !== undefined && (
        <p className="tw:m-0 tw:text-sm">
          Yocto role: <strong>{role ? roleLabels[role] : "Not set"}</strong>
        </p>
      )}
      {canInstall && (
        <form
          aria-labelledby={`${id}-heading`}
          method="post"
          className="tw:grid tw:gap-3"
          onSubmit={review}
        >
          <fieldset className="tw:m-0 tw:flex tw:flex-wrap tw:gap-x-5 tw:gap-y-1 tw:border-0 tw:p-0">
            <legend className="tw:p-0 tw:text-sm tw:text-muted-foreground">
              Choose a role for this project. Once set, it cannot be changed.
            </legend>
            {roles.map((choice) => (
              <label
                key={choice}
                className="tw:inline-flex tw:min-h-8 tw:items-center tw:gap-2 tw:text-sm"
              >
                <input
                  type="radio"
                  name="role"
                  value={choice}
                  required
                  checked={selected === choice}
                  onChange={() => setSelected(choice)}
                />
                {roleLabels[choice]}
              </label>
            ))}
          </fieldset>
          <div>
            <Button type="submit" ref={submit} disabled={install.isPending}>
              Set Yocto role
            </Button>
          </div>
        </form>
      )}
      <AlertDialog
        open={confirming}
        onOpenChange={(open, details) => {
          if (install.isPending) {
            details.cancel();
            return;
          }
          if (!open) install.reset();
          setConfirming(open);
        }}
      >
        <AlertDialogContent
          initialFocus={cancel}
          finalFocus={() => submit.current ?? result.current}
        >
          <AlertDialogHeader>
            <AlertDialogTitle>Set Yocto role?</AlertDialogTitle>
            <AlertDialogDescription>
              {selected &&
                `This sets the project’s role to ${roleLabels[selected]}. `}
              This change is permanent.
            </AlertDialogDescription>
          </AlertDialogHeader>
          {install.error && (
            <p
              role="alert"
              className="tw:m-0 tw:wrap-anywhere tw:text-status-failed-foreground"
            >
              {problemMessage(install.error)}
            </p>
          )}
          {!canInstall && (
            <p role="alert" className="tw:m-0 tw:text-status-failed-foreground">
              The role or your permissions have changed. Review the project
              before setting its role.
            </p>
          )}
          <AlertDialogFooter>
            <AlertDialogCancel
              type="button"
              ref={cancel}
              disabled={install.isPending}
            >
              Cancel
            </AlertDialogCancel>
            <AlertDialogAction
              type="button"
              disabled={install.isPending || !canInstall || !selected}
              onClick={() => {
                if (selected) install.mutate(selected);
              }}
            >
              {install.isPending ? "Setting role…" : "Set Yocto role"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
      <div
        role="status"
        tabIndex={-1}
        ref={result}
        className="tw:text-sm tw:text-muted-foreground"
      >
        {install.isSuccess && "Yocto role set."}
      </div>
      <ProjectTrustDomain project={project} />
    </section>
  );
}
