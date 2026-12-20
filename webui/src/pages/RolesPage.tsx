import { useSuspenseQuery } from "@tanstack/react-query";
import { useParams } from "@tanstack/react-router";
import { useId, useRef, useState } from "react";
import type { Schema } from "../api/client";
import { rolesOptions, useReplaceRoles } from "../api/queries/assignments";
import { packageOptions } from "../api/queries/packages";
import { projectOptions } from "../api/queries/projects";
import { AssignmentEditor } from "../components/AssignmentEditor";
import { Button } from "../components/ui/button";
import { Input } from "../components/ui/input";
import {
  TableBody,
  TableCaption,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "../components/ui/table";

type Bindings = Schema["RoleBindings"];
type Role = Schema["EditableRole"];
type UpdateBindings = (change: (body: Bindings) => Bindings) => void;
type PrincipalKind = "User" | "Group";

const roles = {
  maintainer: "Maintainer",
  bugowner: "Bugowner",
  downloader: "Downloader",
  reader: "Reader",
} satisfies Record<Role, string>;

export function RolesPage() {
  const { project, package: pkg } = useParams({ strict: false });
  if (!project) throw new Error("Missing project");
  return pkg === undefined ? (
    <ProjectRoles key={project} project={project} />
  ) : (
    <PackageRoles key={`${project}/${pkg}`} project={project} pkg={pkg} />
  );
}

function ProjectRoles({ project }: { project: string }) {
  const detail = useSuspenseQuery(projectOptions(project));
  return (
    <Roles
      project={project}
      mayEdit={!detail.isRefetchError && detail.data.permissions.edit_meta}
      refreshPermissions={async () => {
        const latest = await detail.refetch();
        return latest.isSuccess ? latest.data.permissions.edit_meta : undefined;
      }}
    />
  );
}

function PackageRoles({ project, pkg }: { project: string; pkg: string }) {
  const detail = useSuspenseQuery(packageOptions(project, pkg));
  return (
    <Roles
      project={project}
      pkg={pkg}
      mayEdit={!detail.isRefetchError && detail.data.permissions.edit_meta}
      refreshPermissions={async () => {
        const latest = await detail.refetch();
        return latest.isSuccess ? latest.data.permissions.edit_meta : undefined;
      }}
    />
  );
}

function Roles({
  project,
  pkg,
  mayEdit,
  refreshPermissions,
}: {
  project: string;
  pkg?: string;
  mayEdit: boolean;
  refreshPermissions: () => Promise<boolean | undefined>;
}) {
  const source = useSuspenseQuery(rolesOptions(project, pkg));
  const save = useReplaceRoles(project, pkg);
  const headingId = useId();
  return (
    <section className="tw:grid tw:min-w-0 tw:gap-3 tw:text-foreground">
      <h2 id={headingId} className="tw:m-0 tw:text-lg tw:font-semibold">
        Users &amp; Roles
      </h2>
      <p className="tw:m-0 tw:max-w-prose tw:text-sm tw:text-muted-foreground">
        These roles are assigned directly to this {pkg ? "package" : "project"}.
        Assigning a group a role does not change its membership.
      </p>
      <AssignmentEditor
        title="Roles"
        source={source}
        save={save}
        mayEdit={mayEdit}
        refreshPermissions={refreshPermissions}
      >
        {(bindings, update) => (
          <>
            <BindingsTable
              headingId={headingId}
              bindings={bindings}
              update={update}
            />
            {update && <AddBinding bindings={bindings} update={update} />}
          </>
        )}
      </AssignmentEditor>
    </section>
  );
}

function BindingsTable({
  headingId,
  bindings,
  update,
}: {
  headingId: string;
  bindings: Bindings;
  update?: UpdateBindings;
}) {
  if (!bindings.users.length && !bindings.groups.length)
    return (
      <p className="tw:m-0 tw:rounded-lg tw:border tw:border-border tw:bg-muted tw:p-4 tw:text-sm tw:text-muted-foreground">
        No direct roles are assigned.
      </p>
    );
  return (
    <div
      className="tw:max-w-full tw:overflow-x-auto tw:rounded-lg tw:border tw:border-border tw:bg-card tw:focus-visible:outline-2 tw:focus-visible:outline-offset-2 tw:focus-visible:outline-focus"
      role="region"
      aria-labelledby={headingId}
      tabIndex={0}
    >
      <table className="tw:w-full tw:border-collapse tw:text-sm">
        <TableCaption className="tw:sr-only">Direct role bindings</TableCaption>
        <TableHeader className="tw:bg-muted">
          <TableRow>
            <TableHead scope="col" className="tw:px-3">
              Type
            </TableHead>
            <TableHead scope="col" className="tw:px-3">
              User or group
            </TableHead>
            <TableHead scope="col" className="tw:px-3">
              Role
            </TableHead>
            {update && (
              <TableHead scope="col" className="tw:px-3">
                Action
              </TableHead>
            )}
          </TableRow>
        </TableHeader>
        <TableBody>
          {bindings.users.map(({ login, role }, index) => (
            <BindingRow
              key={`user:${role}:${login}`}
              kind="User"
              principal={login}
              role={role}
              remove={
                update &&
                (() =>
                  update((body) => ({
                    ...body,
                    users: body.users.toSpliced(index, 1),
                  })))
              }
            />
          ))}
          {bindings.groups.map(({ title, role }, index) => (
            <BindingRow
              key={`group:${role}:${title}`}
              kind="Group"
              principal={title}
              role={role}
              remove={
                update &&
                (() =>
                  update((body) => ({
                    ...body,
                    groups: body.groups.toSpliced(index, 1),
                  })))
              }
            />
          ))}
        </TableBody>
      </table>
    </div>
  );
}

function BindingRow({
  kind,
  principal,
  role,
  remove,
}: {
  kind: PrincipalKind;
  principal: string;
  role: Role;
  remove?: () => void;
}) {
  return (
    <TableRow>
      <TableCell className="tw:px-3 tw:text-muted-foreground">{kind}</TableCell>
      <TableHead
        scope="row"
        className="tw:px-3 tw:font-mono tw:whitespace-normal tw:wrap-anywhere"
      >
        {principal}
      </TableHead>
      <TableCell className="tw:px-3">{roles[role]}</TableCell>
      {remove && (
        <TableCell className="tw:px-3">
          <Button
            type="button"
            variant="destructive"
            size="sm"
            onClick={remove}
            aria-label={`Remove ${roles[role]} from ${kind.toLowerCase()} ${principal}`}
          >
            Remove
          </Button>
        </TableCell>
      )}
    </TableRow>
  );
}

function AddBinding({
  bindings,
  update,
}: {
  bindings: Bindings;
  update: UpdateBindings;
}) {
  const id = useId();
  const nameInput = useRef<HTMLInputElement>(null);
  const [kind, setKind] = useState<PrincipalKind>("User");
  const [name, setName] = useState("");
  const [role, setRole] = useState<Role>("maintainer");
  const [error, setError] = useState<string | null>(null);
  const nameLabel = kind === "User" ? "User login" : "Group title";

  return (
    <form
      aria-labelledby={`${id}-legend`}
      method="post"
      onSubmit={(event) => {
        event.preventDefault();
        const principal = name.trim();
        const duplicate =
          kind === "User"
            ? bindings.users.some(
                (user) => user.login === principal && user.role === role,
              )
            : bindings.groups.some(
                (group) => group.title === principal && group.role === role,
              );
        if (!principal || duplicate) {
          setError(
            duplicate
              ? "That role is already assigned to this user or group."
              : `Enter a ${nameLabel.toLowerCase()}.`,
          );
          nameInput.current?.focus();
          return;
        }
        update((body) =>
          kind === "User"
            ? { ...body, users: [...body.users, { login: principal, role }] }
            : { ...body, groups: [...body.groups, { title: principal, role }] },
        );
        setName("");
        setError(null);
        nameInput.current?.focus();
      }}
    >
      <fieldset className="tw:m-0 tw:min-w-0 tw:rounded-lg tw:border tw:border-border tw:bg-card tw:p-4">
        <legend
          id={`${id}-legend`}
          className="tw:w-auto tw:px-2 tw:text-sm tw:font-semibold"
        >
          Add a direct role
        </legend>
        <div className="tw:flex tw:flex-wrap tw:items-end tw:gap-3 tw:[&_select]:h-9 tw:[&_select]:w-full tw:[&_select]:rounded-md tw:[&_select]:border tw:[&_select]:border-input tw:[&_select]:bg-background tw:[&_select]:px-2 tw:[&_select]:text-sm tw:[&_select]:text-foreground tw:[&_select]:focus-visible:outline-2 tw:[&_select]:focus-visible:outline-offset-1 tw:[&_select]:focus-visible:outline-focus tw:[&_select]:disabled:opacity-50">
          <div className="tw:grid tw:w-full tw:gap-1.5 tw:sm:w-auto">
            <label className="tw:text-sm tw:font-medium" htmlFor={`${id}-kind`}>
              Assign to
            </label>
            <select
              id={`${id}-kind`}
              name="kind"
              value={kind}
              onChange={(event) => {
                setKind(event.target.value as PrincipalKind);
                setName("");
                setError(null);
              }}
            >
              <option>User</option>
              <option>Group</option>
            </select>
          </div>
          <div className="tw:grid tw:w-full tw:min-w-0 tw:gap-1.5 tw:sm:w-auto">
            <label className="tw:text-sm tw:font-medium" htmlFor={`${id}-name`}>
              {nameLabel} (required)
            </label>
            <Input
              id={`${id}-name`}
              name="principal"
              className="tw:bg-background tw:font-mono"
              ref={nameInput}
              required
              autoCapitalize="none"
              autoCorrect="off"
              spellCheck={false}
              aria-invalid={error ? true : undefined}
              aria-describedby={error ? `${id}-error` : undefined}
              value={name}
              onChange={(event) => {
                setName(event.target.value);
                setError(null);
              }}
            />
          </div>
          <div className="tw:grid tw:w-full tw:gap-1.5 tw:sm:w-auto">
            <label className="tw:text-sm tw:font-medium" htmlFor={`${id}-role`}>
              Role
            </label>
            <select
              id={`${id}-role`}
              name="role"
              value={role}
              onChange={(event) => {
                setRole(event.target.value as Role);
                setError(null);
              }}
            >
              {Object.entries(roles).map(([value, label]) => (
                <option key={value} value={value}>
                  {label}
                </option>
              ))}
            </select>
          </div>
          <Button type="submit" variant="outline">
            Add role
          </Button>
        </div>
        {error && (
          <p
            className="tw:mt-2 tw:mb-0 tw:text-sm tw:text-status-failed-foreground"
            id={`${id}-error`}
            role="alert"
          >
            {error}
          </p>
        )}
      </fieldset>
    </form>
  );
}
