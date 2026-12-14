import { useSuspenseQuery } from "@tanstack/react-query";
import { useParams } from "@tanstack/react-router";
import { useId, useRef, useState } from "react";
import type { Schema } from "../api/client";
import { rolesOptions, useReplaceRoles } from "../api/queries/assignments";
import { packageOptions } from "../api/queries/packages";
import { projectOptions } from "../api/queries/projects";
import { useSession } from "../auth";
import { AssignmentEditor } from "../components/AssignmentEditor";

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
      refreshPermissions={async () => (await detail.refetch()).isSuccess}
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
      refreshPermissions={async () => (await detail.refetch()).isSuccess}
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
  refreshPermissions: () => Promise<boolean>;
}) {
  const source = useSuspenseQuery(rolesOptions(project, pkg));
  const save = useReplaceRoles(project, pkg);
  const session = useSession();
  const headingId = useId();
  return (
    <>
      <h2 id={headingId}>Users &amp; Roles</h2>
      <p>
        These roles are assigned directly to this {pkg ? "package" : "project"}.
        Assigning a group a role does not change its membership.
      </p>
      <AssignmentEditor
        title="Roles"
        source={source}
        save={save}
        mayEdit={Boolean(!session.isError && session.data?.user && mayEdit)}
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
    </>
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
    return <p>No direct roles are assigned.</p>;
  return (
    <div
      className="table-responsive"
      role="region"
      aria-labelledby={headingId}
      tabIndex={0}
    >
      <table className="table align-middle">
        <caption className="visually-hidden">Direct role bindings</caption>
        <thead>
          <tr>
            <th scope="col">Type</th>
            <th scope="col">User or group</th>
            <th scope="col">Role</th>
            {update && <th scope="col">Action</th>}
          </tr>
        </thead>
        <tbody>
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
        </tbody>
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
    <tr>
      <td>{kind}</td>
      <th scope="row">{principal}</th>
      <td>{roles[role]}</td>
      {remove && (
        <td>
          <button
            type="button"
            className="btn btn-sm btn-outline-danger"
            onClick={remove}
            aria-label={`Remove ${roles[role]} from ${kind.toLowerCase()} ${principal}`}
          >
            Remove
          </button>
        </td>
      )}
    </tr>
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
      className="mb-3"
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
      <fieldset>
        <legend id={`${id}-legend`} className="h5">
          Add a direct role
        </legend>
        <div className="row g-3 align-items-end">
          <div className="col-sm-auto">
            <label className="form-label" htmlFor={`${id}-kind`}>
              Assign to
            </label>
            <select
              id={`${id}-kind`}
              name="kind"
              className="form-select"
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
          <div className="col-sm-auto">
            <label className="form-label" htmlFor={`${id}-name`}>
              {nameLabel} (required)
            </label>
            <input
              id={`${id}-name`}
              name="principal"
              className="form-control"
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
          <div className="col-sm-auto">
            <label className="form-label" htmlFor={`${id}-role`}>
              Role
            </label>
            <select
              id={`${id}-role`}
              name="role"
              className="form-select"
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
          <div className="col-sm-auto">
            <button type="submit" className="btn btn-outline-primary">
              Add role
            </button>
          </div>
        </div>
        {error && (
          <p className="text-danger mt-2 mb-0" id={`${id}-error`} role="alert">
            {error}
          </p>
        )}
      </fieldset>
    </form>
  );
}
