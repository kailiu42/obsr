import { useQuery, useSuspenseQuery } from "@tanstack/react-query";
import { useParams } from "@tanstack/react-router";
import { useId, useMemo, useRef, useState } from "react";
import type { Schema } from "../api/client";
import { rolesOptions, useReplaceRoles } from "../api/queries/assignments";
import { packageOptions } from "../api/queries/packages";
import {
  type RolePrincipalKind,
  rolePrincipalsOptions,
} from "../api/queries/principals";
import { projectOptions } from "../api/queries/projects";
import { useSession } from "../auth";
import { AssignmentEditor } from "../components/AssignmentEditor";
import { Pagination } from "../components/Pagination";
import { Autocomplete } from "../components/ui/autocomplete";
import { Button } from "../components/ui/button";
import {
  TableBody,
  TableCaption,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "../components/ui/table";
import { useDebouncedValue } from "../hooks/useDebouncedValue";
import { useClientPagination } from "../pagination/usePagination";

type Bindings = Schema["RoleBindings"];
type Role = Schema["EditableRole"];
type UpdateBindings = (change: (body: Bindings) => Bindings) => void;
const principalKinds = { user: "User", group: "Group" } satisfies Record<
  RolePrincipalKind,
  string
>;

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
            {update && (
              <AddBinding
                project={project}
                pkg={pkg}
                maySearch={mayEdit && !save.isPending}
                bindings={bindings}
                update={update}
              />
            )}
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
  const rows = useMemo(
    () => [
      ...bindings.users.map(({ login, role }, index) => ({
        kind: "user" as const,
        principal: login,
        role,
        index,
      })),
      ...bindings.groups.map(({ title, role }, index) => ({
        kind: "group" as const,
        principal: title,
        role,
        index,
      })),
    ],
    [bindings],
  );
  const { items, pagination } = useClientPagination(rows);
  if (!rows.length)
    return (
      <p className="tw:m-0 tw:rounded-lg tw:border tw:border-border tw:bg-muted tw:p-4 tw:text-sm tw:text-muted-foreground">
        No direct roles are assigned.
      </p>
    );
  return (
    <>
      <div
        className="tw:max-w-full tw:overflow-x-auto tw:rounded-lg tw:border tw:border-border tw:bg-card tw:focus-visible:outline-2 tw:focus-visible:outline-offset-2 tw:focus-visible:outline-focus"
        role="region"
        aria-labelledby={headingId}
        tabIndex={0}
      >
        <table className="tw:w-full tw:border-collapse tw:text-sm">
          <TableCaption className="tw:sr-only">
            Direct role bindings
          </TableCaption>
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
            {items.map(({ kind, principal, role, index }) => (
              <BindingRow
                key={`${kind}:${role}:${principal}`}
                kind={kind}
                principal={principal}
                role={role}
                remove={
                  update &&
                  (() =>
                    update((body) =>
                      kind === "user"
                        ? { ...body, users: body.users.toSpliced(index, 1) }
                        : { ...body, groups: body.groups.toSpliced(index, 1) },
                    ))
                }
              />
            ))}
          </TableBody>
        </table>
      </div>
      <Pagination {...pagination} label="Users & Roles" />
    </>
  );
}

function BindingRow({
  kind,
  principal,
  role,
  remove,
}: {
  kind: RolePrincipalKind;
  principal: string;
  role: Role;
  remove?: () => void;
}) {
  return (
    <TableRow>
      <TableCell className="tw:px-3 tw:text-muted-foreground">
        {principalKinds[kind]}
      </TableCell>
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
            variant="destructive-outline"
            onClick={remove}
            aria-label={`Remove ${roles[role]} from ${kind} ${principal}`}
          >
            Remove
          </Button>
        </TableCell>
      )}
    </TableRow>
  );
}

function AddBinding({
  project,
  pkg,
  maySearch,
  bindings,
  update,
}: {
  project: string;
  pkg: string | undefined;
  maySearch: boolean;
  bindings: Bindings;
  update: UpdateBindings;
}) {
  const id = useId();
  const nameInput = useRef<HTMLInputElement>(null);
  const [kind, setKind] = useState<RolePrincipalKind>("user");
  const [name, setName] = useState({ value: "", typed: false });
  const [role, setRole] = useState<Role>("maintainer");
  const [error, setError] = useState<string | null>(null);
  const nameLabel = kind === "user" ? "User login" : "Group title";
  const session = useSession();
  const login =
    maySearch && !session.isError ? (session.data?.user?.login ?? null) : null;
  const prefix = login !== null && name.typed ? name.value.trim() : "";
  const search = `${kind}:${prefix}`;
  const debouncedSearch = useDebouncedValue(search);
  const q = search === debouncedSearch ? prefix : "";
  const matches = useQuery(rolePrincipalsOptions(project, pkg, kind, q, login));
  const suggestions =
    q !== "" && matches.isSuccess && !matches.isFetching ? matches.data : [];
  let status: string | undefined;
  if (q) {
    if (matches.isFetching) status = "Searching for suggestions…";
    else if (matches.isError)
      status = "Could not load suggestions. You can enter the name manually.";
    else if (matches.isSuccess && suggestions.length === 0)
      status = "No matches. You can enter the name manually.";
  }

  function changeName(value: string, typed: boolean) {
    setName({ value, typed });
    setError(null);
  }

  return (
    <form
      aria-labelledby={`${id}-legend`}
      method="post"
      onSubmit={(event) => {
        event.preventDefault();
        const principal = name.value.trim();
        const duplicate =
          kind === "user"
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
          kind === "user"
            ? { ...body, users: [...body.users, { login: principal, role }] }
            : { ...body, groups: [...body.groups, { title: principal, role }] },
        );
        changeName("", false);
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
        <div className="core-toolbar tw:items-end! tw:[&_select]:h-9 tw:[&_select]:w-full tw:[&_select]:rounded-md tw:[&_select]:border tw:[&_select]:border-input tw:[&_select]:bg-background tw:[&_select]:px-2 tw:[&_select]:text-sm tw:[&_select]:text-foreground tw:[&_select]:focus-visible:outline-2 tw:[&_select]:focus-visible:outline-offset-1 tw:[&_select]:focus-visible:outline-focus tw:[&_select]:disabled:opacity-50">
          <div className="tw:grid tw:w-full tw:gap-1.5 tw:sm:w-auto">
            <label className="tw:text-sm tw:font-medium" htmlFor={`${id}-kind`}>
              Assign to
            </label>
            <select
              id={`${id}-kind`}
              name="kind"
              value={kind}
              onChange={(event) => {
                setKind(event.target.value as RolePrincipalKind);
                changeName("", false);
              }}
            >
              {Object.entries(principalKinds).map(([value, label]) => (
                <option key={value} value={value}>
                  {label}
                </option>
              ))}
            </select>
          </div>
          <div className="tw:grid tw:w-full tw:min-w-0 tw:gap-1.5 tw:sm:w-auto">
            <label className="tw:text-sm tw:font-medium" htmlFor={`${id}-name`}>
              {nameLabel} (required)
            </label>
            <Autocomplete
              key={kind}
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
              value={name.value}
              onValueChange={(value) => changeName(value, true)}
              onSelect={(value) => changeName(value, false)}
              suggestions={suggestions}
              status={status}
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
