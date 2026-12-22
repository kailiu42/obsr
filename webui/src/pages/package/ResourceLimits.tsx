import { useQuery } from "@tanstack/react-query";
import { type ReactNode, useId } from "react";
import type { Schema } from "../../api/client";
import {
  resourceOptions,
  resourcePolicyOptions,
  useReplaceResourcePolicy,
} from "../../api/queries/resources";
import { useSession } from "../../auth";
import { sourcePackageName } from "../../build/sourcePackage";
import { AssignmentEditor } from "../../components/AssignmentEditor";
import { Button } from "../../components/ui/button";
import { Input } from "../../components/ui/input";
import { noData } from "../../resources/format";
import {
  formatResourceLimit,
  type NumericLimit,
  numericLimits,
  type ResourcePolicyDraft,
  serializeResourcePolicy,
  unsafeResourceLimit,
} from "../../resources/limits";

type Isolation = Schema["ResourceIsolation"];
type Permissions = Schema["ResourcePolicyPermissions"];
type Changes = NonNullable<ResourcePolicyDraft["changes"]>;
type Update = (
  change: (body: ResourcePolicyDraft) => ResourcePolicyDraft,
) => void;

const isolationLabels: Record<Isolation, string> = {
  any: "Any",
  vm: "VM",
  kvm: "KVM",
};
const isolationChoices = [null, "any", "vm", "kvm"] as const;
const noOverride = "No override";
const adminOnly = "Only site administrators can change this";
const isolationRestricted = "Relaxing isolation requires a site administrator";
const unsafeValue = "Exceeds safe precision";
const selectClass =
  "tw:h-9 tw:w-full tw:min-w-0 tw:rounded-md tw:border tw:border-input tw:bg-background tw:px-2 tw:text-sm tw:text-foreground tw:focus-visible:outline-2 tw:focus-visible:outline-offset-1 tw:focus-visible:outline-focus tw:disabled:opacity-50";

export function ResourceLimits({
  project,
  pkg,
}: {
  project: string;
  pkg: string;
}) {
  const session = useSession();
  const login = session.isError ? null : (session.data?.user?.login ?? null);
  const sourcePkg = sourcePackageName(pkg);
  return (
    <PolicyEditor
      key={JSON.stringify([project, sourcePkg, login])}
      project={project}
      pkg={sourcePkg}
      login={login}
    />
  );
}

function PolicyEditor({
  project,
  pkg,
  login,
}: {
  project: string;
  pkg: string;
  login: string | null;
}) {
  const heading = useId();
  const source = useQuery(resourcePolicyOptions(project, pkg, login));
  const permissions = source.data?.body.permissions;
  const mayEdit = login !== null && !source.error && permissions?.edit === true;
  const save = useReplaceResourcePolicy<ResourcePolicyDraft>(
    project,
    pkg,
    login,
    (draft) =>
      serializeResourcePolicy(draft, permissions?.admin_fields === true),
    (document) => document,
  );

  return (
    <section aria-labelledby={heading} className="tw:grid tw:min-w-0 tw:gap-3">
      <h2 id={heading} className="tw:m-0 tw:text-lg tw:font-semibold">
        Resource limits
      </h2>
      <p className="tw:m-0 tw:max-w-prose tw:text-sm tw:text-muted-foreground">
        Compare this package’s overrides, the project policy, and the limits in
        effect.
      </p>
      <AssignmentEditor<ResourcePolicyDraft>
        title="Resource limits"
        source={source}
        save={save}
        mayEdit={mayEdit}
        refreshPermissions={async () => {
          const latest = await source.refetch({ cancelRefetch: false });
          return latest.isSuccess
            ? latest.data.body.permissions.edit
            : undefined;
        }}
      >
        {(draft, update) => (
          <PolicyFields
            draft={draft}
            update={update}
            login={login}
            mayEdit={mayEdit}
            permissions={permissions ?? draft.permissions}
          />
        )}
      </AssignmentEditor>
    </section>
  );
}

function PolicyFields({
  draft,
  update,
  login,
  mayEdit,
  permissions,
}: {
  draft: ResourcePolicyDraft;
  update?: Update;
  login: string | null;
  mayEdit: boolean;
  permissions: Permissions;
}) {
  const id = useId();
  const editing = update !== undefined;
  const options = useQuery(resourceOptions(login, editing && mayEdit));
  const { policy, project_policy: project, effective, changes } = draft;
  const unsafe = unsafeResourceLimit(policy);
  const poolOptions = options.data?.worker_pools;
  const capabilities = policy?.capabilities ?? [];
  const packageCapabilities = changes?.capabilities ?? capabilities;
  const capabilityOptions = editing
    ? new Set([
        ...capabilities,
        ...packageCapabilities,
        ...(options.data?.capabilities ?? []),
      ])
    : undefined;
  const pool =
    permissions.admin_fields && changes?.worker_pool !== undefined
      ? changes.worker_pool
      : policy?.worker_pool;
  const isolation =
    changes?.isolation_policy === undefined
      ? policy?.isolation_policy
      : changes.isolation_policy;

  function set<K extends keyof Changes>(field: K, value: Changes[K]) {
    update?.((body) => ({
      ...body,
      changes: { ...body.changes, [field]: value },
    }));
  }

  function numericRow(field: NumericLimit) {
    const { label } = numericLimits[field];
    const locked = field !== "max_jobs" && !permissions.admin_fields;
    const value = policy?.[field];
    const original = formatResourceLimit(field, value);
    const exceedsPrecision = value != null && original === "";
    const text = (locked ? undefined : changes?.[field]) ?? original;
    const help = locked ? adminOnly : undefined;
    const inputId = `${id}-${field}`;
    return (
      <PolicyRow
        label={label}
        inputId={editing ? inputId : undefined}
        packageValue={value == null ? noOverride : original || unsafeValue}
        projectValue={showNumeric(field, project?.[field], noOverride)}
        effectiveValue={showNumeric(field, effective[field], noData)}
        help={editing ? help : undefined}
        control={
          editing && (
            <Input
              id={inputId}
              type="text"
              inputMode={field === "max_jobs" ? "numeric" : "decimal"}
              placeholder="Inherit"
              disabled={locked || exceedsPrecision}
              aria-describedby={help ? `${inputId}-help` : `${id}-numeric-help`}
              value={exceedsPrecision ? unsafeValue : text}
              onChange={(event) => set(field, event.currentTarget.value)}
            />
          )
        }
      />
    );
  }

  const isolationHelp = isolationChoices.some(
    (value) => !permissions.allowed_isolation.includes(value),
  )
    ? isolationRestricted
    : undefined;
  const poolHelp = !permissions.admin_fields ? adminOnly : undefined;

  return (
    <>
      {unsafe && (
        <p className="tw:m-0 tw:rounded-md tw:border tw:border-border tw:bg-muted tw:p-3 tw:text-sm">
          {numericLimits[unsafe].label} has a stored package value too large to
          save safely in the web UI.
        </p>
      )}
      {editing && (
        <p
          id={`${id}-numeric-help`}
          className="tw:m-0 tw:max-w-prose tw:text-sm tw:text-muted-foreground"
        >
          Leave a numeric field blank to inherit. Caps round to the nearest
          millicore or byte.
        </p>
      )}
      {editing && mayEdit && options.isPending && (
        <p className="tw:m-0 tw:text-sm tw:text-muted-foreground" role="status">
          Loading resource options…
        </p>
      )}
      {editing && mayEdit && options.isError && (
        <div
          className="tw:flex tw:flex-wrap tw:items-center tw:gap-2"
          role="alert"
        >
          <span className="tw:text-sm">
            Could not load worker pool and capability options.
          </span>
          <Button
            type="button"
            variant="outline"
            disabled={options.isFetching}
            onClick={() => void options.refetch()}
          >
            Retry loading resource options
          </Button>
        </div>
      )}
      <div className="tw:divide-y tw:divide-border tw:rounded-lg tw:border tw:border-border tw:bg-card">
        <PolicyRow
          label="Isolation policy"
          inputId={editing ? `${id}-isolation` : undefined}
          packageValue={
            policy?.isolation_policy
              ? isolationLabels[policy.isolation_policy]
              : noOverride
          }
          projectValue={
            project?.isolation_policy
              ? isolationLabels[project.isolation_policy]
              : noOverride
          }
          effectiveValue={isolationLabels[effective.isolation_policy]}
          help={editing ? isolationHelp : undefined}
          control={
            editing && (
              <select
                className={selectClass}
                id={`${id}-isolation`}
                aria-describedby={
                  isolationHelp ? `${id}-isolation-help` : undefined
                }
                value={isolation ?? ""}
                onChange={(event) => {
                  const value = isolationChoices.find(
                    (choice) => (choice ?? "") === event.currentTarget.value,
                  );
                  if (value !== undefined) set("isolation_policy", value);
                }}
              >
                {isolationChoices.map((value) => (
                  <option
                    key={value ?? ""}
                    value={value ?? ""}
                    disabled={!permissions.allowed_isolation.includes(value)}
                  >
                    {value ? isolationLabels[value] : "Inherit"}
                  </option>
                ))}
              </select>
            )
          }
        />
        {numericRow("max_jobs")}
        <PolicyRow
          label="Worker pool"
          inputId={editing ? `${id}-pool` : undefined}
          packageValue={policy?.worker_pool ?? noOverride}
          projectValue={project?.worker_pool ?? noOverride}
          effectiveValue={effective.worker_pool ?? noData}
          help={editing ? poolHelp : undefined}
          control={
            editing && (
              <select
                className={selectClass}
                id={`${id}-pool`}
                aria-describedby={poolHelp ? `${id}-pool-help` : undefined}
                value={pool ?? ""}
                disabled={!permissions.admin_fields || !poolOptions}
                onChange={(event) =>
                  set("worker_pool", event.currentTarget.value || null)
                }
              >
                <option value="">Inherit</option>
                {Array.from(
                  new Set([
                    ...(pool ? [pool] : []),
                    ...(policy?.worker_pool ? [policy.worker_pool] : []),
                    ...(permissions.admin_fields ? (poolOptions ?? []) : []),
                  ]),
                  (name) => (
                    <option key={name} value={name}>
                      {name}
                    </option>
                  ),
                )}
              </select>
            )
          }
        />
        {numericRow("cap_cpu")}
        {numericRow("cap_memory")}
        {numericRow("cap_disk")}
        <PolicyRow
          label="Required capabilities"
          packageValue={capabilities.join(", ") || "None"}
          projectValue={project?.capabilities?.join(", ") || "None"}
          effectiveValue={effective.capabilities.join(", ") || "None"}
          control={
            update &&
            capabilityOptions &&
            capabilityOptions.size > 0 && (
              <fieldset
                className="tw:m-0 tw:grid tw:min-w-0 tw:gap-1 tw:border-0 tw:p-0"
                disabled={!options.data}
              >
                <legend className="tw:sr-only">Required capabilities</legend>
                {Array.from(capabilityOptions, (name) => (
                  <label
                    key={name}
                    className="tw:flex tw:min-w-0 tw:items-start tw:gap-2"
                  >
                    <input
                      type="checkbox"
                      checked={packageCapabilities.includes(name)}
                      onChange={(event) => {
                        const checked = event.currentTarget.checked;
                        update((body) => {
                          const selected =
                            body.changes?.capabilities ?? capabilities;
                          return {
                            ...body,
                            changes: {
                              ...body.changes,
                              capabilities: checked
                                ? [...selected, name]
                                : selected.filter((item) => item !== name),
                            },
                          };
                        });
                      }}
                    />
                    <span className="tw:wrap-anywhere">{name}</span>
                  </label>
                ))}
              </fieldset>
            )
          }
        />
      </div>
    </>
  );
}

function showNumeric(
  field: NumericLimit,
  value: number | null | undefined,
  absent: string,
) {
  if (value == null) return absent;
  return formatResourceLimit(field, value) || unsafeValue;
}

function PolicyRow({
  label,
  inputId,
  packageValue,
  projectValue,
  effectiveValue,
  control,
  help,
}: {
  label: string;
  inputId?: string;
  packageValue: string;
  projectValue: string;
  effectiveValue: string;
  control?: ReactNode;
  help?: string;
}) {
  return (
    <div className="tw:grid tw:min-w-0 tw:gap-2 tw:p-3">
      <h3 className="tw:m-0 tw:text-sm tw:font-semibold">
        {inputId ? <label htmlFor={inputId}>{label}</label> : label}
      </h3>
      <dl className="tw:m-0 tw:grid tw:min-w-0 tw:grid-cols-2 tw:gap-x-4 tw:gap-y-2 tw:text-sm tw:sm:grid-cols-3">
        <div className="tw:col-span-2 tw:min-w-0 tw:sm:col-span-1">
          <dt className="tw:text-muted-foreground">Package</dt>
          <dd className="tw:m-0 tw:wrap-anywhere">{control || packageValue}</dd>
          {help && (
            <dd
              id={`${inputId}-help`}
              className="tw:mt-1 tw:ml-0 tw:text-xs tw:text-muted-foreground"
            >
              {help}
            </dd>
          )}
        </div>
        <div className="tw:min-w-0">
          <dt className="tw:text-muted-foreground">Project</dt>
          <dd className="tw:m-0 tw:wrap-anywhere">{projectValue}</dd>
        </div>
        <div className="tw:min-w-0">
          <dt className="tw:text-muted-foreground">Effective</dt>
          <dd className="tw:m-0 tw:wrap-anywhere">{effectiveValue}</dd>
        </div>
      </dl>
    </div>
  );
}
