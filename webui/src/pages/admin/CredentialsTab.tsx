import { useQuery } from "@tanstack/react-query";
import { useId, useState } from "react";
import type { Schema } from "../../api/client";
import {
  credentialsOptions,
  credentialsPath,
  useChangeCredential,
} from "../../api/queries/sourceAdmin";
import { Pagination } from "../../components/Pagination";
import { Button } from "../../components/ui/button";
import { Card, CardContent } from "../../components/ui/card";
import { pageSizes } from "../../pagination/pageSizePreference";
import { useClientPagination } from "../../pagination/usePagination";
import {
  ConfirmSourceChange,
  Feedback,
  formLayout,
  quiet,
  readField,
  ReadState,
  row,
  rows,
  sectionHeading,
  SourceInput,
  SourceSelect,
  useSourceDrafts,
} from "./sourceAdminFields";

type Credential = Schema["Credential"];
type GrantDraft = { scope: "project" | "domain"; target: string };
const emptyGrant: GrantDraft = { scope: "project", target: "" };

export function CredentialsTab({ login }: { login: string }) {
  const query = useQuery(credentialsOptions(login));
  const change = useChangeCredential(login);
  const [removed, setRemoved] = useState(false);
  const { drafts, storeDraft, clearDraft } = useSourceDrafts<GrantDraft>();
  const { items, pagination } = useClientPagination(query.data ?? [], login);

  return (
    <section className="tw:grid tw:min-w-0 tw:gap-4">
      <header className="tw:grid tw:gap-1">
        <h2 className={sectionHeading}>SCM credentials</h2>
        <p className={quiet}>
          Register scopes and manage grants here. Secret values stay in the
          deployment. The deployed credential must match the registered name and
          allow the host, port, and path.
        </p>
        <p className={quiet}>
          Project grants apply to future Git syncs. Domain grants apply to
          future Fetch jobs in the exact domain, not its children. Revoking a
          grant or deleting a registration does not cancel jobs already running.
        </p>
      </header>
      {query.isError || !query.data ? (
        <ReadState query={query} label="SCM credentials" />
      ) : (
        <>
          <Card size="sm">
            <CardContent>
              <RegisterCredential login={login} />
            </CardContent>
          </Card>
          <Feedback
            status={removed ? "Credential registration deleted." : undefined}
          />
          {query.data.length ? (
            <ul className={rows} role="list">
              {items.map((credential) => (
                <li className={row} key={credential.name}>
                  <div className="tw:flex tw:flex-wrap tw:items-start tw:justify-between tw:gap-3">
                    <div className="tw:grid tw:min-w-0 tw:gap-1">
                      <h3 className="tw:m-0! tw:text-base tw:font-semibold">
                        {credential.name}
                      </h3>
                      <p className={quiet}>
                        {credential.host}:{credential.port}
                        {credential.path_prefix}
                      </p>
                    </div>
                    <ConfirmSourceChange
                      action="Delete"
                      target={credential.name}
                      description="This removes the registration and its grants for future syncs and Fetch jobs. Running jobs continue."
                      path={credentialsPath}
                      disabled={change.isPending}
                      run={async () => {
                        setRemoved(false);
                        await change.mutateAsync({
                          kind: "delete",
                          name: credential.name,
                        });
                        clearDraft(credential.name);
                        setRemoved(true);
                      }}
                    />
                  </div>
                  <CredentialGrants
                    login={login}
                    credential={credential}
                    draft={drafts.get(credential.name) ?? emptyGrant}
                    onDraftChange={(draft) =>
                      storeDraft(credential.name, draft)
                    }
                    onSaved={(submitted) =>
                      clearDraft(credential.name, submitted)
                    }
                  />
                </li>
              ))}
            </ul>
          ) : (
            <p className={quiet}>No credential scopes registered.</p>
          )}
          {items.length > 0 && (
            <Pagination {...pagination} label="SCM credentials" />
          )}
        </>
      )}
    </section>
  );
}

function RegisterCredential({ login }: { login: string }) {
  const title = useId();
  const register = useChangeCredential(login);

  return (
    <form
      aria-labelledby={title}
      action={credentialsPath}
      method="post"
      className={formLayout}
      onSubmit={(event) => {
        event.preventDefault();
        if (register.isPending) return;
        const form = event.currentTarget;
        const fields = new FormData(form);
        register.mutate(
          {
            kind: "register",
            body: {
              name: readField(fields, "name"),
              host: readField(fields, "host"),
              port: Number(readField(fields, "port")),
              path_prefix: readField(fields, "path_prefix"),
            },
          },
          { onSuccess: () => form.reset() },
        );
      }}
    >
      <h3 id={title} className="tw:m-0! tw:text-base tw:font-semibold">
        Register a credential scope
      </h3>
      <SourceInput label="Credential name (required)" name="name" required />
      <SourceInput label="Host (required)" name="host" required />
      <SourceInput
        label="HTTPS port (required)"
        name="port"
        type="number"
        min={1}
        max={65535}
        step={1}
        defaultValue={443}
        required
      />
      <SourceInput
        label="Path prefix (required)"
        name="path_prefix"
        hint="Enter an absolute path, such as /team."
        required
      />
      <Button
        type="submit"
        className="tw:justify-self-start"
        disabled={register.isPending}
      >
        Register credential
      </Button>
      <Feedback
        error={register.error}
        status={
          register.isPending
            ? "Registering scope…"
            : register.isSuccess
              ? "Credential scope registered."
              : undefined
        }
      />
    </form>
  );
}

function CredentialGrants({
  login,
  credential,
  draft,
  onDraftChange,
  onSaved,
}: {
  login: string;
  credential: Credential;
  draft: GrantDraft;
  onDraftChange: (draft: GrantDraft) => void;
  onSaved: (submitted: GrantDraft) => void;
}) {
  const title = useId();
  const grant = useChangeCredential(login);
  const revoke = useChangeCredential(login);
  const { scope, target } = draft;
  const projectGrants = useClientPagination(credential.project_grants);
  const domainGrants = useClientPagination(credential.domain_grants);
  const groups = [
    [
      "project",
      "Project grants",
      projectGrants,
      credential.project_grants.length,
    ],
    ["domain", "Domain grants", domainGrants, credential.domain_grants.length],
  ] as const;

  return (
    <>
      {groups.map(([kind, label, { items: targets, pagination }, total]) => (
        <div key={kind} className="tw:grid tw:min-w-0 tw:gap-1">
          <h4 className="tw:m-0! tw:text-sm tw:font-semibold">{label}</h4>
          {targets.length ? (
            <ul
              role="list"
              className="tw:m-0! tw:grid tw:list-none tw:gap-1 tw:p-0!"
            >
              {targets.map((target) => (
                <li
                  key={target}
                  className="tw:flex tw:min-w-0 tw:flex-wrap tw:items-center tw:gap-2 tw:text-sm"
                >
                  <span className="tw:min-w-0">{target}</span>
                  <ConfirmSourceChange
                    action="Revoke"
                    target={`${kind} grant for ${target} on ${credential.name}`}
                    description="Future jobs can no longer use this grant. Running jobs are not cancelled."
                    path={credentialsPath}
                    disabled={revoke.isPending}
                    run={() =>
                      revoke.mutateAsync({
                        kind: "revoke",
                        name: credential.name,
                        scope: kind,
                        target,
                      })
                    }
                  />
                </li>
              ))}
            </ul>
          ) : (
            <p className={quiet}>None</p>
          )}
          {total > pageSizes[0] && (
            <Pagination
              {...pagination}
              label={`${label} for ${credential.name}`}
            />
          )}
        </div>
      ))}
      <Feedback
        status={revoke.isSuccess ? "Credential grant revoked." : undefined}
      />
      <form
        aria-labelledby={title}
        action={credentialsPath}
        method="post"
        className={formLayout}
        onSubmit={(event) => {
          event.preventDefault();
          if (grant.isPending) return;
          void grant
            .mutateAsync({
              kind: "grant",
              name: credential.name,
              scope,
              target: readField(new FormData(event.currentTarget), "target"),
            })
            .then(
              () => onSaved(draft),
              () => {
                // The mutation exposes the error in Feedback.
              },
            );
        }}
      >
        <h4 id={title} className="tw:m-0! tw:text-sm tw:font-semibold">
          Add a grant for {credential.name}
        </h4>
        <SourceSelect
          label="Grant type"
          name="scope"
          value={scope}
          onChange={(event) =>
            onDraftChange({
              scope:
                event.currentTarget.value === "domain" ? "domain" : "project",
              target: "",
            })
          }
        >
          <option value="project">Project</option>
          <option value="domain">Trust domain</option>
        </SourceSelect>
        <SourceInput
          label={
            scope === "project"
              ? "Project name (required)"
              : "Trust domain name (required)"
          }
          name="target"
          value={target}
          onChange={(event) =>
            onDraftChange({ scope, target: event.currentTarget.value })
          }
          required
        />
        <Button
          type="submit"
          className="tw:justify-self-start"
          disabled={grant.isPending}
        >
          Grant access
        </Button>
        <Feedback
          error={grant.error}
          status={
            grant.isPending
              ? "Granting access…"
              : grant.isSuccess
                ? "Credential access granted."
                : undefined
          }
        />
      </form>
    </>
  );
}
