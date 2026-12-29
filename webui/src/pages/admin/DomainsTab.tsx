import { useQuery } from "@tanstack/react-query";
import { useId, useState } from "react";
import type { Schema } from "../../api/client";
import {
  domainsOptions,
  domainsPath,
  useChangeDomain,
} from "../../api/queries/sourceAdmin";
import { Pagination } from "../../components/Pagination";
import { Button } from "../../components/ui/button";
import { Card, CardContent } from "../../components/ui/card";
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

type Domain = Schema["TrustDomain"];
type DomainDraft = { parent?: string; quota?: string };

type DomainEdit = {
  domain: Domain;
  draft: DomainDraft | undefined;
  onDraftChange: (draft: DomainDraft) => void;
  onSaved: (submitted: DomainDraft) => void;
};

export function DomainsTab({ login }: { login: string }) {
  const query = useQuery(domainsOptions(login));
  const change = useChangeDomain(login);
  const [removed, setRemoved] = useState(false);
  const { drafts, storeDraft, clearDraft } = useSourceDrafts<DomainDraft>();
  const { items, pagination } = useClientPagination(query.data ?? [], login);

  return (
    <section className="tw:grid tw:min-w-0 tw:gap-4">
      <header className="tw:grid tw:gap-1">
        <h2 className={sectionHeading}>Trust domains</h2>
        <p className={quiet}>
          Group Yocto projects by trust. The counts show projects assigned
          directly to each domain.
        </p>
      </header>
      {query.isError || !query.data ? (
        <ReadState query={query} label="trust domains" />
      ) : (
        <>
          <Card size="sm">
            <CardContent>
              <DomainForm login={login} domains={query.data} />
            </CardContent>
          </Card>
          <Feedback status={removed ? "Trust domain deleted." : undefined} />
          {query.data.length ? (
            <ul className={rows} role="list">
              {items.map((domain) => (
                <li className={row} key={domain.name}>
                  <div className="tw:flex tw:flex-wrap tw:items-start tw:justify-between tw:gap-3">
                    <div className="tw:grid tw:min-w-0 tw:gap-1">
                      <h3 className="tw:m-0! tw:text-base tw:font-semibold">
                        {domain.name}
                      </h3>
                      <p className={quiet}>
                        {domain.active_project_count} active ·{" "}
                        {domain.archived_project_count} archived
                      </p>
                      <p className={quiet}>Parent: {domain.parent ?? "None"}</p>
                      <p className={quiet}>
                        Storage quota:{" "}
                        {domain.quota_bytes === null
                          ? "Not set"
                          : Number.isSafeInteger(domain.quota_bytes)
                            ? `${domain.quota_bytes.toLocaleString()} bytes`
                            : "Too large to edit safely in the browser"}
                      </p>
                    </div>
                    <ConfirmSourceChange
                      action="Delete"
                      target={domain.name}
                      description="A trust domain cannot be deleted while a child domain or an active or archived project references it."
                      path={domainsPath}
                      disabled={change.isPending}
                      run={async () => {
                        setRemoved(false);
                        await change.mutateAsync({
                          kind: "delete",
                          name: domain.name,
                        });
                        clearDraft(domain.name);
                        setRemoved(true);
                      }}
                    />
                  </div>
                  {domain.quota_bytes !== null &&
                  !Number.isSafeInteger(domain.quota_bytes) ? (
                    <p className={quiet}>
                      Parent and quota must be saved together, so neither can be
                      edited here.
                    </p>
                  ) : (
                    <details className="tw:grid tw:min-w-0">
                      <summary className="tw:w-fit tw:max-w-full tw:cursor-pointer tw:rounded-sm tw:text-sm tw:font-medium tw:text-link-foreground tw:focus-visible:outline-2 tw:focus-visible:outline-focus">
                        Edit parent and quota
                        <span className="tw:sr-only"> for {domain.name}</span>
                      </summary>
                      <div className="tw:pt-3">
                        <DomainForm
                          login={login}
                          domains={query.data}
                          edit={{
                            domain,
                            draft: drafts.get(domain.name),
                            onDraftChange: (draft) =>
                              storeDraft(domain.name, draft),
                            onSaved: (submitted) =>
                              clearDraft(domain.name, submitted),
                          }}
                        />
                      </div>
                    </details>
                  )}
                </li>
              ))}
            </ul>
          ) : (
            <p className={quiet}>No trust domains registered.</p>
          )}
          {items.length > 0 && (
            <Pagination {...pagination} label="Trust domains" />
          )}
        </>
      )}
    </section>
  );
}

function DomainForm({
  login,
  domains,
  edit,
}: {
  login: string;
  domains: Domain[];
  edit?: DomainEdit;
}) {
  const title = useId();
  const change = useChangeDomain(login);
  const domain = edit?.domain;
  const draft = edit?.draft;

  return (
    <div className="tw:grid tw:gap-2">
      <form
        aria-labelledby={title}
        action={domainsPath}
        method="post"
        className={formLayout}
        onSubmit={(event) => {
          event.preventDefault();
          if (change.isPending) return;
          const form = event.currentTarget;
          const fields = new FormData(form);
          const rawQuota = readField(fields, "quota");
          const quota = rawQuota ? Number(rawQuota) : null;
          if (quota !== null && (!Number.isSafeInteger(quota) || quota < 1)) {
            const control = form.elements.namedItem(
              "quota",
            ) as HTMLInputElement;
            control.setCustomValidity(
              `Enter a whole number from 1 to ${Number.MAX_SAFE_INTEGER.toLocaleString()}, or leave the quota blank.`,
            );
            control.reportValidity();
            return;
          }
          const body = {
            parent: readField(fields, "parent") || null,
            quota_bytes: quota,
          };
          if (edit) {
            void change
              .mutateAsync({ kind: "update", name: edit.domain.name, body })
              .then(
                () => {
                  if (draft) edit.onSaved(draft);
                },
                () => {
                  // The mutation exposes the error in Feedback.
                },
              );
          } else {
            change.mutate(
              {
                kind: "create",
                body: { name: readField(fields, "name"), ...body },
              },
              { onSuccess: () => form.reset() },
            );
          }
        }}
      >
        <h3
          id={title}
          className={
            domain ? "tw:sr-only" : "tw:m-0! tw:text-base tw:font-semibold"
          }
        >
          {domain ? `Edit ${domain.name}` : "Create a trust domain"}
        </h3>
        {!domain && (
          <SourceInput label="Domain name (required)" name="name" required />
        )}
        <SourceSelect
          label="Parent domain"
          name="parent"
          defaultValue={edit ? undefined : ""}
          value={edit ? (draft?.parent ?? domain?.parent ?? "") : undefined}
          onChange={
            edit &&
            ((event) =>
              edit.onDraftChange({
                ...draft,
                parent: event.currentTarget.value,
              }))
          }
        >
          <option value="">No parent</option>
          {domains
            .filter(({ name }) => name !== domain?.name)
            .map(({ name }) => (
              <option key={name} value={name}>
                {name}
              </option>
            ))}
        </SourceSelect>
        <SourceInput
          label="Storage quota (bytes)"
          name="quota"
          hint="Leave blank for no explicit quota."
          inputMode="numeric"
          pattern="[0-9]+"
          onInput={(event) => event.currentTarget.setCustomValidity("")}
          value={edit ? (draft?.quota ?? domain?.quota_bytes ?? "") : undefined}
          onChange={
            edit &&
            ((event) =>
              edit.onDraftChange({
                ...draft,
                quota: event.currentTarget.value,
              }))
          }
        />
        <Button
          type="submit"
          className="tw:justify-self-start"
          disabled={change.isPending}
        >
          {domain ? "Save domain" : "Create domain"}
        </Button>
      </form>
      <Feedback
        error={change.error}
        status={
          change.isPending
            ? "Saving trust domain…"
            : change.isSuccess
              ? domain
                ? "Trust domain saved."
                : "Trust domain created."
              : undefined
        }
      />
    </div>
  );
}
