import { useQuery } from "@tanstack/react-query";
import { useEffect, useId, useState } from "react";
import { queryClient, sessionOptions } from "../../api/client";
import {
  domainsOptions,
  projectDomainPath,
  reportSourceAdminDenial,
  sourceAdminAccessDenied,
  useAssignProjectDomain,
} from "../../api/queries/sourceAdmin";
import { yoctoRoleOptions } from "../../api/queries/yocto";
import { useSessionExpired } from "../../auth";
import { Button } from "../../components/ui/button";
import {
  Feedback,
  formLayout,
  quiet,
  ReadState,
  SourceAdminGate,
  SourceSelect,
} from "./sourceAdminFields";

export function ProjectTrustDomain({ project }: { project: string }) {
  const session = useQuery(
    { ...sessionOptions, refetchOnMount: "always" },
    queryClient,
  );
  const expired = useSessionExpired();
  const user = session.data?.user;
  if (
    expired ||
    session.isError ||
    !session.isFetchedAfterMount ||
    !user?.is_admin
  )
    return null;

  return (
    <SourceAdminGate key={user.login} login={user.login}>
      <ProjectDomainForm key={project} login={user.login} project={project} />
    </SourceAdminGate>
  );
}

function ProjectDomainForm({
  login,
  project,
}: {
  login: string;
  project: string;
}) {
  const title = useId();
  const role = useQuery({
    ...yoctoRoleOptions(project),
    refetchOnMount: "always",
  });
  const roleReady = role.isFetchedAfterMount && !role.isError;
  const domains = useQuery({
    ...domainsOptions(login),
    enabled: roleReady && role.data?.role != null,
  });
  const assign = useAssignProjectDomain(login, project);
  const [draft, setDraft] = useState<string | null>(null);
  const roleError = role.error;

  useEffect(() => {
    if (sourceAdminAccessDenied(roleError))
      reportSourceAdminDenial(login, roleError);
  }, [login, roleError]);

  if (!roleReady || !role.data)
    return <ReadState query={role} label="Yocto role" />;
  if (role.data.role === null) return null;
  if (domains.isError || !domains.data)
    return <ReadState query={domains} label="trust domains" />;

  const current = role.data.domain ?? "";
  const chosen = draft ?? current;

  return (
    <form
      aria-labelledby={title}
      action={projectDomainPath.replace(
        "{project}",
        encodeURIComponent(project),
      )}
      method="post"
      className={formLayout}
      onSubmit={(event) => {
        event.preventDefault();
        if (assign.isPending || chosen === current) return;
        assign.mutate(chosen || null, { onSuccess: () => setDraft(null) });
      }}
    >
      <h3 id={title} className="tw:m-0! tw:text-base tw:font-semibold">
        Project trust domain
      </h3>
      <p className={quiet}>
        Choose the trust domain for this Yocto project, or choose no domain to
        clear the assignment.
      </p>
      <SourceSelect
        label="Trust domain"
        name="domain"
        value={chosen}
        disabled={assign.isPending}
        onChange={(event) => {
          setDraft(event.currentTarget.value);
          assign.reset();
        }}
      >
        <option value="">No trust domain</option>
        {current && !domains.data.some(({ name }) => name === current) && (
          <option value={current}>{current}</option>
        )}
        {domains.data.map(({ name }) => (
          <option key={name} value={name}>
            {name}
          </option>
        ))}
      </SourceSelect>
      <Button
        type="submit"
        className="tw:justify-self-start"
        disabled={assign.isPending || chosen === current}
      >
        Save trust domain
      </Button>
      <Feedback
        error={assign.error}
        status={
          assign.isPending
            ? "Saving trust domain…"
            : assign.isSuccess
              ? "Project trust domain saved."
              : undefined
        }
      />
    </form>
  );
}
