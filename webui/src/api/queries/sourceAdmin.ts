import { queryOptions, useMutation, useQuery } from "@tanstack/react-query";
import {
  api,
  queryClient,
  sessionOptions,
  type Schema,
  unwrap,
} from "../client";
import { ProblemError } from "../problem";
import { invalidatePermissions, problemMessage } from "../problemMessage";
import { yoctoRoleOptions } from "./yocto";

export const domainsPath = "/ui-api/v1/yocto/domains";
export const credentialsPath = "/ui-api/v1/scm/credentials";
export const originsPath = "/ui-api/v1/egress/origins";
export const projectDomainPath = "/ui-api/v1/projects/{project}/yocto/domain";
const domainPath = "/ui-api/v1/yocto/domains/{name}";
const credentialPath = "/ui-api/v1/scm/credentials/{name}";
const domainGrantPath =
  "/ui-api/v1/scm/credentials/{name}/grants/domains/{domain}";
const projectGrantPath =
  "/ui-api/v1/scm/credentials/{name}/grants/projects/{project}";
// The API middleware attaches the current session's CSRF token.
const headers = { "X-CSRF-Token": "" };

type List = "domains" | "credentials" | "egress";
const scope = (login: string) => ["sourceAdmin", login] as const;
const lists = (login: string) => [...scope(login), "lists"] as const;
const listFilter = (login: string, list: List) => ({
  queryKey: [...lists(login), list] as const,
  exact: true,
});
const denialKey = (login: string) => [...scope(login), "denied"] as const;

export function sourceAdminAccessDenied(error: unknown): error is ProblemError {
  return (
    error instanceof ProblemError &&
    (error.status === 401 || error.status === 403)
  );
}

export function reportSourceAdminDenial(login: string, error: ProblemError) {
  queryClient.setQueryData(denialKey(login), error);
  const filter = { queryKey: lists(login) };
  void queryClient.cancelQueries(filter);
  queryClient.removeQueries(filter);
  invalidatePermissions(error);
}

export function useSourceAdminDenial(login: string) {
  return useQuery(
    {
      queryKey: denialKey(login),
      queryFn: (): ProblemError | null => null,
      initialData: null,
      enabled: false,
    },
    queryClient,
  ).data;
}

export function sourceAdminMessage(error: unknown) {
  if (error instanceof ProblemError && error.status === 403)
    return error.code === "csrf_failed"
      ? "The session could not authorize this change. Reload the page and try again."
      : "Only site administrators can manage source access.";
  // The server distinguishes conflicts such as a duplicate name, a cycle,
  // and a domain referenced by an archived project.
  return problemMessage(error);
}

function checkAccess(login: string) {
  const denied = queryClient.getQueryData<ProblemError | null>(
    denialKey(login),
  );
  if (denied) throw denied;
  const user = queryClient.getQueryData(sessionOptions.queryKey)?.user;
  if (!user?.is_admin || user.login !== login)
    throw new Error(
      "Administrator access changed. Reopen the page to continue.",
    );
}

async function sourceRequest<T>(login: string, request: () => Promise<T>) {
  checkAccess(login);
  const result = await request().catch((error: unknown) => {
    if (sourceAdminAccessDenied(error)) reportSourceAdminDenial(login, error);
    throw error;
  });
  checkAccess(login);
  return result;
}

function listOptions<T>(
  login: string,
  list: List,
  read: (signal: AbortSignal) => Promise<T>,
) {
  return queryOptions({
    queryKey: listFilter(login, list).queryKey,
    queryFn: ({ signal }) => sourceRequest(login, () => read(signal)),
    gcTime: 0,
    retry: false,
  });
}

export function domainsOptions(login: string) {
  return listOptions(login, "domains", async (signal) =>
    unwrap(await api.GET(domainsPath, { signal })),
  );
}

export function credentialsOptions(login: string) {
  return listOptions(login, "credentials", async (signal) =>
    unwrap(await api.GET(credentialsPath, { signal })),
  );
}

export function originsOptions(login: string) {
  return listOptions(login, "egress", async (signal) =>
    unwrap(await api.GET(originsPath, { signal })),
  );
}

function useSourceMutation<T, Result>(
  login: string,
  write: (variables: T) => Promise<Result>,
  refresh: (variables: T) => Promise<unknown>,
) {
  return useMutation(
    {
      mutationFn: (variables: T) =>
        sourceRequest(login, () => write(variables)),
      onSuccess: (_result, variables) => refresh(variables),
      gcTime: 0,
    },
    queryClient,
  );
}

const refreshList = (login: string, list: List) =>
  queryClient.invalidateQueries(listFilter(login, list));

type DomainChange =
  | { kind: "create"; body: Schema["NewDomain"] }
  | { kind: "update"; name: string; body: Schema["DomainSettings"] }
  | { kind: "delete"; name: string };

export function useChangeDomain(login: string) {
  return useSourceMutation(
    login,
    async (change: DomainChange) => {
      if (change.kind === "create") {
        await api.POST(domainsPath, {
          params: { header: headers },
          body: change.body,
        });
      } else {
        const params = { path: { name: change.name }, header: headers };
        if (change.kind === "update")
          await api.PUT(domainPath, { params, body: change.body });
        else await api.DELETE(domainPath, { params });
      }
    },
    (change) =>
      Promise.all([
        refreshList(login, "domains"),
        change.kind === "delete" && refreshList(login, "credentials"),
      ]),
  );
}

type CredentialChange =
  | { kind: "register"; body: Schema["Registration"] }
  | { kind: "delete"; name: string }
  | {
      kind: "grant" | "revoke";
      name: string;
      scope: "project" | "domain";
      target: string;
    };

export function useChangeCredential(login: string) {
  return useSourceMutation(
    login,
    async (change: CredentialChange) => {
      if (change.kind === "register") {
        await api.POST(credentialsPath, {
          params: { header: headers },
          body: change.body,
        });
        return;
      }
      const { name } = change;
      if (change.kind === "delete") {
        await api.DELETE(credentialPath, {
          params: { path: { name }, header: headers },
        });
        return;
      }
      if (change.scope === "project") {
        const params = {
          path: { name, project: change.target },
          header: headers,
        };
        if (change.kind === "grant")
          await api.PUT(projectGrantPath, { params });
        else await api.DELETE(projectGrantPath, { params });
      } else {
        const params = {
          path: { name, domain: change.target },
          header: headers,
        };
        if (change.kind === "grant") await api.PUT(domainGrantPath, { params });
        else await api.DELETE(domainGrantPath, { params });
      }
    },
    () => refreshList(login, "credentials"),
  );
}

export function useChangeOrigin(login: string) {
  return useSourceMutation(
    login,
    async ({
      kind,
      origin,
    }: {
      kind: "add" | "remove";
      origin: Schema["OriginInput"];
    }) => {
      if (kind === "add") {
        const { response } = await api.POST(originsPath, {
          params: { header: headers },
          body: origin,
        });
        return response.status === 204
          ? "Origin is already allowed."
          : "Origin added.";
      }
      await api.DELETE(originsPath, {
        params: { query: origin, header: headers },
      });
      return "Origin removed.";
    },
    () => refreshList(login, "egress"),
  );
}

export function useAssignProjectDomain(login: string, project: string) {
  return useSourceMutation(
    login,
    async (domain: string | null) => {
      await api.PUT(projectDomainPath, {
        params: { path: { project }, header: headers },
        body: { domain },
      });
    },
    () =>
      Promise.all([
        queryClient.invalidateQueries({
          queryKey: yoctoRoleOptions(project).queryKey,
        }),
        refreshList(login, "domains"),
      ]),
  );
}
