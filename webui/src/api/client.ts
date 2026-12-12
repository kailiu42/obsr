import { QueryClient, queryOptions } from "@tanstack/react-query";
import createClient from "openapi-fetch";
import { ProblemError } from "./problem";
import type { components, paths } from "./schema.gen";

export type Schema = components["schemas"];
export type Session = Schema["Session"];

export const sessionPath = "/ui-api/v1/session";
export const loginPath = "/ui-api/v1/auth/login";
export const logoutPath = "/ui-api/v1/auth/logout";
const csrfHeader = "X-CSRF-Token";
const safeMethods = new Set(["GET", "HEAD", "OPTIONS"]);

export const queryClient = new QueryClient();

export const api = createClient<paths>({
  baseUrl: window.location.origin,
  credentials: "same-origin",
  mode: "same-origin",
  redirect: "error",
  fetch: (request) => globalThis.fetch(request),
});

// The middleware throws ProblemError for non-success responses.
export function unwrap<T>({ data }: { data?: T }): T {
  if (data === undefined) throw new Error("Missing API response");
  return data;
}

export const sessionOptions = queryOptions({
  queryKey: ["session"],
  async queryFn({ signal }): Promise<Session> {
    const { data } = await api.GET(sessionPath, { signal });
    if (!data) throw new Error("Missing session response");
    return data;
  },
  retry: false,
  staleTime: 30_000,
});

export const sessionExpiredOptions = queryOptions({
  queryKey: ["sessionExpired"],
  queryFn: () => false,
  initialData: false,
  enabled: false,
});

const sessionFilter = { queryKey: sessionOptions.queryKey, exact: true };
const signedOut: Session = {
  user: null,
  csrf_token: null,
  expires_at: null,
  login_url: loginPath,
};

export async function recordLogout(): Promise<void> {
  await queryClient.cancelQueries(sessionFilter);
  queryClient.setQueryData(sessionOptions.queryKey, signedOut);
  queryClient.setQueryData(sessionExpiredOptions.queryKey, false);
}

export function recordSessionExpired(refetch: boolean): void {
  queryClient.setQueryData(sessionExpiredOptions.queryKey, true);
  if (queryClient.getQueryData(sessionOptions.queryKey)?.user) {
    queryClient.setQueryData(sessionOptions.queryKey, signedOut);
  }
  void queryClient.invalidateQueries({
    ...sessionFilter,
    refetchType: refetch ? "active" : "none",
  });
}

const writes = new WeakMap<Request, { replay: Request; login?: string }>();

api.use({
  async onRequest({ request }) {
    if (safeMethods.has(request.method)) return;

    const session =
      queryClient.getQueryData(sessionOptions.queryKey) ??
      (await queryClient.fetchQuery(sessionOptions));
    if (session.csrf_token) {
      request.headers.set(csrfHeader, session.csrf_token);
    } else {
      request.headers.delete(csrfHeader);
    }
    writes.set(request, {
      replay: request.body === null ? request : request.clone(),
      login: session.user?.login,
    });
  },
  async onResponse({ request, response, schemaPath, options }) {
    const write = writes.get(request);
    writes.delete(request);
    if (response.ok) return;

    let problem = await ProblemError.fromResponse(response);
    if (write && problem.status === 403 && problem.code === "csrf_failed") {
      const session = await queryClient.fetchQuery({
        ...sessionOptions,
        staleTime: 0,
      });
      // Another tab may have signed out or changed users. Never replay a
      // mutation into a different account.
      if (session.user?.login !== write.login) {
        if (!session.user) {
          queryClient.setQueryData(sessionExpiredOptions.queryKey, true);
        }
      } else if (session.csrf_token) {
        write.replay.headers.set(csrfHeader, session.csrf_token);
        const retry = await options.fetch(write.replay);
        if (retry.ok) return retry;
        problem = await ProblemError.fromResponse(retry);
      }
    }

    if (
      problem.status === 401 &&
      (problem.code === "session_expired" ||
        problem.code === "authentication_required")
    ) {
      // A failed session lookup is already a check, so don't trigger it again.
      recordSessionExpired(schemaPath !== sessionPath);
    }
    throw problem;
  },
});
