import { useMutation, useQuery } from "@tanstack/react-query";
import {
  api,
  logoutPath,
  queryClient,
  recordLogout,
  sessionExpiredOptions,
  sessionOptions,
} from "../api/client";
import { ProblemError } from "../api/problem";
import { logoutDestination } from "./urls";

export { queryClient, type Session } from "../api/client";
export { loginHref } from "./urls";

export function useSession() {
  return useQuery(sessionOptions, queryClient);
}

export function useSessionExpired(): boolean {
  return useQuery(sessionExpiredOptions, queryClient).data;
}

export async function requireSession() {
  const { user } = await queryClient.fetchQuery(sessionOptions);
  if (!user) {
    throw new ProblemError({
      type: "about:blank",
      title: "Authentication required",
      status: 401,
      code: "authentication_required",
    });
  }
  return { user };
}

export function useLogout() {
  return useMutation(
    {
      async mutationFn() {
        const { data } = await api.POST(logoutPath);
        if (!data) throw new Error("Missing logout response");
        await recordLogout();
        window.location.assign(logoutDestination(data.logout_url));
      },
    },
    queryClient,
  );
}
