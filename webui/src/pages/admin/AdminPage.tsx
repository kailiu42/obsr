import { useQuery } from "@tanstack/react-query";
import type { ReactNode } from "react";
import { queryClient, sessionOptions } from "../../api/client";
import { ProblemError } from "../../api/problem";
import { problemMessage } from "../../api/problemMessage";
import { useSessionExpired } from "../../auth";
import { PageHeading } from "../PageHeading";

export function AdminPage({
  title,
  children,
}: {
  title: string;
  children: ReactNode;
}) {
  const session = useQuery(
    { ...sessionOptions, refetchOnMount: "always" },
    queryClient,
  );
  const expired = useSessionExpired();
  const user = session.data?.user;

  return (
    <>
      <PageHeading title={title} />
      {expired ? (
        <p role="status">Sign in as a site administrator to continue.</p>
      ) : !session.isFetchedAfterMount ? (
        <p role="status">Checking administrator access…</p>
      ) : session.isError ? (
        <AdminReadError
          message="Could not check administrator access."
          busy={session.isFetching}
          retry={() => void session.refetch()}
        />
      ) : user?.is_admin === true ? (
        children
      ) : (
        <p role="status">
          {user
            ? "Only site administrators can access this page."
            : "Sign in as a site administrator to continue."}
        </p>
      )}
    </>
  );
}

export function adminAccessDenied(error: unknown) {
  return (
    error instanceof ProblemError &&
    (error.status === 401 || error.status === 403)
  );
}

export function adminProblemMessage(error: unknown) {
  if (
    error instanceof ProblemError &&
    error.status === 403 &&
    error.code !== "csrf_failed"
  ) {
    return "Only site administrators can access this page.";
  }
  return problemMessage(error);
}

export function AdminReadError({
  message,
  busy,
  retry,
}: {
  message: string;
  busy: boolean;
  retry: () => void;
}) {
  return (
    <div className="alert alert-danger">
      <p role="alert">{message}</p>
      <button
        className="btn btn-outline-secondary"
        type="button"
        disabled={busy}
        onClick={retry}
      >
        {busy ? "Loading…" : "Try again"}
      </button>
    </div>
  );
}
