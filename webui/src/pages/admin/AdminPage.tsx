import { useQuery } from "@tanstack/react-query";
import type { ReactNode } from "react";
import { queryClient, sessionOptions } from "../../api/client";
import { ProblemError } from "../../api/problem";
import { problemMessage } from "../../api/problemMessage";
import { useSessionExpired } from "../../auth";
import { Button } from "../../components/ui/button";
import { Card, CardContent } from "../../components/ui/card";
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
    <div className="tw:grid tw:min-w-0 tw:gap-5 tw:text-foreground">
      <header className="tw:[&>h1]:m-0! tw:[&>h1]:text-2xl! tw:[&>h1]:font-semibold! tw:[&>h1]:tracking-tight">
        <PageHeading title={title} />
      </header>
      {expired ? (
        <AdminAccessStatus>
          Sign in as a site administrator to continue.
        </AdminAccessStatus>
      ) : !session.isFetchedAfterMount ? (
        <AdminAccessStatus>Checking administrator access…</AdminAccessStatus>
      ) : session.isError ? (
        <AdminReadError
          message="Could not check administrator access."
          busy={session.isFetching}
          retry={() => void session.refetch()}
        />
      ) : user?.is_admin === true ? (
        children
      ) : (
        <AdminAccessStatus>
          {user
            ? "Only site administrators can access this page."
            : "Sign in as a site administrator to continue."}
        </AdminAccessStatus>
      )}
    </div>
  );
}

function AdminAccessStatus({ children }: { children: ReactNode }) {
  return (
    <Card size="sm" className="tw:max-w-xl">
      <CardContent role="status">{children}</CardContent>
    </Card>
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
    <div className="tw:grid tw:justify-items-start tw:gap-3 tw:rounded-lg tw:border tw:border-destructive/30 tw:bg-destructive/5 tw:p-4 tw:text-sm">
      <p className="tw:m-0! tw:text-status-failed-foreground" role="alert">
        {message}
      </p>
      <Button variant="outline" type="button" disabled={busy} onClick={retry}>
        {busy ? "Loading…" : "Try again"}
      </Button>
    </div>
  );
}
