import { Link, useRouter } from "@tanstack/react-router";
import { ProblemError } from "../api/problem";
import type { ErrorComponentProps } from "@tanstack/react-router";
import { Button, buttonVariants } from "../components/ui/button";
import { PageHeading } from "./PageHeading";

export function NotFoundPage() {
  return (
    <>
      <PageHeading title="Page Not Found" />
      <p className="tw:text-muted-foreground">
        This page doesn’t exist or may have moved.
      </p>
      <Link className={buttonVariants({ variant: "secondary" })} to="/">
        Return Home
      </Link>
    </>
  );
}

export function RouteErrorPage({ error, reset }: ErrorComponentProps) {
  const router = useRouter();
  if (error instanceof ProblemError) {
    if (error.status === 404) return <NotFoundPage />;
    if (error.status === 403)
      return (
        <>
          <PageHeading title="Access denied" />
          <p className="tw:text-muted-foreground">
            You do not have access to this resource.
          </p>
        </>
      );
  }
  return (
    <>
      <PageHeading title="Could Not Load This Page" />
      <p className="tw:text-muted-foreground">
        Try again, or return to the home page.
      </p>
      <div className="tw:flex tw:flex-wrap tw:items-center tw:gap-3">
        <Button
          variant="secondary"
          type="button"
          onClick={() => {
            reset();
            void router.invalidate();
          }}
        >
          Try Again
        </Button>
        <Link className={buttonVariants({ variant: "outline" })} to="/">
          Return Home
        </Link>
      </div>
    </>
  );
}

export function RootErrorPage() {
  return (
    <main className="shell-container tw:py-10">
      <PageHeading title="Could Not Open OBSR" />
      <p className="tw:text-muted-foreground">Reload the page to try again.</p>
      <Button
        variant="secondary"
        type="button"
        onClick={() => window.location.reload()}
      >
        Reload Page
      </Button>
    </main>
  );
}
