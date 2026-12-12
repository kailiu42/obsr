import { Link } from "@tanstack/react-router";
import type { ErrorComponentProps } from "@tanstack/react-router";
import { PageHeading } from "./PageHeading";

export function NotFoundPage() {
  return (
    <>
      <PageHeading title="Page Not Found" />
      <p>This page doesn’t exist or may have moved.</p>
      <Link className="btn btn-secondary" to="/">
        Return Home
      </Link>
    </>
  );
}

export function RouteErrorPage({ reset }: ErrorComponentProps) {
  return (
    <>
      <PageHeading title="Could Not Load This Page" />
      <p>Try again, or return to the home page.</p>
      <div className="page-actions">
        <button className="btn btn-secondary" type="button" onClick={reset}>
          Try Again
        </button>
        <Link to="/">Return Home</Link>
      </div>
    </>
  );
}

export function RootErrorPage() {
  return (
    <main className="container-xxl root-error">
      <PageHeading title="Could Not Open OBSR" />
      <p>Reload the page to try again.</p>
      <button
        className="btn btn-secondary"
        type="button"
        onClick={() => window.location.reload()}
      >
        Reload Page
      </button>
    </main>
  );
}
