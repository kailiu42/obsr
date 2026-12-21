import {
  useSuspenseInfiniteQuery,
  useSuspenseQuery,
} from "@tanstack/react-query";
import { Link, useParams } from "@tanstack/react-router";
import { packageOptions, revisionsOptions } from "../../api/queries/packages";
import { Button } from "../../components/ui/button";
import "./source-pages.css";

const created = new Intl.DateTimeFormat(undefined, {
  dateStyle: "medium",
  timeStyle: "short",
});

function Revisions({
  params,
}: {
  params: { project: string; package: string };
}) {
  const revisions = useSuspenseInfiniteQuery(
    revisionsOptions(params.project, params.package),
  );
  return (
    <>
      {revisions.data.pages.some((page) => page.items.length > 0) ? (
        <ol className="core-panel source-revisions" role="list">
          {revisions.data.pages.map(({ items }) =>
            items.map(({ rev, time, user, version, comment, srcmd5 }) => {
              const date = new Date(time * 1000);
              return (
                <li key={rev}>
                  <div className="core-toolbar">
                    <Link
                      className="body-link"
                      to="/package/show/$project/$package"
                      params={params}
                      search={{ rev }}
                    >
                      Revision {rev}
                    </Link>
                    {version && (
                      <span className="core-muted">Version {version}</span>
                    )}
                    <span className="core-muted">{user}</span>
                    <time className="core-muted" dateTime={date.toISOString()}>
                      {created.format(date)}
                    </time>
                  </div>
                  {comment && (
                    <p className="source-revision-comment">{comment}</p>
                  )}
                  <small className="core-muted">
                    Source MD5: <code>{srcmd5}</code>
                  </small>
                </li>
              );
            }),
          )}
        </ol>
      ) : (
        <p className="core-muted">This package has no revisions.</p>
      )}
      {revisions.isFetchNextPageError && (
        <p className="core-error" role="alert">
          Could not load older revisions. Try again.
        </p>
      )}
      {revisions.hasNextPage && (
        <div className="core-toolbar">
          <Button
            variant="outline"
            type="button"
            disabled={revisions.isFetching}
            onClick={() => void revisions.fetchNextPage()}
          >
            {revisions.isFetchingNextPage ? "Loading…" : "Load more"}
          </Button>
        </div>
      )}
    </>
  );
}

export function PackageRevisionsPage() {
  const params = useParams({ from: "/package/revisions/$project/$package" });
  const { data } = useSuspenseQuery(
    packageOptions(params.project, params.package),
  );
  return (
    <div className="core-page source-page">
      <header className="core-header">
        <h2>Revisions</h2>
      </header>
      {data.permissions.source_access ? (
        <Revisions params={params} />
      ) : (
        <p className="core-muted">
          Access to this package's source is restricted.
        </p>
      )}
    </div>
  );
}
