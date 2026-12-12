import {
  useSuspenseInfiniteQuery,
  useSuspenseQuery,
} from "@tanstack/react-query";
import { Link, useParams } from "@tanstack/react-router";
import { packageOptions, revisionsOptions } from "../../api/queries/packages";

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
        <ol className="browse-revisions" role="list">
          {revisions.data.pages.map(({ items }) =>
            items.map(({ rev, time, user, version, comment, srcmd5 }) => {
              const date = new Date(time * 1000);
              return (
                <li key={rev}>
                  <div className="page-actions">
                    <Link
                      to="/package/show/$project/$package"
                      params={params}
                      search={{ rev }}
                    >
                      Revision {rev}
                    </Link>
                    {version && <span>Version {version}</span>}
                    <span>{user}</span>
                    <time dateTime={date.toISOString()}>
                      {created.format(date)}
                    </time>
                  </div>
                  {comment && (
                    <p className="browse-description my-2">{comment}</p>
                  )}
                  <small>
                    Source MD5: <span className="font-monospace">{srcmd5}</span>
                  </small>
                </li>
              );
            }),
          )}
        </ol>
      ) : (
        <p>This package has no revisions.</p>
      )}
      {revisions.isFetchNextPageError && (
        <p role="alert">Could not load older revisions. Try again.</p>
      )}
      {revisions.hasNextPage && (
        <button
          className="btn btn-secondary"
          type="button"
          disabled={revisions.isFetching}
          onClick={() => void revisions.fetchNextPage()}
        >
          {revisions.isFetchingNextPage ? "Loading…" : "Load more"}
        </button>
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
    <>
      <h2>Revisions</h2>
      {data.permissions.source_access ? (
        <Revisions params={params} />
      ) : (
        <p>Access to this package's source is restricted.</p>
      )}
    </>
  );
}
