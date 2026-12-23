import type { ReactNode } from "react";
import { Button } from "./ui/button";
import "../pages/package/source-pages.css";

const created = new Intl.DateTimeFormat(undefined, {
  dateStyle: "medium",
  timeStyle: "short",
});

type Revision = {
  rev: number;
  time: number;
  user: string;
  comment?: string | null;
};

type Props<Item extends Revision> = {
  pages: readonly { items: readonly Item[] }[];
  renderLink: (item: Item) => ReactNode;
  renderVersion?: (item: Item) => ReactNode;
  digest: (item: Item) => string;
  digestLabel: string;
  empty: string;
  hasNextPage: boolean;
  isFetching: boolean;
  isFetchingNextPage: boolean;
  isFetchNextPageError: boolean;
  fetchNextPage: () => unknown;
};

export function RevisionList<Item extends Revision>({
  pages,
  renderLink,
  renderVersion,
  digest,
  digestLabel,
  empty,
  hasNextPage,
  isFetching,
  isFetchingNextPage,
  isFetchNextPageError,
  fetchNextPage,
}: Props<Item>) {
  return (
    <>
      {pages.some(({ items }) => items.length > 0) ? (
        <ol className="core-panel source-revisions" role="list">
          {pages.map(({ items }) =>
            items.map((item) => {
              const date = new Date(item.time * 1000);
              return (
                <li key={item.rev}>
                  <div className="core-toolbar">
                    {renderLink(item)}
                    {renderVersion?.(item)}
                    <span className="core-muted">{item.user}</span>
                    <time className="core-muted" dateTime={date.toISOString()}>
                      {created.format(date)}
                    </time>
                  </div>
                  {item.comment && (
                    <p className="source-revision-comment">{item.comment}</p>
                  )}
                  <small className="core-muted">
                    {digestLabel}: <code>{digest(item)}</code>
                  </small>
                </li>
              );
            }),
          )}
        </ol>
      ) : (
        <p className="core-muted">{empty}</p>
      )}
      {isFetchNextPageError && (
        <p className="core-error" role="alert">
          Could not load older revisions. Try again.
        </p>
      )}
      {hasNextPage && (
        <div className="core-toolbar">
          <Button
            variant="outline"
            type="button"
            disabled={isFetching}
            onClick={() => void fetchNextPage()}
          >
            {isFetchingNextPage ? "Loading…" : "Load more"}
          </Button>
        </div>
      )}
    </>
  );
}
