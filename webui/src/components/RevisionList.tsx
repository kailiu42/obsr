import type { ReactNode } from "react";
import { Pagination, type PaginationProps } from "./Pagination";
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
  items: readonly Item[];
  pagination: Omit<PaginationProps, "label">;
  renderLink: (item: Item) => ReactNode;
  renderVersion?: (item: Item) => ReactNode;
  digest: (item: Item) => string;
  digestLabel: string;
  empty: string;
  status?: string;
  retry?: () => void;
};

export function RevisionList<Item extends Revision>({
  items,
  pagination,
  renderLink,
  renderVersion,
  digest,
  digestLabel,
  empty,
  status,
  retry,
}: Props<Item>) {
  return (
    <>
      {retry ? (
        <div className="core-toolbar">
          <p className="core-error" role="alert">
            Could not load revisions.
          </p>
          <Button type="button" variant="outline" onClick={retry}>
            Retry
          </Button>
        </div>
      ) : status ? (
        <p role="status">{status}</p>
      ) : items.length > 0 ? (
        <ol className="core-panel source-revisions" role="list">
          {items.map((item) => {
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
          })}
        </ol>
      ) : (
        <p className="core-muted">{empty}</p>
      )}
      <Pagination {...pagination} label="Revisions" />
    </>
  );
}
