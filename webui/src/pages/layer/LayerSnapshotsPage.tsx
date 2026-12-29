import { useQuery } from "@tanstack/react-query";
import { Link, useParams } from "@tanstack/react-router";
import {
  isCurrentLayerSnapshot,
  layerCurrentSource,
  layerSnapshotsPageOptions,
} from "../../api/queries/layers";
import { projectScmsyncOptions } from "../../api/queries/scmsync";
import { Pagination } from "../../components/Pagination";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { useCursorPagination } from "../../pagination/usePagination";
import { LayerError, LayerHeader } from "./LayerHeader";

const route = "/projects/$project/layer/snapshots";
const dateFormat = new Intl.DateTimeFormat(undefined, {
  dateStyle: "medium",
  timeStyle: "short",
});

export function LayerSnapshotsPage() {
  const { project } = useParams({ from: route });
  const { cursor, pageSize, getPagination } = useCursorPagination(project);
  const snapshots = useQuery(
    layerSnapshotsPageOptions(
      project,
      pageSize,
      cursor === undefined ? undefined : Number(cursor),
    ),
  );
  const first = useQuery({
    ...layerSnapshotsPageOptions(project, pageSize),
    enabled: cursor !== undefined && !snapshots.isError,
  });
  const scm = useQuery(projectScmsyncOptions(project));
  const current = layerCurrentSource(scm.isError ? null : scm.data?.source);
  const head = cursor === undefined ? snapshots : first;
  const newest = head.isError ? undefined : head.data?.items[0]?.id;
  const items = snapshots.isError ? [] : (snapshots.data?.items ?? []);
  const next = snapshots.isError ? undefined : snapshots.data?.next_before;
  return (
    <div className="core-page source-page layer-page">
      <LayerHeader project={project} view="snapshots" />
      {(scm.isError || scm.data?.denied) && (
        <p className="core-muted" role="status">
          The current snapshot could not be confirmed.
        </p>
      )}
      {snapshots.isPending ? (
        <p role="status">Loading layer snapshots…</p>
      ) : snapshots.isError ? (
        <div className="core-toolbar">
          <LayerError error={snapshots.error} />
          <Button
            type="button"
            variant="outline"
            disabled={snapshots.isFetching}
            onClick={() => void snapshots.refetch()}
          >
            Retry
          </Button>
        </div>
      ) : items.length === 0 ? (
        <p className="core-muted">No layer snapshots are available yet.</p>
      ) : (
        <ol
          className="core-panel source-revisions"
          role="list"
          aria-label="Snapshots"
        >
          {items.map((snapshot) => {
            const date = new Date(
              (snapshot.commit_time ?? snapshot.created_at) * 1000,
            );
            return (
              <li key={snapshot.id}>
                <div className="core-toolbar">
                  <Link
                    className="body-link"
                    to="/projects/$project/layer"
                    params={{ project }}
                    search={{ snapshot: snapshot.id }}
                  >
                    Snapshot {snapshot.id}
                  </Link>
                  {isCurrentLayerSnapshot(snapshot, current) && (
                    <Badge variant="secondary">Current</Badge>
                  )}
                  {snapshot.commit_author && (
                    <span className="core-muted">{snapshot.commit_author}</span>
                  )}
                  <time className="core-muted" dateTime={date.toISOString()}>
                    {dateFormat.format(date)}
                  </time>
                </div>
                {snapshot.commit_subject && (
                  <p className="source-revision-comment">
                    {snapshot.commit_subject}
                  </p>
                )}
                <small className="core-muted">
                  Git commit: <code>{snapshot.commit_sha}</code>
                </small>
                <small className="core-muted">
                  Source directory: <code>{snapshot.subdir ?? "/"}</code>
                </small>
                {newest !== undefined && snapshot.id !== newest && (
                  <Link
                    className="body-link"
                    to="/projects/$project/layer/diff"
                    params={{ project }}
                    search={{ from: snapshot.id, to: newest }}
                  >
                    Compare {snapshot.id} with {newest}
                  </Link>
                )}
              </li>
            );
          })}
        </ol>
      )}
      <Pagination
        {...getPagination(
          snapshots.isError ? undefined : snapshots.data?.items.length,
          next == null ? undefined : String(next),
        )}
        label="Snapshots"
      />
    </div>
  );
}
