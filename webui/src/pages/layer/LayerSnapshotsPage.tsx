import { useInfiniteQuery, useQuery } from "@tanstack/react-query";
import { Link, useParams } from "@tanstack/react-router";
import { ProblemError } from "../../api/problem";
import {
  isCurrentLayerSnapshot,
  layerCurrentSource,
  layerSnapshotsOptions,
} from "../../api/queries/layers";
import { projectScmsyncOptions } from "../../api/queries/scmsync";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { LayerError, LayerHeader } from "./LayerHeader";

const route = "/projects/$project/layer/snapshots";
const dateFormat = new Intl.DateTimeFormat(undefined, {
  dateStyle: "medium",
  timeStyle: "short",
});

export function LayerSnapshotsPage() {
  const { project } = useParams({ from: route });
  const snapshots = useInfiniteQuery(layerSnapshotsOptions(project));
  const scm = useQuery(projectScmsyncOptions(project));
  const current = layerCurrentSource(scm.isError ? null : scm.data?.source);
  const newest = snapshots.data?.pages[0]?.items[0]?.id;
  const denied =
    snapshots.error instanceof ProblemError &&
    (snapshots.error.status === 401 || snapshots.error.status === 403);
  const failed =
    snapshots.isError && (!snapshots.isFetchNextPageError || denied);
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
      ) : failed ? (
        <LayerError error={snapshots.error} />
      ) : newest === undefined ? (
        <p className="core-muted">No layer snapshots are available yet.</p>
      ) : (
        <ol
          className="core-panel source-revisions"
          role="list"
          aria-label="Snapshots"
        >
          {snapshots.data?.pages.map(({ items }) =>
            items.map((snapshot) => {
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
                      <span className="core-muted">
                        {snapshot.commit_author}
                      </span>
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
                  {snapshot.id !== newest && (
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
            }),
          )}
        </ol>
      )}
      {!failed && snapshots.isFetchNextPageError && (
        <LayerError error={snapshots.error} />
      )}
      {!failed && snapshots.hasNextPage && (
        <div className="core-toolbar">
          <Button
            type="button"
            variant="outline"
            disabled={snapshots.isFetching}
            onClick={() => void snapshots.fetchNextPage()}
          >
            {snapshots.isFetchingNextPage ? "Loading…" : "Load older snapshots"}
          </Button>
        </div>
      )}
    </div>
  );
}
