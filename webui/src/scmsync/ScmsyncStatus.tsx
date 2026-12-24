import { useQuery } from "@tanstack/react-query";
import type { Schema } from "../api/client";
import { problemMessage } from "../api/problemMessage";
import {
  packageScmsyncOptions,
  projectScmsyncOptions,
  useScmsyncAction,
} from "../api/queries/scmsync";
import { Button } from "../components/ui/button";

const stateLabels = {
  pending: "Pending",
  running: "Running",
  idle: "Idle",
  failed: "Failed",
} satisfies Record<Schema["ScmsyncState"], string>;

export function ScmsyncDetails({
  source,
}: {
  source: Schema["ScmsyncSource"];
}) {
  return (
    <div className="tw:grid tw:min-w-0 tw:gap-2 tw:text-sm">
      <p className="tw:m-0" role="status">
        Sync status: <strong>{stateLabels[source.state]}</strong>
      </p>
      <dl className="tw:m-0 tw:grid tw:gap-2 tw:sm:grid-cols-[max-content_minmax(0,1fr)]">
        <dt className="tw:text-muted-foreground">Git source</dt>
        <dd className="tw:m-0 tw:font-mono tw:wrap-anywhere">{source.url}</dd>
        {source.current_commit && (
          <>
            <dt className="tw:text-muted-foreground">Current commit</dt>
            <dd className="tw:m-0 tw:font-mono tw:wrap-anywhere">
              {source.current_commit}
            </dd>
          </>
        )}
        {source.checked_at && (
          <>
            <dt className="tw:text-muted-foreground">Last checked</dt>
            <dd className="tw:m-0">
              <time dateTime={source.checked_at}>{source.checked_at}</time>
            </dd>
          </>
        )}
        {source.synced_at && (
          <>
            <dt className="tw:text-muted-foreground">Last synchronized</dt>
            <dd className="tw:m-0">
              <time dateTime={source.synced_at}>{source.synced_at}</time>
            </dd>
          </>
        )}
      </dl>
      {source.last_error && (
        <p
          role="alert"
          className="tw:m-0 tw:text-status-failed-foreground tw:wrap-anywhere"
        >
          {source.last_error.code}: {source.last_error.detail}
        </p>
      )}
      {source.sync_required_after_unlock && (
        <p className="tw:m-0 tw:text-muted-foreground">
          This source is pinned to a commit. After unlocking the{" "}
          {source.last_error?.code === "package_locked" ? "package" : "project"}
          , select Sync now on the Overview tab to synchronize it.
        </p>
      )}
    </div>
  );
}

export function SyncNowButton({
  source,
  busy,
  onSync,
}: {
  source: Schema["ScmsyncSource"];
  busy: boolean;
  onSync: () => void;
}) {
  return (
    <Button
      type="button"
      variant="outline"
      disabled={
        busy || source.state === "pending" || source.state === "running"
      }
      onClick={onSync}
    >
      Sync now
    </Button>
  );
}

export function ScmsyncStatus({
  project,
  pkg,
}: {
  project: string;
  pkg?: string;
}) {
  const status = useQuery(
    pkg === undefined
      ? projectScmsyncOptions(project)
      : packageScmsyncOptions(project, pkg),
  );
  const action = useScmsyncAction(project, pkg);
  const readError = status.data?.denied ?? status.error;
  const source =
    pkg !== undefined && readError ? undefined : status.data?.source;
  if (!source && !readError) return null;

  return (
    <section className="tw:grid tw:min-w-0 tw:gap-3 tw:rounded-lg tw:border tw:border-border tw:bg-card tw:p-4">
      <h2 className="tw:m-0 tw:text-lg tw:font-semibold">
        Source synchronization
      </h2>
      {readError && (
        <p
          role="alert"
          className="tw:m-0 tw:wrap-anywhere tw:text-status-failed-foreground"
        >
          Could not load source status: {problemMessage(readError)}
        </p>
      )}
      {source && <ScmsyncDetails source={source} />}
      {source && status.data?.can_sync && (
        <div>
          <SyncNowButton
            source={source}
            busy={action.isPending}
            onSync={() => action.mutate({ kind: "sync" })}
          />
        </div>
      )}
      <p role="status" className="tw:m-0 tw:text-sm tw:text-muted-foreground">
        {action.isSuccess && "Synchronization requested."}
      </p>
      {action.error && (
        <p
          role="alert"
          className="tw:m-0 tw:wrap-anywhere tw:text-status-failed-foreground"
        >
          {problemMessage(action.error)}
        </p>
      )}
    </section>
  );
}
