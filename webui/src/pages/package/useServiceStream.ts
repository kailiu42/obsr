import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useMemo, useRef, useState } from "react";
import type { Schema } from "../../api/client";
import { keys } from "../../api/keys";
import { ProblemError } from "../../api/problem";
import { invalidateLatestSources } from "../../api/queries/packages";
import {
  isServiceAccessLoss,
  recheckServiceAccess,
  serviceEventsHref,
  serviceStatusOptions,
} from "../../api/queries/services";
import { subscribe } from "../../api/sse";

const pollInterval = 15_000;

export function useServiceStream(
  project: string,
  pkg: string,
  login: string | null,
  trackingRun: boolean,
) {
  const client = useQueryClient();
  const [blocked, setBlocked] = useState(false);
  const [liveUnavailable, setLiveUnavailable] = useState(false);
  const options = useMemo(
    () => serviceStatusOptions(project, pkg, login),
    [project, pkg, login],
  );
  const { queryKey } = options;
  const { data, error, isFetching, isFetchedAfterMount, refetch } = useQuery({
    ...options,
    enabled: !blocked,
    refetchInterval({ state: { data } }) {
      return liveUnavailable ||
        trackingRun ||
        data?.state === "queued" ||
        data?.state === "running"
        ? pollInterval
        : false;
    },
  });
  const accessLost =
    blocked ||
    (error instanceof ProblemError && isServiceAccessLoss(error.status));
  const snapshot = accessLost || !isFetchedAfterMount ? undefined : data;
  const controls = useRef<(() => Promise<void>) | null>(null);
  const previous = useRef<Schema["SourceServiceStatus"] | undefined>(undefined);

  useEffect(() => {
    if (accessLost) {
      setBlocked(true);
      client.removeQueries({ queryKey, exact: true });
      recheckServiceAccess(client, project, pkg);
      return;
    }

    let closed = false;
    let dirty = false;
    let pending: Promise<void> | undefined;

    function revoke() {
      closed = true;
      controls.current = null;
      setBlocked(true);
    }

    async function readStatus() {
      const { error } = await refetch({ cancelRefetch: false });
      if (
        !closed &&
        error instanceof ProblemError &&
        isServiceAccessLoss(error.status)
      )
        revoke();
    }

    async function read() {
      try {
        if (closed) return;
        // The mount, focus, or polling read may already be in progress. A
        // hint received now still needs a read that starts after that hint.
        if (client.getQueryState(queryKey)?.fetchStatus === "fetching")
          await readStatus();
        while (dirty && !closed) {
          dirty = false;
          await readStatus();
        }
      } finally {
        pending = undefined;
      }
    }

    function refresh() {
      dirty = true;
      return (pending ??= Promise.resolve().then(read));
    }
    controls.current = refresh;
    function fallBack() {
      if (closed) return;
      setLiveUnavailable(true);
      void refresh();
    }
    const stop = subscribe(serviceEventsHref(project, pkg), {
      onEvent({ event }) {
        if (!closed && (event === "reset" || event === "invalidate"))
          void refresh();
      },
      onFallback: fallBack,
      onStop(status) {
        if (closed) return;
        if (isServiceAccessLoss(status)) revoke();
        else fallBack();
      },
    });
    return () => {
      closed = true;
      controls.current = null;
      stop();
    };
  }, [accessLost, client, pkg, project, queryKey, refetch]);

  useEffect(() => {
    if (!snapshot) return;
    const last = previous.current;
    previous.current = snapshot;
    const knownPackage = !last
      ? client.getQueryData<Schema["PackageDetail"]>(keys.package(project, pkg))
      : undefined;
    const headChanged = last
      ? last.revision !== snapshot.revision
      : knownPackage &&
        (knownPackage.current?.rev ?? null) !== snapshot.revision;
    const runSucceeded =
      last &&
      snapshot.state === "succeeded" &&
      (last.state !== "succeeded" || last.runId !== snapshot.runId);
    if (headChanged || runSucceeded)
      void invalidateLatestSources(client, project, pkg);
  }, [client, pkg, project, snapshot]);

  return {
    snapshot,
    error,
    accessLost,
    liveUnavailable,
    isFetching,
    refresh: () => controls.current?.() ?? Promise.resolve(),
  };
}
