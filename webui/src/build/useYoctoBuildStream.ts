import { useEffect, useEffectEvent, useMemo, useRef, useState } from "react";
import { api, unwrap, type Schema } from "../api/client";
import { ProblemError } from "../api/problem";
import { subscribe } from "../api/sse";

const buildPath = "/ui-api/v1/projects/{project}/yocto/builds/{repo}/{arch}";
const pollDelay = 5_000;

type Target = {
  project: string;
  repository: string;
  arch: string;
  plan?: number;
};
type Snapshot = Schema["YoctoBuildSnapshot"];
type Status = "connecting" | "live" | "polling" | "unavailable";
type BuildState = {
  status: Status;
  snapshot?: Snapshot;
  error?: Error;
};

function terminal(status: number) {
  return status >= 400 && status < 500 && status !== 408 && status !== 429;
}

// Refresh plan/unit queries when assignments or settlement may have changed,
// not on every counter sample within the same running unit.
function changedAssignments(before: Snapshot | undefined, next: Snapshot) {
  return (
    before?.plan_id !== next.plan_id ||
    before.generation !== next.generation ||
    before.dispatched !== next.dispatched ||
    before.jobs.length !== next.jobs.length ||
    next.jobs.some((job, i) => {
      const previous = before.jobs[i];
      return (
        previous?.job_id !== job.job_id ||
        previous.attempt !== job.attempt ||
        previous.state !== job.state ||
        previous.cancel_requested !== job.cancel_requested ||
        previous.progress?.unit !== job.progress?.unit
      );
    })
  );
}

export function useYoctoBuildStream(
  target: Target | undefined,
  sessionKey: string,
  onInvalidate: () => void,
) {
  const { project, repository, arch, plan } = target ?? {};
  const selection = useMemo(
    () =>
      project === undefined || repository === undefined || arch === undefined
        ? undefined
        : { project, repo: repository, arch, plan, sessionKey },
    [project, repository, arch, plan, sessionKey],
  );
  const [state, setState] = useState<{
    selection: NonNullable<typeof selection>;
    build: BuildState;
  }>();
  const controls = useRef<{
    selection: NonNullable<typeof selection>;
    refresh: () => void;
  }>(null);
  const invalidate = useEffectEvent(onInvalidate);

  useEffect(() => {
    if (!selection) return;
    const identity = selection;
    const { project, repo, arch, plan } = selection;
    const search = new URLSearchParams();
    if (plan !== undefined) search.set("plan", String(plan));
    const eventsPath = `/ui-api/v1/projects/${encodeURIComponent(project)}/yocto/builds/${encodeURIComponent(repo)}/${encodeURIComponent(arch)}/events`;
    const eventsUrl =
      plan === undefined ? eventsPath : `${eventsPath}?${search}`;

    let status: Status = "connecting";
    let snapshot: Snapshot | undefined;
    let request: AbortController | undefined;
    let pollTimer: ReturnType<typeof setTimeout> | undefined;
    let reconnectTimer: ReturnType<typeof setTimeout> | undefined;
    let unsubscribe: (() => void) | undefined;
    let disposed = false;

    function publish(error?: Error) {
      setState({ selection: identity, build: { status, snapshot, error } });
    }

    function cancelRequest() {
      request?.abort();
      request = undefined;
    }

    function close() {
      clearTimeout(reconnectTimer);
      clearTimeout(pollTimer);
      cancelRequest();
      unsubscribe?.();
      unsubscribe = undefined;
    }

    function deny(error: ProblemError) {
      close();
      status = "unavailable";
      snapshot = undefined;
      publish(error);
      invalidate();
    }

    function accept(next: Snapshot, reconnected = false) {
      const changed = changedAssignments(snapshot, next);
      snapshot = next;
      publish();
      if (changed || reconnected) invalidate();
    }

    async function read() {
      if (disposed || status === "unavailable" || request) return;
      clearTimeout(pollTimer);
      const current = new AbortController();
      request = current;
      const before = snapshot;
      try {
        const next = unwrap(
          await api.GET(buildPath, {
            params: { path: { project, repo, arch }, query: { plan } },
            signal: AbortSignal.any([
              current.signal,
              AbortSignal.timeout(15_000),
            ]),
            cache: "no-store",
          }),
        );
        if (!current.signal.aborted && snapshot === before) accept(next);
      } catch (error) {
        if (current.signal.aborted) return;
        if (error instanceof ProblemError && terminal(error.status)) {
          deny(error);
        } else if (snapshot === before) {
          publish(
            error instanceof Error
              ? error
              : new Error("Could not refresh Yocto build", { cause: error }),
          );
        }
      } finally {
        if (request === current) {
          request = undefined;
          if (status === "polling") {
            pollTimer = setTimeout(() => void read(), pollDelay);
          }
        }
      }
    }

    function poll() {
      if (disposed || status === "unavailable" || status === "polling") return;
      status = "polling";
      publish();
      void read();
    }

    function reconnect() {
      poll();
      if (!disposed && status !== "unavailable") {
        reconnectTimer = setTimeout(connect, pollDelay);
      }
    }

    function connect() {
      if (disposed || status === "unavailable") return;
      unsubscribe = subscribe(eventsUrl, {
        onDisconnect: poll,
        onFallback: reconnect,
        onStop(code) {
          if (disposed || status === "unavailable") return;
          if (terminal(code)) {
            deny(
              new ProblemError({
                type: "about:blank",
                code: "http_error",
                title: `Yocto build unavailable (HTTP ${code})`,
                status: code,
              }),
            );
          } else if (code === 204) {
            poll();
          } else {
            reconnect();
          }
        },
        onEvent({ event, data }) {
          if (disposed || status === "unavailable" || event !== "snapshot") {
            return;
          }
          const next: Snapshot = JSON.parse(data);
          const reconnected = status !== "live";
          if (reconnected) {
            clearTimeout(pollTimer);
            cancelRequest();
            status = "live";
          }
          accept(next, reconnected);
        },
      });
    }

    function start() {
      status = "connecting";
      publish();
      void read().then(connect);
    }

    controls.current = {
      selection: identity,
      refresh() {
        if (status === "unavailable") start();
        else void read();
      },
    };
    start();
    return () => {
      disposed = true;
      controls.current = null;
      close();
    };
  }, [selection]);

  const build = state?.selection === selection ? state?.build : undefined;
  const status: Status =
    build?.status ?? (selection ? "connecting" : "unavailable");
  return {
    status,
    snapshot: build?.snapshot,
    error: build?.error,
    refresh() {
      const current = controls.current;
      if (current && current.selection === selection) current.refresh();
    },
  };
}
