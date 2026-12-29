import { GitMerge, Play, RefreshCw } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import type { Schema } from "../../api/client";
import { ProblemError } from "../../api/problem";
import { useServiceAction } from "../../api/queries/services";
import { Pagination } from "../../components/Pagination";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card } from "../../components/ui/card";
import { useClientPagination } from "../../pagination/usePagination";
import { useServiceStream } from "./useServiceStream";
import "../../build/build-workflow.css";

const serviceStates = {
  idle: { label: "Idle", tone: "muted" },
  queued: { label: "Queued", tone: "active" },
  running: { label: "Running", tone: "active" },
  failed: { label: "Failed", tone: "failure" },
  succeeded: { label: "Succeeded", tone: "success" },
} satisfies Record<
  Schema["SourceServiceState"],
  { label: string; tone: string }
>;

type ObservedRun = Pick<Schema["SourceServiceStatus"], "revision" | "runId">;
const noSteps: readonly Schema["SourceServiceStatus"]["steps"][number][] = [];
type Feedback =
  { kind: "merged"; revision: number } | { kind: "error"; message: string };

function failureMessage(error: string | null): string {
  switch (error) {
    case "source service infrastructure failed":
      return "The service infrastructure failed. Try again later or contact an administrator if it keeps failing.";
    case "invalid source service input":
      return "The service input was invalid. Check _service and its inputs before rerunning.";
    case "source service policy rejected the run":
      return "Service policy rejected the run. Review the definition and ask a maintainer about allowed inputs before rerunning.";
    case "source service verification failed":
      return "Verification failed. Check the input files and expected checksums before rerunning.";
    case "source service resource limit exceeded":
      return "The run exceeded a resource limit. Reduce the work the service needs to do before rerunning.";
    case "source service lease expired":
      return "The runner did not finish before its lease expired. Try running the services again.";
    default:
      return "The service run failed. Check _service and its inputs before rerunning.";
  }
}

function actionError(kind: "run" | "merge", error: unknown): string {
  if (error instanceof ProblemError) {
    if (error.status === 409) {
      return error.code === "upload_pending"
        ? "A source upload is pending. Commit or discard it with the OBSR Rust CLI (osc), then choose Refresh Status before trying again."
        : "The source revision or service inputs changed. Review the latest status before trying again.";
    }
    if (error.status === 401) return "Sign in again to continue.";
    if (error.status === 403)
      return "This action is not available to you. If you need access, ask a package maintainer.";
  }
  return kind === "run"
    ? "Could not confirm the run request. Check the latest status before trying again."
    : "Could not confirm the merge. Check the latest status before trying again.";
}

export function SourceServices({
  project,
  pkg,
  login,
}: {
  project: string;
  pkg: string;
  login: string | null;
}) {
  const [accepted, setAccepted] = useState<ObservedRun | null>(null);
  const [feedback, setFeedback] = useState<Feedback | null>(null);
  const [busy, setBusy] = useState(false);
  const writing = useRef(false);
  const mounted = useRef(false);
  const { snapshot, error, accessLost, liveUnavailable, isFetching, refresh } =
    useServiceStream(project, pkg, login, accepted !== null);
  const { mutateAsync } = useServiceAction(project, pkg, login);

  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  const waiting =
    accepted !== null &&
    !accessLost &&
    (!snapshot ||
      (snapshot.revision === accepted.revision &&
        snapshot.runId === accepted.runId));
  if (accepted && !waiting) setAccepted(null);

  const revision = snapshot?.revision;
  const mark = snapshot?.mark;
  const mergedRevision = feedback?.kind === "merged" ? feedback.revision : null;
  const beforeMerge =
    mergedRevision !== null && revision != null && revision < mergedRevision;
  const shownRun = waiting || beforeMerge ? undefined : snapshot;
  const {
    items: steps,
    pagination,
    page,
    pageSize,
  } = useClientPagination(
    shownRun?.steps ?? noSteps,
    JSON.stringify([project, pkg, login, shownRun?.revision, shownRun?.runId]),
  );
  const state = shownRun && serviceStates[shownRun.state];
  const canRun = login !== null && snapshot?.canRun === true;
  const canMerge = login !== null && snapshot?.canMerge === true;
  const writesBlocked =
    accessLost || busy || Boolean(error) || waiting || beforeMerge;

  async function submit(variables: Parameters<typeof mutateAsync>[0]) {
    if (writing.current || writesBlocked || !snapshot) return;
    writing.current = true;
    setBusy(true);
    setFeedback(null);
    try {
      const result = await mutateAsync(variables);
      if (!mounted.current) return;
      if (result.kind === "run") {
        setAccepted({ revision: snapshot.revision, runId: snapshot.runId });
      } else {
        setFeedback({ kind: "merged", revision: result.revision });
      }
    } catch (error) {
      if (mounted.current) {
        setFeedback({
          kind: "error",
          message: actionError(variables.kind, error),
        });
      }
    } finally {
      if (mounted.current) {
        await refresh();
        if (mounted.current) setBusy(false);
      }
      writing.current = false;
    }
  }

  return (
    <section className="core-source-services">
      <Card className="core-panel source-service-panel" size="sm">
        <header className="core-header">
          <h2>Source Services</h2>
        </header>
        <div role="status">
          {accessLost ? (
            <p className="core-error">
              Source service access is no longer available.
            </p>
          ) : (
            <>
              {waiting && <p>Run accepted. Waiting for the new run.</p>}
              {state && (
                <p className="service-current-state">
                  Status:{" "}
                  <Badge
                    className="build-status-chip build-status-tone"
                    data-tone={state.tone}
                  >
                    {state.label}
                  </Badge>
                </p>
              )}
              {shownRun?.state === "failed" && (
                <p className="core-error">{failureMessage(shownRun.error)}</p>
              )}
              {shownRun?.state === "succeeded" && (
                <p>Results have not been merged.</p>
              )}
              {mergedRevision !== null && (
                <p>
                  Merged results into source revision{" "}
                  <strong>{mergedRevision}</strong>.
                </p>
              )}
              {feedback?.kind === "error" && (
                <p className="core-error">{feedback.message}</p>
              )}
              {Boolean(error) && (
                <p className="core-error">
                  Could not load the latest service status. Use Refresh Status
                  to try again.
                </p>
              )}
            </>
          )}
        </div>
        {!accessLost && (
          <>
            {!snapshot && !error && !waiting && (
              <p className="core-muted">Loading service status…</p>
            )}
            {snapshot && !beforeMerge && (
              <p className="core-muted">
                Source revision: {revision ?? "None"}
                {shownRun?.runId != null && <>; Run ID: {shownRun.runId}</>}
              </p>
            )}
            {shownRun && shownRun.steps.length > 0 && (
              <div className="source-service-steps">
                <h3>Service Steps</h3>
                <ol start={(page - 1) * pageSize + 1}>
                  {steps.map((step, index) => (
                    <li key={(page - 1) * pageSize + index}>
                      {step.name}{" "}
                      <span className="core-muted">
                        ({step.mode ?? "Default"})
                      </span>
                    </li>
                  ))}
                </ol>
                <Pagination {...pagination} label="Service Steps" />
              </div>
            )}
            {shownRun && (
              <p className="core-muted">
                {login === null ? (
                  "Sign in to run services or merge results if you have access."
                ) : (
                  <>
                    {!canRun &&
                      "Running services is unavailable for this package. "}
                    {canMerge
                      ? revision == null || !mark
                        ? "Refresh Status to load the revision and result before merging."
                        : "Merge Results writes a new source revision."
                      : shownRun.state === "succeeded"
                        ? "Merging results is unavailable for this package."
                        : "Only a successful run can be merged."}
                  </>
                )}
              </p>
            )}
            {liveUnavailable && (
              <p className="core-muted">
                Live updates are unavailable. Use Refresh Status to check now.
              </p>
            )}
            <div className="core-toolbar service-actions">
              {canRun && (
                <Button
                  type="button"
                  variant={canMerge ? "outline" : "default"}
                  disabled={writesBlocked}
                  onClick={() => void submit({ kind: "run" })}
                >
                  <Play aria-hidden="true" />
                  Run Services
                </Button>
              )}
              {canMerge && !waiting && (
                <Button
                  type="button"
                  disabled={writesBlocked || revision == null || !mark}
                  onClick={() => {
                    if (revision != null && mark) {
                      void submit({
                        kind: "merge",
                        expectedRev: revision,
                        expectedMark: mark,
                      });
                    }
                  }}
                >
                  <GitMerge aria-hidden="true" />
                  Merge Results
                </Button>
              )}
              <Button
                type="button"
                variant="outline"
                disabled={busy || isFetching}
                onClick={() => void refresh()}
              >
                <RefreshCw aria-hidden="true" />
                Refresh Status
              </Button>
            </div>
          </>
        )}
      </Card>
    </section>
  );
}
