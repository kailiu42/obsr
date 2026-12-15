import { useEffect, useRef, useState } from "react";
import type { Schema } from "../../api/client";
import { ProblemError } from "../../api/problem";
import { useServiceAction } from "../../api/queries/services";
import { useServiceStream } from "./useServiceStream";

const stateLabels: Record<Schema["SourceServiceState"], string> = {
  idle: "Idle",
  queued: "Queued",
  running: "Running",
  failed: "Failed",
  succeeded: "Succeeded",
};

type ObservedRun = Pick<Schema["SourceServiceStatus"], "revision" | "runId">;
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
        ? "A source upload is pending. Commit or discard it with osc, then refresh the status before trying again."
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
    <section className="mt-4 border-top pt-3">
      <h2>Source Services</h2>
      <div role="status">
        {accessLost ? (
          <p className="mb-2">Source service access is no longer available.</p>
        ) : (
          <>
            {waiting && (
              <p className="mb-2">Run accepted. Waiting for the new run.</p>
            )}
            {shownRun && (
              <p className="mb-2">
                Status: <strong>{stateLabels[shownRun.state]}</strong>
              </p>
            )}
            {shownRun?.state === "failed" && (
              <p className="text-danger mb-2">
                {failureMessage(shownRun.error)}
              </p>
            )}
            {shownRun?.state === "succeeded" && (
              <p className="mb-2">Results have not been merged.</p>
            )}
            {mergedRevision !== null && (
              <p className="mb-2">
                Merged results into source revision{" "}
                <strong>{mergedRevision}</strong>.
              </p>
            )}
            {feedback?.kind === "error" && (
              <p className="text-danger mb-2">{feedback.message}</p>
            )}
            {Boolean(error) && (
              <p className="text-danger mb-2">
                Could not load the latest service status. Use Refresh Status to
                try again.
              </p>
            )}
          </>
        )}
      </div>
      {!accessLost && (
        <>
          {!snapshot && !error && !waiting && <p>Loading service status…</p>}
          {snapshot && !beforeMerge && (
            <p className="mb-2">
              Source revision: {revision ?? "None"}
              {shownRun?.runId != null && <>; Run ID: {shownRun.runId}</>}
            </p>
          )}
          {shownRun && shownRun.steps.length > 0 && (
            <>
              <h3 className="h6 mb-1">Service Steps</h3>
              <ol className="mb-2">
                {shownRun.steps.map((step, index) => (
                  <li key={index}>
                    {step.name}{" "}
                    <span className="small text-body-secondary">
                      ({step.mode ?? "Default"})
                    </span>
                  </li>
                ))}
              </ol>
            </>
          )}
          {shownRun && (
            <p className="small text-body-secondary mb-2">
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
            <p className="small text-body-secondary mb-2">
              Live updates are unavailable. Use Refresh Status to check now.
            </p>
          )}
          <div className="d-flex flex-wrap gap-2">
            {canRun && (
              <button
                type="button"
                className="btn btn-sm btn-outline-primary"
                disabled={writesBlocked}
                onClick={() => void submit({ kind: "run" })}
              >
                Run Services
              </button>
            )}
            {canMerge && !waiting && (
              <button
                type="button"
                className="btn btn-sm btn-outline-primary"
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
                Merge Results
              </button>
            )}
            <button
              type="button"
              className="btn btn-sm btn-outline-secondary"
              disabled={busy || isFetching}
              onClick={() => void refresh()}
            >
              Refresh Status
            </button>
          </div>
        </>
      )}
    </section>
  );
}
