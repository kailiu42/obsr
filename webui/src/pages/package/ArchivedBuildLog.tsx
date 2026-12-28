import { useQuery, useSuspenseQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { useMemo, useState } from "react";
import { sessionOptions } from "../../api/client";
import { ProblemError } from "../../api/problem";
import { attemptLogOptions, type LogTarget } from "../../api/queries/logs";
import { Button } from "../../components/ui/button";
import { appendSnapshot, restartLog } from "../../log/logBuffer";
import { LogViewer } from "../../log/LogViewer";

export function ArchivedBuildLog({
  target,
  jobId,
  attempt,
}: {
  target: LogTarget;
  jobId: number;
  attempt: number;
}) {
  const { data: session } = useSuspenseQuery(sessionOptions);
  const login = session.user?.login;
  return (
    <section className="core-page core-live-log">
      <header className="core-header">
        <h2>Archived Build Log</h2>
        <Link
          className="body-link"
          to="/package/live_build_log/$project/$package/$repository/$arch"
          params={target}
          search={{}}
        >
          Open current build log
        </Link>
      </header>
      <p className="core-muted">
        Job {jobId}, attempt {attempt} ({target.package}, {target.repository} /{" "}
        {target.arch})
      </p>
      <ArchiveOutput
        key={login ?? ""}
        target={target}
        jobId={jobId}
        attempt={attempt}
        login={login}
      />
    </section>
  );
}

function archiveError(error: Error) {
  if (error instanceof ProblemError) {
    switch (error.status) {
      case 401:
        return "Sign in to view this archived log.";
      case 403:
        return "You don’t have permission to view this archived log.";
      case 404:
        return "This attempt or its archived log wasn’t found. The log may have expired.";
      case 410:
        return "This archived log has expired.";
    }
  }
  return "Couldn’t load the archived log.";
}

function ArchiveOutput({
  target,
  jobId,
  attempt,
  login,
}: {
  target: LogTarget;
  jobId: number;
  attempt: number;
  login: string | undefined;
}) {
  const [offsets, setOffsets] = useState([0]);
  const offset = offsets.at(-1)!;
  const page = useQuery(
    attemptLogOptions(target, jobId, attempt, offset, login),
  );
  const output = page.isFetching || page.isError ? undefined : page.data;
  const buffer = useMemo(
    () => output && appendSnapshot(restartLog(attempt), output),
    [output, attempt],
  );

  return (
    <>
      <div
        className="core-toolbar"
        role="group"
        aria-label="Archived log pages"
      >
        <Button
          type="button"
          variant="outline"
          disabled={offset === 0}
          focusableWhenDisabled
          onClick={() => setOffsets(offsets.slice(0, -1))}
        >
          Previous page
        </Button>
        <Button
          type="button"
          variant="outline"
          disabled={!output || output.end_offset === offset}
          focusableWhenDisabled
          onClick={() => {
            if (output) setOffsets([...offsets, output.end_offset]);
          }}
        >
          Next page
        </Button>
        <span role="status">
          {page.isError
            ? archiveError(page.error)
            : !output
              ? "Loading archived log…"
              : output.end_offset === offset
                ? offset === 0
                  ? "This archived log is empty."
                  : "End of archived log."
                : `Page ${offsets.length}`}
        </span>
        {page.isError && (
          <Button
            type="button"
            variant="outline"
            disabled={page.isFetching}
            onClick={() => void page.refetch()}
          >
            Retry
          </Button>
        )}
      </div>
      {output && buffer && output.end_offset > offset && (
        <LogViewer
          key={offset}
          target={target}
          log={{ buffer, job: output.job, mode: "archived" }}
          exactArchive
        />
      )}
    </>
  );
}
