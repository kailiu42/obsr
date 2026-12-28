import { useQuery, useSuspenseQuery } from "@tanstack/react-query";
import { useParams, useSearch } from "@tanstack/react-router";
import { logOptions, logUrl, type LogTarget } from "../../api/queries/logs";
import { packageOptions } from "../../api/queries/packages";
import { useSession } from "../../auth";
import { BuildControls } from "../../build/BuildControls";
import { sourcePackageName } from "../../build/sourcePackage";
import { LogViewer } from "../../log/LogViewer";
import { useLiveLog } from "../../log/useLiveLog";
import { ArchivedBuildLog } from "./ArchivedBuildLog";

export function LiveBuildLogPage() {
  const target = useParams({
    from: "/package/live_build_log/$project/$package/$repository/$arch",
  });
  const { jobId, attempt } = useSearch({
    from: "/package/live_build_log/$project/$package/$repository/$arch",
  });
  if (jobId !== undefined && attempt !== undefined) {
    return (
      <ArchivedBuildLog
        key={`${logUrl(target)}:${jobId}:${attempt}`}
        target={target}
        jobId={jobId}
        attempt={attempt}
      />
    );
  }
  return <TargetLog key={logUrl(target)} target={target} />;
}

function TargetLog({ target }: { target: LogTarget }) {
  const {
    data: snapshot,
    dataUpdatedAt,
    isFetching,
    isError,
  } = useSuspenseQuery(logOptions(target));
  const log = useLiveLog(target, snapshot);
  const session = useSession();
  const signedIn = session.isSuccess && !!session.data.user;
  const source = useQuery({
    ...packageOptions(target.project, sourcePackageName(target.package)),
    enabled: signedIn,
  });
  const canWrite =
    signedIn && source.isSuccess && source.data.permissions.rebuild === true;
  const running =
    !isFetching &&
    !isError &&
    log.job.code === "building" &&
    (log.mode === "live" || log.mode === "polling");

  return (
    <section className="core-page core-live-log">
      <header className="core-header">
        <h2>Build Log</h2>
        <div className="core-toolbar tw:empty:hidden!">
          <BuildControls
            project={target.project}
            packageName={target.package}
            target={{ repository: target.repository, arch: target.arch }}
            canWrite={canWrite}
            running={running}
          />
        </div>
      </header>
      <LogViewer key={dataUpdatedAt} target={target} log={log} />
    </section>
  );
}
