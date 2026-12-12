import { useSuspenseQuery } from "@tanstack/react-query";
import { useParams } from "@tanstack/react-router";
import { logOptions, logUrl } from "../../api/queries/logs";
import { LogViewer } from "../../log/LogViewer";

export function LiveBuildLogPage() {
  const target = useParams({
    from: "/package/live_build_log/$project/$package/$repository/$arch",
  });
  const { data: snapshot, dataUpdatedAt } = useSuspenseQuery(
    logOptions(target),
  );
  return (
    <>
      <h2>Build Log</h2>
      <LogViewer
        key={`${logUrl(target)}:${dataUpdatedAt}`}
        target={target}
        snapshot={snapshot}
      />
    </>
  );
}
