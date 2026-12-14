import { useId } from "react";
import type { useResultsStream } from "./useResultsStream";

export function ResultsHeading({
  title,
  results: { refresh, isRefreshing, refreshFailed },
}: {
  title: string;
  results: Pick<
    ReturnType<typeof useResultsStream>,
    "refresh" | "isRefreshing" | "refreshFailed"
  >;
}) {
  const pending = useId();
  return (
    <div className="build-results-heading page-actions mb-2">
      <h2 className="mb-0">{title}</h2>
      <button
        type="button"
        className={`btn btn-sm btn-outline-secondary${isRefreshing ? " disabled" : ""}`}
        aria-disabled={isRefreshing}
        aria-describedby={isRefreshing ? pending : undefined}
        onClick={() => {
          if (!isRefreshing) refresh();
        }}
      >
        Refresh
      </button>
      {isRefreshing && <span id={pending}>Refreshing…</span>}
      <span role="status">
        {!isRefreshing &&
          refreshFailed &&
          "Could not refresh build results. Select Refresh to try again."}
      </span>
    </div>
  );
}
