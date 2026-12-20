import { RefreshCw } from "lucide-react";
import { useId } from "react";
import { Button } from "../components/ui/button";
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
  const feedback = useId();
  return (
    <div>
      <header className="core-header build-results-heading">
        <h2>{title}</h2>
        <Button
          type="button"
          variant="outline"
          className="build-action-outline"
          size="sm"
          disabled={isRefreshing}
          focusableWhenDisabled
          aria-describedby={
            isRefreshing || refreshFailed ? feedback : undefined
          }
          onClick={() => {
            if (!isRefreshing) refresh();
          }}
        >
          <RefreshCw aria-hidden="true" />
          Refresh
        </Button>
      </header>
      <p
        id={feedback}
        role="status"
        className={`build-refresh-state ${!isRefreshing && refreshFailed ? "core-error" : "core-muted"}`}
      >
        {isRefreshing
          ? "Refreshing…"
          : refreshFailed &&
            "Could not refresh build results. Select Refresh to try again."}
      </p>
    </div>
  );
}
