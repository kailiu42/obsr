import { useNavigate, useParams, useSearch } from "@tanstack/react-router";
import { useCallback } from "react";
import type { HistorySearch } from "../../api/queries/history";
import { HistoryView } from "../../build/HistoryTable";

const from = "/package/build_history/$project/$package";

export function BuildHistoryPage() {
  const { project, package: packageName } = useParams({ from });
  const search = useSearch({ from });
  const navigate = useNavigate({ from });
  const onSearch = useCallback(
    (search: HistorySearch, replace?: boolean) =>
      void navigate({ search, replace, resetScroll: false }),
    [navigate],
  );
  return (
    <HistoryView
      project={project}
      packageName={packageName}
      search={search}
      onSearch={onSearch}
    />
  );
}
