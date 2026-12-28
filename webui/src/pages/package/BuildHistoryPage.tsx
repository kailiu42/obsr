import { useNavigate, useParams, useSearch } from "@tanstack/react-router";
import { HistoryView } from "../../build/HistoryTable";

const from = "/package/build_history/$project/$package";

export function BuildHistoryPage() {
  const { project, package: packageName } = useParams({ from });
  const search = useSearch({ from });
  const navigate = useNavigate({ from });
  return (
    <HistoryView
      project={project}
      packageName={packageName}
      search={search}
      onSearch={(search) => void navigate({ search, resetScroll: false })}
    />
  );
}
