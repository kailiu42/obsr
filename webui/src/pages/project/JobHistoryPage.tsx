import { useNavigate, useParams, useSearch } from "@tanstack/react-router";
import { HistoryView } from "../../build/HistoryTable";

const from = "/project/job_history/$project";

export function JobHistoryPage() {
  const { project } = useParams({ from });
  const search = useSearch({ from });
  const navigate = useNavigate({ from });
  return (
    <HistoryView
      project={project}
      search={search}
      onSearch={(search) => void navigate({ search, resetScroll: false })}
    />
  );
}
