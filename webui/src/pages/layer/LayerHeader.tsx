import { Link } from "@tanstack/react-router";
import { problemMessage } from "../../api/problemMessage";
import { Badge } from "../../components/ui/badge";
import "../package/source-pages.css";
import "./layer.css";

type View = "browser" | "snapshots" | "diff";
const titles = {
  browser: "Layer files",
  snapshots: "Layer snapshots",
  diff: "Compare layer snapshots",
};

export function LayerHeader({
  project,
  view,
}: {
  project: string;
  view: View;
}) {
  return (
    <header className="core-header">
      <div className="core-toolbar">
        <h2>{titles[view]}</h2>
        <Badge variant="secondary">Read-only</Badge>
      </div>
      <nav className="core-toolbar" aria-label="Layer views">
        <Link
          to="/projects/$project/layer"
          params={{ project }}
          className="body-link"
          activeOptions={{ exact: true, includeSearch: false }}
        >
          Browse layer
        </Link>
        <Link
          to="/projects/$project/layer/snapshots"
          params={{ project }}
          className="body-link"
        >
          Snapshots
        </Link>
        <Link
          to="/projects/$project/layer/diff"
          params={{ project }}
          className="body-link"
          activeOptions={{ includeSearch: false }}
        >
          Compare
        </Link>
      </nav>
    </header>
  );
}

export function LayerError({ error }: { error: unknown }) {
  return (
    <p className="core-error layer-path" role="alert">
      {problemMessage(error)}
    </p>
  );
}
