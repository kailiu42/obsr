import { useQuery } from "@tanstack/react-query";
import { Pagination } from "../../components/Pagination";
import { useClientPagination } from "../../pagination/usePagination";
import {
  Link,
  useNavigate,
  useParams,
  useSearch,
} from "@tanstack/react-router";
import type { FormEvent, ReactNode } from "react";
import type { Schema } from "../../api/client";
import { ProblemError } from "../../api/problem";
import { problemMessage } from "../../api/problemMessage";
import { layerDiffOptions } from "../../api/queries/layers";
import { VirtualTable } from "../../components/VirtualTable";
import { Button } from "../../components/ui/button";
import { Input } from "../../components/ui/input";
import { CodeEditor } from "../../editor/CodeEditor";
import { textPreviewLimit } from "../../editor/decodeText";
import { diffSource } from "../../editor/languages";
import { LayerError, LayerHeader } from "./LayerHeader";

const route = "/projects/$project/layer/diff";
const changeLabels = {
  added: "Added",
  deleted: "Deleted",
  modified: "Modified",
  mode_changed: "Permissions changed",
} satisfies Record<Schema["DiffKind"], string>;

function highlightPatch(patch: string) {
  if (patch.length > textPreviewLimit) return false;
  if (patch.length * 3 <= textPreviewLimit) return true;
  // Only scan when the UTF-8 size could cross the highlighting limit.
  let size = patch.length;
  for (let i = 0; i < patch.length; i++) {
    const code = patch.charCodeAt(i);
    if (code < 0x80) continue;
    if (code < 0x800) size++;
    else {
      size += 2;
      if (code >= 0xd800 && code <= 0xdbff) {
        const next = patch.charCodeAt(i + 1);
        if (next >= 0xdc00 && next <= 0xdfff) i++;
      }
    }
    if (size > textPreviewLimit) return false;
  }
  return true;
}

function ComparisonForm({
  project,
  from,
  to,
}: {
  project: string;
  from?: number;
  to?: number;
}) {
  const navigate = useNavigate();
  function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const fields = event.currentTarget.elements;
    const earlier = (fields.namedItem("from") as HTMLInputElement)
      .valueAsNumber;
    const later = (fields.namedItem("to") as HTMLInputElement).valueAsNumber;
    void navigate({
      to: route,
      params: { project },
      search: { from: earlier, to: later },
    });
  }
  return (
    <form className="core-toolbar layer-compare-form" onSubmit={handleSubmit}>
      <label>
        From snapshot
        <Input
          name="from"
          type="number"
          min={1}
          max={Number.MAX_SAFE_INTEGER}
          step={1}
          required
          defaultValue={from}
        />
      </label>
      <label>
        To snapshot
        <Input
          name="to"
          type="number"
          min={1}
          max={Number.MAX_SAFE_INTEGER}
          step={1}
          required
          defaultValue={to}
        />
      </label>
      <Button type="submit">Compare snapshots</Button>
    </form>
  );
}

function DiffError({ error }: { error: unknown }) {
  if (error instanceof ProblemError && error.status === 400)
    return (
      <p className="core-error layer-path" role="alert">
        Cannot compare: the path or snapshot selection is invalid, or the diff
        exceeds storage limits. {problemMessage(error)}
      </p>
    );
  return <LayerError error={error} />;
}

type CompareProps = { project: string; from: number; to: number };

function SelectedDiff({
  project,
  from,
  to,
  path,
}: CompareProps & { path: string }) {
  const diff = useQuery(layerDiffOptions(project, from, to, path));
  let body: ReactNode;
  if (diff.isPending) body = <p role="status">Loading file diff…</p>;
  else if (diff.isError) body = <DiffError error={diff.error} />;
  else if (!("kind" in diff.data))
    body = <p role="alert">The server did not return a file diff.</p>;
  else {
    switch (diff.data.kind) {
      case "unchanged":
        body = <p role="status">This file is unchanged.</p>;
        break;
      case "binary":
        body = (
          <p role="status">Binary file changed. No text diff is available.</p>
        );
        break;
      case "text": {
        const { patch } = diff.data;
        const highlight = highlightPatch(patch);
        body = (
          <>
            {patch.includes("\nold mode ") &&
              patch.includes("\nnew mode ") &&
              !patch.includes("\n@@ ") && (
                <p role="status">Only file permissions changed.</p>
              )}
            {!highlight && (
              <p role="status">
                Syntax highlighting is off for diffs larger than 2 MiB.
              </p>
            )}
            <CodeEditor
              label={`Diff for ${path}`}
              initialContent={patch}
              language={highlight ? diffSource : undefined}
              editable={false}
            />
          </>
        );
        break;
      }
    }
  }
  return (
    <section className="core-panel source-preview core-editor">
      <header className="core-header layer-path">
        <h3>{path}</h3>
        <Link
          className="body-link"
          to={route}
          params={{ project }}
          search={{ from, to }}
        >
          Close file diff
        </Link>
      </header>
      {body}
    </section>
  );
}

function ChangeSummary({
  project,
  from,
  to,
  path,
}: CompareProps & { path?: string }) {
  const summary = useQuery(layerDiffOptions(project, from, to));
  const page = useClientPagination(
    summary.data && "changes" in summary.data ? summary.data.changes : [],
    JSON.stringify([project, from, to]),
  );
  if (summary.isPending) return <p role="status">Loading changed paths…</p>;
  if (summary.isError) return <DiffError error={summary.error} />;
  if (!("changes" in summary.data))
    return <p role="alert">The server did not return a change summary.</p>;
  const { changes, truncated } = summary.data;
  if (changes.length === 0)
    return (
      <p className="core-muted" role="status">
        No files changed between these snapshots.
      </p>
    );
  return (
    <>
      {truncated && (
        <p className="browse-note" role="status">
          Showing the first 10,000 changed paths.
        </p>
      )}
      <VirtualTable
        label="Changed paths"
        data={page.items}
        minWidth="20rem"
        columns={[
          {
            header: "Path",
            cell: (item) => (
              <Link
                className="body-link"
                to={route}
                params={{ project }}
                search={{ from, to, path: item.path }}
                aria-current={item.path === path ? "location" : undefined}
              >
                {item.path}
              </Link>
            ),
          },
          {
            header: "Change",
            width: "11rem",
            cell: ({ kind }) => changeLabels[kind] ?? kind,
          },
        ]}
      />
      <Pagination {...page.pagination} label="Changed paths" />
    </>
  );
}

export function LayerDiffPage() {
  const { project } = useParams({ from: route });
  const { from, to, path } = useSearch({ from: route });
  return (
    <div className="core-page source-page layer-page">
      <LayerHeader project={project} view="diff" />
      <ComparisonForm
        key={`${project}/${from}/${to}`}
        project={project}
        from={from}
        to={to}
      />
      {from === undefined || to === undefined ? (
        <p className="core-muted">
          Choose two snapshot IDs from the snapshot history to see what changed.
        </p>
      ) : (
        <>
          {path !== undefined && (
            <SelectedDiff project={project} from={from} to={to} path={path} />
          )}
          <ChangeSummary project={project} from={from} to={to} path={path} />
        </>
      )}
    </div>
  );
}
