import { useInfiniteQuery, useQuery } from "@tanstack/react-query";
import { Pagination } from "../../components/Pagination";
import { useClientPagination } from "../../pagination/usePagination";
import { Link, useParams, useSearch } from "@tanstack/react-router";
import { Download, File, Folder, Link2 } from "lucide-react";
import { Fragment } from "react";
import type { Schema } from "../../api/client";
import {
  layerCurrentSource,
  layerDownloadHref,
  layerFileOptions,
  layerSnapshotsOptions,
  layerTreeOptions,
  selectLayerSnapshot,
} from "../../api/queries/layers";
import { projectScmsyncOptions } from "../../api/queries/scmsync";
import { VirtualTable } from "../../components/VirtualTable";
import { buttonVariants } from "../../components/ui/button";
import { CodeEditor } from "../../editor/CodeEditor";
import { decodeText, textPreviewLimit } from "../../editor/decodeText";
import { sourceFileLanguage } from "../../editor/languages";
import { LayerError, LayerHeader } from "./LayerHeader";

const route = "/projects/$project/layer";
const bytes = new Intl.NumberFormat();
const kinds = {
  directory: "Directory",
  file: "File",
  exec: "Executable",
  symlink: "Symbolic link",
};
type Entry = Schema["TreeEntry"];
type BlobEntry = Extract<Entry, { kind: "file" | "exec" }>;

function basename(path: string) {
  return path.slice(path.lastIndexOf("/") + 1);
}

function PathTrail({
  project,
  snapshot,
  path,
}: {
  project: string;
  snapshot: number;
  path?: string;
}) {
  let prefix = "";
  const parts = path?.split("/") ?? [];
  return (
    <nav className="core-toolbar layer-path" aria-label="Layer path">
      {parts.length === 0 ? (
        <span aria-current="location">Layer root</span>
      ) : (
        <Link
          className="body-link"
          to={route}
          params={{ project }}
          search={{ snapshot }}
        >
          Layer root
        </Link>
      )}
      {parts.map((part, index) => {
        prefix = prefix ? `${prefix}/${part}` : part;
        return (
          <Fragment key={index}>
            <span aria-hidden="true">/</span>
            {index === parts.length - 1 ? (
              <span aria-current="location">{part}</span>
            ) : (
              <Link
                className="body-link"
                to={route}
                params={{ project }}
                search={{ snapshot, path: prefix }}
              >
                {part}
              </Link>
            )}
          </Fragment>
        );
      })}
    </nav>
  );
}

function FileContents({
  project,
  snapshot,
  entry,
}: {
  project: string;
  snapshot: number;
  entry: BlobEntry;
}) {
  const content = useQuery({
    ...layerFileOptions(project, snapshot, entry.path),
    select: decodeText,
  });
  if (content.isError) return <LayerError error={content.error} />;
  if (content.isPending) return <p role="status">Loading file contents…</p>;
  if (content.data === null)
    return (
      <p>
        This file is binary or is not valid UTF-8. Download it to view its
        contents.
      </p>
    );
  return (
    <CodeEditor
      label={entry.path}
      initialContent={content.data}
      language={sourceFileLanguage(entry.path)}
      editable={false}
    />
  );
}

function LayerFile({
  project,
  snapshot,
  entry,
}: {
  project: string;
  snapshot: number;
  entry: Exclude<Entry, { kind: "directory" }>;
}) {
  return (
    <section className="core-panel source-preview core-editor">
      <header className="core-header layer-path">
        <h3>{basename(entry.path)}</h3>
        {entry.kind !== "symlink" && (
          <a
            className={buttonVariants({ variant: "outline" })}
            data-slot="button"
            href={layerDownloadHref(project, snapshot, entry.path)}
            download={basename(entry.path)}
          >
            <Download aria-hidden="true" />
            Download
          </a>
        )}
      </header>
      {entry.kind === "symlink" ? (
        <p className="layer-path">
          Symbolic link target: <code>{entry.target}</code>
        </p>
      ) : (
        <>
          <p className="core-muted">
            {kinds[entry.kind]} · {bytes.format(entry.size)} bytes
          </p>
          {entry.size > textPreviewLimit ? (
            <p>
              This file exceeds the 2 MiB preview limit. Download it to view its
              contents.
            </p>
          ) : (
            <FileContents project={project} snapshot={snapshot} entry={entry} />
          )}
        </>
      )}
    </section>
  );
}

function LayerTree({
  project,
  snapshot,
  path,
}: {
  project: string;
  snapshot: number;
  path?: string;
}) {
  const tree = useQuery(layerTreeOptions(project, snapshot, path));
  const page = useClientPagination(
    tree.data?.entries ?? [],
    JSON.stringify([project, snapshot, path]),
  );
  const entry =
    tree.data?.entries.length === 1 ? tree.data.entries[0] : undefined;
  return (
    <>
      <PathTrail project={project} snapshot={snapshot} path={path} />
      {tree.isError ? (
        <LayerError error={tree.error} />
      ) : tree.isPending ? (
        <p role="status">Loading layer files…</p>
      ) : entry && entry.path === path && entry.kind !== "directory" ? (
        <LayerFile project={project} snapshot={snapshot} entry={entry} />
      ) : tree.data.entries.length ? (
        <>
          {tree.data.truncated && (
            <p className="browse-note" role="status">
              Showing the first 10,000 entries in this directory.
            </p>
          )}
          <VirtualTable
            label="Layer files"
            data={page.items}
            minWidth="24rem"
            columns={[
              {
                header: "Name",
                cell: ({ path, kind }) => {
                  const Icon =
                    kind === "directory"
                      ? Folder
                      : kind === "symlink"
                        ? Link2
                        : File;
                  return (
                    <Link
                      className="body-link layer-entry"
                      to={route}
                      params={{ project }}
                      search={{ snapshot, path }}
                    >
                      <Icon aria-hidden="true" /> {basename(path)}
                    </Link>
                  );
                },
              },
              {
                header: "Type",
                width: "8rem",
                cell: ({ kind }) => kinds[kind],
              },
              {
                header: "Bytes",
                width: "8rem",
                cell: (item) =>
                  "size" in item ? bytes.format(item.size) : "—",
              },
            ]}
          />
          <Pagination {...page.pagination} label="Layer files" />
        </>
      ) : (
        <p className="core-muted">This directory is empty.</p>
      )}
    </>
  );
}

function DefaultLayer({ project, path }: { project: string; path?: string }) {
  const scm = useQuery(projectScmsyncOptions(project));
  const snapshots = useInfiniteQuery(layerSnapshotsOptions(project));
  if (snapshots.isError) return <LayerError error={snapshots.error} />;
  if (scm.isPending || snapshots.isPending)
    return <p role="status">Finding a layer snapshot…</p>;
  const source = scm.isError ? null : scm.data?.source;
  const selection = selectLayerSnapshot(
    snapshots.data.pages,
    layerCurrentSource(source),
  );
  const { snapshot, current } = selection;
  if (!snapshot)
    return <p className="core-muted">No layer snapshots are available yet.</p>;
  return (
    <>
      {source?.last_error && (
        <p className="browse-note layer-path" role="status">
          Source sync: {source.last_error.detail}
        </p>
      )}
      <p className="layer-path" role="status">
        {current
          ? "Current snapshot"
          : "Newest available snapshot (not confirmed current)"}{" "}
        {snapshot.id}: <code>{snapshot.commit_sha}</code>
      </p>
      <LayerTree project={project} snapshot={snapshot.id} path={path} />
    </>
  );
}

export function LayerBrowserPage() {
  const { project } = useParams({ from: route });
  const { snapshot, path } = useSearch({ from: route });
  return (
    <div className="core-page source-page layer-page">
      <LayerHeader project={project} view="browser" />
      {snapshot === undefined ? (
        <DefaultLayer project={project} path={path} />
      ) : (
        <>
          <p className="core-muted" role="status">
            Snapshot {snapshot}
          </p>
          <LayerTree project={project} snapshot={snapshot} path={path} />
        </>
      )}
    </div>
  );
}
