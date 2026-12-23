import { useQuery, useSuspenseQuery } from "@tanstack/react-query";
import { Link, useParams, useSearch } from "@tanstack/react-router";
import { ArrowLeft, Download, Pencil, RotateCcw } from "lucide-react";
import { type FormEvent, useEffect, useRef, useState } from "react";
import { queryClient, type Schema } from "../api/client";
import { invalidatePermissions, problemMessage } from "../api/problemMessage";
import { filesOptions, packageOptions } from "../api/queries/packages";
import {
  fileContentOptions,
  isStaleSourceRevision,
  isWritableSourceFile,
  reloadSourceHead,
  sourceDownloadHref,
  useCommitSources,
} from "../api/queries/sources";
import { yoctoRoleOptions } from "../api/queries/yocto";
import { useSession, useSessionExpired } from "../auth";
import { Badge } from "../components/ui/badge";
import { Button, buttonVariants } from "../components/ui/button";
import { CommitMessageField } from "../pages/package/CommitMessageField";
import { isLayerProject } from "../pages/project/isLayerProject";
import { CodeEditor, type EditorHandle } from "./CodeEditor";
import { decodeText, textPreviewLimit } from "./decodeText";
import { sourceFileLanguage } from "./languages";

const overview = "/package/show/$project/$package";

function previewable(file: Schema["SourceFile"] | undefined, layer = false) {
  return (
    !!file &&
    file.size <= textPreviewLimit &&
    (layer || isWritableSourceFile(file.name))
  );
}

function decodeSource(bytes: ArrayBuffer) {
  const text = decodeText(bytes);
  if (text === null) return null;
  // CodeMirror normalizes line breaks to LF. Only a uniform separator
  // can be restored without rewriting untouched lines.
  const separator = text.match(/\r\n?|\n/)?.[0] ?? "\n";
  const mixed =
    separator === "\r\n"
      ? /\r(?!\n)|(?<!\r)\n/.test(text)
      : text.includes(separator === "\n" ? "\r" : "\n");
  return { text, separator: mixed ? null : separator };
}

function encodeText(content: string, separator: string) {
  return new TextEncoder().encode(
    separator !== "\n" ? content.replaceAll("\n", separator) : content,
  ).buffer;
}

function numberedRevision(value: string) {
  if (!/^\d+$/u.test(value)) return 0;
  const rev = Number(value);
  return Number.isSafeInteger(rev) ? rev : 0;
}

type Props = {
  project: string;
  pkg: string;
  filename: string;
  selectedRev?: string;
  head: number;
  layer: boolean;
  canRead: boolean;
  canEdit: boolean;
};

function FileViewer({
  project,
  pkg,
  filename,
  selectedRev,
  head,
  layer,
  canRead,
  canEdit,
}: Props) {
  const historical = selectedRev !== undefined;
  const requestedRev = layer
    ? (selectedRev ?? "latest")
    : historical
      ? numberedRevision(selectedRev)
      : head;
  const [draft, setDraft] = useState<{
    rev: number;
    text: string;
    separator: string;
  } | null>(null);
  const [comment, setComment] = useState("");
  const [reloading, setReloading] = useState(false);
  const [reloadError, setReloadError] = useState("");
  const editor = useRef<EditorHandle>(null);
  const commit = useCommitSources(project, pkg);
  const rev = draft?.rev ?? requestedRev;
  const listing = useQuery({
    ...filesOptions(project, pkg, String(rev)),
    enabled: canRead && rev !== 0,
  });
  const listingError = listing.error;
  useEffect(() => {
    invalidatePermissions(listingError, project, pkg);
  }, [listingError, project, pkg]);
  const file = listing.data?.files.find((entry) => entry.name === filename);
  // Pin both preview and download to the selector returned with the listing.
  const fileRev = layer ? listing.data?.rev : rev;
  const canPreview = canRead && fileRev != null && previewable(file, layer);
  const source = useQuery({
    ...fileContentOptions(project, pkg, filename, fileRev ?? rev),
    enabled: canPreview,
    select: decodeSource,
  });
  const stale = isStaleSourceRevision(commit.error);
  const text = draft?.text ?? source.data?.text;
  const separator = draft?.separator ?? source.data?.separator;
  const writable =
    canRead && canEdit && !historical && isWritableSourceFile(filename);
  const busy = commit.isPending || reloading;
  const params = { project, package: pkg };

  function cancel() {
    commit.reset();
    setDraft(null);
    setComment("");
    setReloadError("");
  }

  async function reload() {
    setReloadError("");
    setReloading(true);
    try {
      const latestRev = await reloadSourceHead(project, pkg);
      if (latestRev > 0 && canRead) {
        const latest = await queryClient.ensureQueryData(
          filesOptions(project, pkg, String(latestRev)),
        );
        if (
          previewable(latest.files.find((entry) => entry.name === filename))
        ) {
          await queryClient.ensureQueryData(
            fileContentOptions(project, pkg, filename, latestRev),
          );
        }
      }
      cancel();
    } catch (error) {
      setReloadError(problemMessage(error));
    } finally {
      setReloading(false);
    }
  }

  function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!draft || !writable || busy || stale) return;
    commit.mutate(
      {
        base_rev: draft.rev,
        comment: comment.trim(),
        delete: [],
        uploads: [
          {
            name: filename,
            content: encodeText(editor.current!.read(), draft.separator),
          },
        ],
      },
      {
        onSuccess: () => {
          setDraft(null);
          setComment("");
        },
      },
    );
  }

  return (
    <div className="core-page source-page">
      <header className="core-header">
        <h2 className="source-filename">{filename}</h2>
        <div className="core-toolbar">
          <Link
            className="body-link source-back"
            to={overview}
            params={params}
            search={{ rev: historical ? selectedRev : undefined }}
          >
            <ArrowLeft aria-hidden="true" />
            Back to package
          </Link>
          {canRead && file && fileRev != null && (
            <a
              className={buttonVariants({ variant: "outline" })}
              data-slot="button"
              href={sourceDownloadHref(project, pkg, filename, fileRev)}
              download={filename}
            >
              <Download aria-hidden="true" />
              Download
            </a>
          )}
          {writable && !draft && separator && typeof text === "string" && (
            <Button
              type="button"
              onClick={() => {
                commit.reset();
                setDraft({ rev: head, text, separator });
              }}
            >
              <Pencil aria-hidden="true" />
              Edit
            </Button>
          )}
        </div>
      </header>
      {commit.error && (
        <div
          className={`source-alert ${stale ? "source-warning" : "core-error"}`}
          role="alert"
        >
          <p>{problemMessage(commit.error)}</p>
          {stale && writable && (
            <Button
              type="button"
              variant="outline"
              disabled={busy}
              onClick={() => void reload()}
            >
              <RotateCcw aria-hidden="true" />
              Reload latest
            </Button>
          )}
        </div>
      )}
      {reloadError && (
        <p className="core-error" role="alert">
          {reloadError}
        </p>
      )}
      {!canRead ? (
        <p className="core-muted">
          Access to this package’s source is restricted.
        </p>
      ) : rev === 0 ? (
        <p className="core-muted">
          {historical
            ? "Select a numbered revision to open this file."
            : "This package has no committed files."}
        </p>
      ) : listing.isError && !listing.data ? (
        <p className="core-error" role="alert">
          {problemMessage(listing.error)}
        </p>
      ) : listing.isPending ? (
        <p className="core-muted" role="status">
          Loading file information…
        </p>
      ) : !file ? (
        <p className="core-muted">This file is not in revision {rev}.</p>
      ) : (
        <div className="core-panel core-editor source-preview">
          <p role="status">
            <Badge variant="secondary">
              {commit.isSuccess ? (
                "Changes saved"
              ) : draft && writable ? (
                `Editing revision ${draft.rev}`
              ) : layer && fileRev != null ? (
                <>
                  Read-only: <code>{fileRev}</code>
                </>
              ) : historical ? (
                `Historical revision ${rev} (read-only)`
              ) : (
                "Read-only"
              )}
            </Badge>
          </p>
          {separator === null && !layer && (
            <p className="core-muted">
              This file has mixed line endings. Download it to edit without
              changing untouched lines.
            </p>
          )}
          {typeof text === "string" ? (
            <CodeEditor
              key={draft ? "draft" : "viewer"}
              ref={editor}
              label={filename}
              language={sourceFileLanguage(filename)}
              initialContent={text}
              editable={draft !== null && writable && !busy}
            />
          ) : !canPreview || source.data === null ? (
            <p className="core-muted">
              This file cannot be opened in the editor. Download it to view its
              contents.
            </p>
          ) : source.isError ? (
            <p className="core-error" role="alert">
              {problemMessage(source.error)}
            </p>
          ) : (
            <p className="core-muted" role="status">
              Loading file contents…
            </p>
          )}
        </div>
      )}
      {draft && (
        <form method="post" className="core-panel source-form" onSubmit={save}>
          {writable && (
            <CommitMessageField
              disabled={busy}
              value={comment}
              onChange={setComment}
            />
          )}
          <div className="core-toolbar">
            {writable && (
              <Button type="submit" disabled={busy || stale}>
                {commit.isPending ? "Saving…" : "Save"}
              </Button>
            )}
            <Button
              type="button"
              variant="outline"
              disabled={busy}
              onClick={cancel}
            >
              Cancel
            </Button>
          </div>
        </form>
      )}
    </div>
  );
}

export function SourceFilePage() {
  const { project, package: pkg, filename } = useParams({ strict: false });
  const rev = useSearch({
    strict: false,
    select: (search) => search.rev?.toString(),
  });
  if (!project || !pkg || !filename) throw new Error("Missing source file");
  const { data } = useSuspenseQuery(packageOptions(project, pkg));
  const { data: yocto } = useQuery(yoctoRoleOptions(project));
  const role = yocto?.role;
  const session = useSession();
  const expired = useSessionExpired();
  return (
    <FileViewer
      key={JSON.stringify([project, pkg, filename, rev])}
      project={project}
      pkg={pkg}
      filename={filename}
      selectedRev={rev}
      head={data.current?.rev ?? 0}
      layer={role === "layer"}
      canRead={data.permissions.source_access}
      canEdit={Boolean(
        session.data?.user &&
        !expired &&
        !isLayerProject(role) &&
        data.permissions.edit_sources,
      )}
    />
  );
}
