import { useQuery, useSuspenseQuery } from "@tanstack/react-query";
import { Link, useParams, useSearch } from "@tanstack/react-router";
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
import { useSession, useSessionExpired } from "../auth";
import { CommitMessageField } from "../pages/package/CommitMessageField";
import { CodeEditor, type EditorHandle } from "./CodeEditor";

const overview = "/package/show/$project/$package";
const previewLimit = 2 * 1024 * 1024;

function previewable(file: Schema["SourceFile"] | undefined) {
  return !!file && file.size <= previewLimit && isWritableSourceFile(file.name);
}

function decodeText(bytes: ArrayBuffer) {
  if (bytes.byteLength > previewLimit) return null;
  try {
    const text = new TextDecoder("utf-8", {
      fatal: true,
      ignoreBOM: true,
    }).decode(bytes);
    if (text.includes("\0")) return null;
    // CodeMirror normalizes line breaks to LF. Only a uniform separator
    // can be restored without rewriting untouched lines.
    const separator = text.match(/\r\n?|\n/)?.[0] ?? "\n";
    const mixed =
      separator === "\r\n"
        ? /\r(?!\n)|(?<!\r)\n/.test(text)
        : text.includes(separator === "\n" ? "\r" : "\n");
    return { text, separator: mixed ? null : separator };
  } catch {
    return null;
  }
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
  canRead: boolean;
  canEdit: boolean;
};

function FileViewer({
  project,
  pkg,
  filename,
  selectedRev,
  head,
  canRead,
  canEdit,
}: Props) {
  const historical = selectedRev !== undefined;
  const requestedRev = historical ? numberedRevision(selectedRev) : head;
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
    enabled: canRead && rev > 0,
  });
  const listingError = listing.error;
  useEffect(() => {
    invalidatePermissions(listingError, project, pkg);
  }, [listingError, project, pkg]);
  const file = listing.data?.files.find((entry) => entry.name === filename);
  const canPreview = canRead && previewable(file);
  const source = useQuery({
    ...fileContentOptions(project, pkg, filename, rev),
    enabled: canPreview,
    select: decodeText,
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
    <>
      <h2 className="text-break">{filename}</h2>
      {commit.error && (
        <div
          className={`alert alert-${stale ? "warning" : "danger"}`}
          role="alert"
        >
          <p className={stale && writable ? undefined : "mb-0"}>
            {problemMessage(commit.error)}
          </p>
          {stale && writable && (
            <button
              type="button"
              className="btn btn-secondary"
              disabled={busy}
              onClick={() => void reload()}
            >
              Reload latest
            </button>
          )}
        </div>
      )}
      {reloadError && (
        <p className="alert alert-danger" role="alert">
          {reloadError}
        </p>
      )}
      <div className="page-actions mb-3">
        <Link
          to={overview}
          params={params}
          search={{ rev: historical ? selectedRev : undefined }}
        >
          Back to package
        </Link>
        {canRead && file && (
          <a
            className="btn btn-outline-secondary"
            href={sourceDownloadHref(project, pkg, filename, rev)}
            download={filename}
          >
            Download
          </a>
        )}
        {writable && !draft && separator && typeof text === "string" && (
          <button
            className="btn btn-primary"
            type="button"
            onClick={() => {
              commit.reset();
              setDraft({ rev, text, separator });
            }}
          >
            Edit
          </button>
        )}
      </div>
      {!canRead ? (
        <p>Access to this package’s source is restricted.</p>
      ) : rev <= 0 ? (
        <p>
          {historical
            ? "Select a numbered revision to open this file."
            : "This package has no committed files."}
        </p>
      ) : listing.isError && !listing.data ? (
        <p role="alert">{problemMessage(listing.error)}</p>
      ) : listing.isPending ? (
        <p>Loading file information…</p>
      ) : !file ? (
        <p>This file is not in revision {rev}.</p>
      ) : (
        <>
          <p role="status">
            {commit.isSuccess
              ? "Changes saved"
              : draft && writable
                ? `Editing revision ${draft.rev}`
                : historical
                  ? `Historical revision ${rev} (read-only)`
                  : "Read-only"}
          </p>
          {separator === null && (
            <p>
              This file has mixed line endings. Download it to edit without
              changing untouched lines.
            </p>
          )}
          {typeof text === "string" ? (
            <CodeEditor
              key={draft ? "draft" : "viewer"}
              ref={editor}
              label={filename}
              language={
                /^(?:_link|_service|_multibuild)$|\.xml$/iu.test(filename)
                  ? "xml"
                  : "text"
              }
              initialContent={text}
              editable={draft !== null && writable && !busy}
            />
          ) : !canPreview || source.data === null ? (
            <p>
              This file cannot be opened in the editor. Download it to view its
              contents.
            </p>
          ) : source.isError ? (
            <p role="alert">{problemMessage(source.error)}</p>
          ) : (
            <p>Loading file contents…</p>
          )}
        </>
      )}
      {draft && (
        <form method="post" className="mt-3" onSubmit={save}>
          {writable && (
            <div className="mb-3">
              <CommitMessageField
                disabled={busy}
                value={comment}
                onChange={setComment}
              />
            </div>
          )}
          <div className="page-actions">
            {writable && (
              <button
                type="submit"
                className="btn btn-primary"
                disabled={busy || stale}
              >
                {commit.isPending ? "Saving…" : "Save"}
              </button>
            )}
            <button
              type="button"
              className="btn btn-outline-secondary"
              disabled={busy}
              onClick={cancel}
            >
              Cancel
            </button>
          </div>
        </form>
      )}
    </>
  );
}

export function SourceFilePage() {
  const { project, package: pkg, filename } = useParams({ strict: false });
  const { rev } = useSearch({ strict: false });
  if (!project || !pkg || !filename) throw new Error("Missing source file");
  const { data } = useSuspenseQuery(packageOptions(project, pkg));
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
      canRead={data.permissions.source_access}
      canEdit={Boolean(
        session.data?.user && !expired && data.permissions.edit_sources,
      )}
    />
  );
}
