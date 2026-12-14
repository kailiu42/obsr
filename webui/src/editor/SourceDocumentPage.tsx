import { useSuspenseQuery } from "@tanstack/react-query";
import { useParams } from "@tanstack/react-router";
import { useRef, useState } from "react";
import { ProblemError } from "../api/problem";
import {
  documentOptions,
  type SourceDocument,
  useSaveDocument,
} from "../api/queries/meta";
import { packageOptions } from "../api/queries/packages";
import { projectOptions } from "../api/queries/projects";
import { CodeEditor, type EditorHandle } from "./CodeEditor";
import { projectConfig, xmlSource } from "./languages";

type Props = {
  project: string;
  pkg?: string;
  kind: "meta" | "prjconf";
  canEdit: boolean;
};

function SourceDocumentPage({ project, pkg, kind, canEdit }: Props) {
  const source = useSuspenseQuery(documentOptions(project, pkg, kind));
  const save = useSaveDocument(project, pkg, kind);
  const editor = useRef<EditorHandle>(null);
  // Keep the content and ETag together: a background refresh must not change
  // which version this draft is editing.
  const [base, setBase] = useState<SourceDocument | null>(null);
  const conflict =
    save.error instanceof ProblemError && save.error.status === 412;
  const validationError =
    save.error instanceof ProblemError && save.error.status === 400
      ? (save.error.detail ?? save.error.message)
      : undefined;
  const busy = save.isPending || (conflict && source.isFetching);
  const label =
    kind === "prjconf"
      ? "Project configuration"
      : pkg
        ? "Package metadata"
        : "Project metadata";

  function cancel() {
    save.reset();
    setBase(null);
  }

  async function reload() {
    const result = await source.refetch();
    if (result.isSuccess) cancel();
  }

  return (
    <>
      {conflict ? (
        <div className="alert alert-warning" role="alert">
          <p>
            Save conflict: someone changed this document. Reloading will discard
            your edits. Copy any changes you want to keep first.
          </p>
          {source.isRefetchError && (
            <p>Could not load the latest version. Your edits are still here.</p>
          )}
          <button
            type="button"
            className="btn btn-secondary"
            disabled={busy}
            onClick={reload}
          >
            Reload latest
          </button>
        </div>
      ) : save.error ? (
        <div className="alert alert-danger" role="alert">
          {validationError ?? `Could not save changes: ${save.error.message}`}
        </div>
      ) : null}
      <div className="page-actions mb-3">
        <span className="me-auto" role="status">
          {save.isSuccess
            ? "Changes saved"
            : base && canEdit
              ? "Editing"
              : "Read-only"}
        </span>
        {base ? (
          <>
            {canEdit && (
              <button
                type="button"
                className="btn btn-primary"
                disabled={busy || conflict}
                onClick={() =>
                  save.mutate(
                    { content: editor.current!.read(), etag: base.etag },
                    { onSuccess: () => setBase(null) },
                  )
                }
              >
                {save.isPending ? "Saving…" : "Save"}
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
          </>
        ) : (
          canEdit && (
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => {
                save.reset();
                setBase(source.data);
              }}
            >
              Edit
            </button>
          )
        )}
      </div>
      <CodeEditor
        key={base ? "draft" : "viewer"}
        ref={editor}
        label={label}
        language={kind === "meta" ? xmlSource : projectConfig}
        initialContent={(base ?? source.data).content}
        editable={canEdit && base !== null && !busy}
        validationError={validationError}
      />
    </>
  );
}

export function ProjectConfigPage() {
  const { project } = useParams({ from: "/projects/$project/prjconf" });
  const { data } = useSuspenseQuery(projectOptions(project));
  return (
    <SourceDocumentPage
      key={project}
      project={project}
      kind="prjconf"
      canEdit={data.permissions.edit_prjconf}
    />
  );
}

export function ProjectMetaPage() {
  const { project } = useParams({ from: "/projects/$project/meta" });
  const { data } = useSuspenseQuery(projectOptions(project));
  return (
    <SourceDocumentPage
      key={project}
      project={project}
      kind="meta"
      canEdit={data.permissions.edit_meta}
    />
  );
}

export function PackageMetaPage() {
  const { project, package: pkg } = useParams({
    from: "/projects/$project/packages/$package/meta",
  });
  const { data } = useSuspenseQuery(packageOptions(project, pkg));
  return (
    <SourceDocumentPage
      key={`${project}/${pkg}`}
      project={project}
      pkg={pkg}
      kind="meta"
      canEdit={data.permissions.edit_meta}
    />
  );
}
