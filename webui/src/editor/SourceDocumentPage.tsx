import { useSuspenseQuery } from "@tanstack/react-query";
import { useParams } from "@tanstack/react-router";
import { useEffect, useRef, useState } from "react";
import { ProblemError } from "../api/problem";
import {
  documentOptions,
  type SourceDocument,
  useSaveDocument,
} from "../api/queries/meta";
import { packageOptions } from "../api/queries/packages";
import { projectOptions } from "../api/queries/projects";
import { Button } from "../components/ui/button";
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
  const editButton = useRef<HTMLButtonElement>(null);
  const status = useRef<HTMLSpanElement>(null);
  const wasEditing = useRef(false);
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
  const editing = base !== null;

  useEffect(() => {
    if (!editing && wasEditing.current)
      (editButton.current ?? status.current)?.focus();
    wasEditing.current = editing;
  }, [editing]);

  function cancel() {
    save.reset();
    setBase(null);
  }

  async function reload() {
    const result = await source.refetch();
    if (result.isSuccess) cancel();
  }

  return (
    <section className="tw:grid tw:min-w-0 tw:gap-4 tw:text-foreground">
      <h2 className="tw:m-0 tw:text-lg tw:font-semibold">{label}</h2>
      {conflict ? (
        <div className="tw:space-y-3 tw:rounded-lg tw:border tw:border-border tw:bg-muted tw:p-4 tw:text-sm">
          <div role="alert">
            <p className="tw:m-0">
              Save conflict: someone changed this document. Reloading will
              discard your edits. Copy any changes you want to keep first.
            </p>
            {source.isRefetchError && (
              <p className="tw:mt-2 tw:mb-0">
                Could not load the latest version. Your edits are still here.
              </p>
            )}
          </div>
          <Button
            type="button"
            variant="outline"
            disabled={busy}
            onClick={reload}
          >
            {source.isFetching ? "Reloading…" : "Reload latest"}
          </Button>
        </div>
      ) : save.error ? (
        <div
          className="tw:rounded-lg tw:border tw:border-destructive/35 tw:bg-destructive/5 tw:p-4 tw:text-sm"
          role="alert"
        >
          {validationError ?? `Could not save changes: ${save.error.message}`}
        </div>
      ) : null}
      <div className="tw:min-w-0 tw:rounded-lg tw:border tw:border-border tw:bg-card">
        <div className="tw:flex tw:min-h-14 tw:flex-wrap tw:items-center tw:justify-between tw:gap-2 tw:px-3 tw:py-2">
          <span
            className="tw:text-sm tw:text-muted-foreground tw:focus-visible:outline-2 tw:focus-visible:outline-offset-2 tw:focus-visible:outline-focus"
            role="status"
            ref={status}
            tabIndex={-1}
          >
            {save.isPending
              ? "Saving changes…"
              : save.isSuccess
                ? "Changes saved"
                : editing && canEdit
                  ? "Editing"
                  : "Read-only"}
          </span>
          <div className="tw:flex tw:flex-wrap tw:gap-2">
            {base ? (
              <>
                {canEdit && (
                  <Button
                    type="button"
                    disabled={busy || conflict}
                    onClick={() =>
                      save.mutate(
                        { content: editor.current!.read(), etag: base.etag },
                        { onSuccess: () => setBase(null) },
                      )
                    }
                  >
                    {save.isPending ? "Saving…" : "Save"}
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
              </>
            ) : canEdit ? (
              <Button
                type="button"
                ref={editButton}
                onClick={() => {
                  save.reset();
                  setBase(source.data);
                }}
              >
                Edit
              </Button>
            ) : null}
          </div>
        </div>
        <CodeEditor
          key={editing ? "draft" : "viewer"}
          ref={editor}
          label={label}
          language={kind === "meta" ? xmlSource : projectConfig}
          initialContent={(base ?? source.data).content}
          editable={canEdit && editing && !busy}
          validationError={validationError}
          documentTheme
        />
      </div>
    </section>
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
