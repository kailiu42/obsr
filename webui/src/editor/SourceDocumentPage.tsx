import { useQuery, useSuspenseQuery } from "@tanstack/react-query";
import { Link, useParams, useSearch } from "@tanstack/react-router";
import { useEffect, useId, useRef, useState } from "react";
import { ProblemError } from "../api/problem";
import {
  documentOptions,
  type SourceDocument,
  useSaveDocument,
} from "../api/queries/meta";
import { packageOptions } from "../api/queries/packages";
import { projectOptions } from "../api/queries/projects";
import { yoctoRoleOptions } from "../api/queries/yocto";
import { Button } from "../components/ui/button";
import { Textarea } from "../components/ui/textarea";
import { isLayerProject } from "../pages/project/isLayerProject";
import { SccPolicySettings } from "../pages/project/SccPolicySettings";
import { isKirkstone, kirkstoneAdvisory } from "../pages/project/yoctoRelease";
import { YoctoSettings } from "../pages/project/YoctoSettings";
import { PackageScmsync } from "../scmsync/PackageScmsync";
import { ScmsyncSettings } from "../scmsync/ScmsyncSettings";
import { CodeEditor, type EditorHandle } from "./CodeEditor";
import { projectConfig, xmlSource, yamlSource } from "./languages";

type Props = {
  project: string;
  pkg?: string;
  kind: "meta" | "prjconf" | "yocto";
  canEdit: boolean;
  showProjectFlags?: boolean;
  rev?: string;
};

function SourceDocumentPage({
  project,
  pkg,
  kind,
  canEdit,
  showProjectFlags,
  rev,
}: Props) {
  const source = useSuspenseQuery(documentOptions(project, pkg, kind, rev));
  const save = useSaveDocument(project, pkg, kind);
  const labelId = useId();
  const commentId = useId();
  const commentField = useRef<HTMLTextAreaElement>(null);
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
  const yocto = kind === "yocto";
  const label = yocto
    ? "Yocto configuration"
    : kind === "prjconf"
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
      <div className="core-header">
        <h2 id={labelId} className="tw:m-0 tw:text-lg tw:font-semibold">
          {label}
        </h2>
        {yocto && (
          <div className="core-toolbar">
            {rev !== undefined && (
              <Link
                className="body-link"
                to="/projects/$project/yocto"
                params={{ project }}
              >
                Current configuration
              </Link>
            )}
            <Link
              className="body-link"
              to="/projects/$project/yocto/revisions"
              params={{ project }}
            >
              Revision history
            </Link>
          </div>
        )}
      </div>
      {showProjectFlags && (
        <div className="tw:grid tw:justify-items-start tw:gap-1">
          <p className="tw:m-0">
            <Link
              className="body-link"
              to="/repositories/$project"
              params={{ project }}
              hash="flags"
            >
              Project Flags
            </Link>
          </p>
          <p className="core-muted tw:m-0">
            Manage Build, Publish, Use for build, and Debuginfo rules.
          </p>
        </div>
      )}
      {yocto &&
        (rev !== undefined ? (
          <p className="core-muted tw:m-0">Revision {rev}</p>
        ) : source.data.etag === '"0"' && !editing ? (
          <p className="core-muted tw:m-0">
            This project has no saved <code>_yocto</code> configuration.
          </p>
        ) : null)}
      {yocto && isKirkstone(source.data.content) && (
        <p className="core-panel browse-note browse-note-warning">
          {kirkstoneAdvisory}
        </p>
      )}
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
      <form
        aria-labelledby={labelId}
        method="post"
        className="tw:min-w-0 tw:rounded-lg tw:border tw:border-border tw:bg-card"
        onSubmit={(event) => {
          event.preventDefault();
          if (!base || !editor.current || !canEdit || busy || conflict) return;
          const comment = commentField.current?.value;
          save.mutate(
            {
              content: editor.current.read(),
              etag: base.etag,
              comment: comment?.trim() ? comment : undefined,
            },
            { onSuccess: () => setBase(null) },
          );
        }}
      >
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
                  <Button type="submit" disabled={busy || conflict}>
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
                onClick={(event) => {
                  // Entering edit mode adds a submit button during the click.
                  // It must not also save the unedited document.
                  event.preventDefault();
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
          language={
            yocto ? yamlSource : kind === "meta" ? xmlSource : projectConfig
          }
          initialContent={(base ?? source.data).content}
          editable={canEdit && editing && !busy}
          validationError={validationError}
          documentTheme
        />
        {yocto && editing && canEdit && (
          <div className="tw:grid tw:gap-2 tw:border-t tw:border-border tw:p-3">
            <label htmlFor={commentId}>Commit comment (optional)</label>
            <Textarea
              ref={commentField}
              id={commentId}
              name="comment"
              rows={2}
              disabled={busy}
            />
          </div>
        )}
      </form>
    </section>
  );
}

export function ProjectConfigPage() {
  const { project } = useParams({ from: "/projects/$project/prjconf" });
  const { data } = useSuspenseQuery(projectOptions(project));
  const { data: role } = useQuery(yoctoRoleOptions(project));
  return (
    <SourceDocumentPage
      key={project}
      project={project}
      kind="prjconf"
      showProjectFlags={!isLayerProject(role?.role)}
      canEdit={data.permissions.edit_prjconf && !isLayerProject(role?.role)}
    />
  );
}

export function ProjectMetaPage() {
  const { project } = useParams({ from: "/projects/$project/meta" });
  const { data } = useSuspenseQuery(projectOptions(project));
  const { data: role } = useQuery(yoctoRoleOptions(project));
  return (
    <div className="tw:grid tw:min-w-0 tw:gap-6" key={project}>
      <SourceDocumentPage
        project={project}
        kind="meta"
        canEdit={data.permissions.edit_meta}
      />
      <YoctoSettings project={project} canEdit={data.permissions.edit_meta} />
      <SccPolicySettings
        project={project}
        canEdit={data.permissions.edit_meta}
        repositories={data.repositories}
      />
      <ScmsyncSettings project={project} layer={isLayerProject(role?.role)} />
    </div>
  );
}

export function PackageMetaPage() {
  const { project, package: pkg } = useParams({
    from: "/projects/$project/packages/$package/meta",
  });
  const { data } = useSuspenseQuery(packageOptions(project, pkg));
  return (
    <div
      className="tw:grid tw:min-w-0 tw:gap-6"
      key={JSON.stringify([project, pkg])}
    >
      <SourceDocumentPage
        project={project}
        pkg={pkg}
        kind="meta"
        canEdit={data.permissions.edit_meta}
      />
      <PackageScmsync project={project} pkg={pkg} view="meta" />
    </div>
  );
}

export function YoctoConfigPage() {
  const { project } = useParams({ from: "/projects/$project/yocto" });
  const { rev: revision } = useSearch({ from: "/projects/$project/yocto" });
  const rev = revision?.toString();
  const { data } = useSuspenseQuery(projectOptions(project));
  const { data: role } = useSuspenseQuery(yoctoRoleOptions(project));
  return (
    <SourceDocumentPage
      key={JSON.stringify([project, rev])}
      project={project}
      kind="yocto"
      rev={rev}
      canEdit={
        rev === undefined &&
        role.role === "composition" &&
        data.permissions.edit_meta
      }
    />
  );
}
