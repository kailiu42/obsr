import { useSuspenseQuery } from "@tanstack/react-query";
import { Link, useNavigate, useParams } from "@tanstack/react-router";
import { type FormEvent, useId, useState } from "react";
import { problemMessage } from "../../api/problemMessage";
import { packageOptions } from "../../api/queries/packages";
import {
  isStaleSourceRevision,
  isWritableSourceFile,
  reloadSourceHead,
  useCommitSources,
} from "../../api/queries/sources";
import { useSession, useSessionExpired } from "../../auth";
import { CommitMessageField } from "./CommitMessageField";

const from = "/projects/$project/packages/$package/files/new";
const overview = "/package/show/$project/$package";
const changeLimit = 1_000;

function validFileName(name: string) {
  if (name.startsWith(".") || name.includes("/")) return false;
  for (let i = 0; i < name.length; i++) {
    if (name.charCodeAt(i) < 32) return false;
  }
  return true;
}

type Props = {
  params: { project: string; package: string };
  head: number;
  canEdit: boolean;
};

function UploadForm({ params, head, canEdit }: Props) {
  const { project, package: pkg } = params;
  const navigate = useNavigate();
  const commit = useCommitSources(project, pkg);
  const id = useId();
  const [baseRev, setBaseRev] = useState(head);
  const [files, setFiles] = useState<FileList | null>(null);
  const [filename, setFilename] = useState("");
  const [comment, setComment] = useState("");
  const [uploaded, setUploaded] = useState(0);
  const [total, setTotal] = useState(0);
  const [formError, setFormError] = useState("");
  const [reloadError, setReloadError] = useState("");
  const [reloading, setReloading] = useState(false);
  const stale = isStaleSourceRevision(commit.error);
  const busy = commit.isPending || commit.isSuccess || reloading;

  async function reload() {
    setReloadError("");
    setReloading(true);
    try {
      setBaseRev(await reloadSourceHead(project, pkg));
      commit.reset();
    } catch (error) {
      setReloadError(problemMessage(error));
    } finally {
      setReloading(false);
    }
  }

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!canEdit || busy || stale) return;
    const selected = Array.from(files ?? []);
    const emptyName = filename.trim() ? filename : "";
    if (selected.length && emptyName) {
      setFormError(
        "Choose files or enter a filename for an empty file, not both.",
      );
      return;
    }
    if (!selected.length && !emptyName) {
      setFormError(
        "Choose at least one file or enter a filename for an empty file.",
      );
      return;
    }
    if (selected.length > changeLimit) {
      setFormError(`Choose at most ${changeLimit.toLocaleString()} files.`);
      return;
    }
    const names = selected.length
      ? selected.map(({ name }) => name)
      : [emptyName];
    const seen = new Set<string>();
    for (const name of names) {
      if (!validFileName(name)) {
        setFormError(`“${name}” is not a valid filename.`);
        return;
      }
      if (!isWritableSourceFile(name)) {
        setFormError(`“${name}” is read-only.`);
        return;
      }
      if (seen.has(name)) {
        setFormError(`“${name}” was selected more than once.`);
        return;
      }
      seen.add(name);
    }
    setFormError("");
    setUploaded(0);
    setTotal(names.length);
    commit.mutate(
      {
        base_rev: baseRev,
        comment: comment.trim(),
        delete: [],
        uploads: selected.length
          ? selected.map((file) => ({ name: file.name, content: file }))
          : [{ name: emptyName, content: new ArrayBuffer(0) }],
        onProgress: setUploaded,
      },
      {
        onSuccess: () => navigate({ to: overview, params, search: {} }),
      },
    );
  }

  return (
    <>
      <h2>Add Files</h2>
      {!canEdit && (
        <p>You do not have permission to change this package’s sources.</p>
      )}
      {commit.error && (
        <div
          className={`alert alert-${stale ? "warning" : "danger"}`}
          role="alert"
        >
          <p className={stale && canEdit ? undefined : "mb-0"}>
            {problemMessage(commit.error)}
          </p>
          {stale && canEdit && (
            <>
              <p>
                Reload to retry against the latest revision. Your files and
                commit message will be kept.
              </p>
              <button
                type="button"
                className="btn btn-secondary"
                disabled={busy}
                onClick={() => void reload()}
              >
                Reload latest
              </button>
            </>
          )}
        </div>
      )}
      {reloadError && (
        <p className="alert alert-danger" role="alert">
          {reloadError}
        </p>
      )}
      <form method="post" hidden={!canEdit} onSubmit={submit}>
        <fieldset disabled={busy || !canEdit}>
          <legend className="visually-hidden">Source file changes</legend>
          <div className="mb-3">
            <label className="form-label" htmlFor={`${id}-files`}>
              Files
            </label>
            <input
              className="form-control"
              type="file"
              name="files"
              id={`${id}-files`}
              multiple
              onChange={(event) => {
                setFiles(event.currentTarget.files);
                setFormError("");
              }}
            />
          </div>
          <div className="mb-3">
            <label className="form-label" htmlFor={`${id}-filename`}>
              Filename
            </label>
            <input
              className="form-control"
              id={`${id}-filename`}
              name="filename"
              aria-describedby={`${id}-filename-hint`}
              autoCapitalize="none"
              autoCorrect="off"
              spellCheck={false}
              value={filename}
              onChange={(event) => {
                setFilename(event.currentTarget.value);
                setFormError("");
              }}
            />
            <div id={`${id}-filename-hint`} className="form-text">
              To create an empty file, enter its filename without selecting
              files.
            </div>
          </div>
          <div className="mb-3">
            <CommitMessageField value={comment} onChange={setComment} />
          </div>
          {formError && (
            <p className="alert alert-danger" role="alert">
              {formError}
            </p>
          )}
          <div className="page-actions">
            <button type="submit" className="btn btn-primary" disabled={stale}>
              Commit files
            </button>
            {busy ? (
              <button
                type="button"
                className="btn btn-outline-secondary"
                disabled
              >
                Cancel
              </button>
            ) : (
              <Link
                className="btn btn-outline-secondary"
                to={overview}
                params={params}
                search={{}}
              >
                Cancel
              </Link>
            )}
          </div>
        </fieldset>
      </form>
      {commit.isPending && (
        <div className="mt-3">
          <progress
            className="w-100"
            aria-label="Files uploaded"
            value={uploaded}
            max={total}
          />
          <p role="status">
            {uploaded < total
              ? `Uploaded ${uploaded} of ${total} files`
              : "Committing files…"}
          </p>
        </div>
      )}
      {!canEdit && (
        <Link to={overview} params={params} search={{}}>
          Back to package
        </Link>
      )}
    </>
  );
}

export function UploadFilesPage() {
  const params = useParams({ from });
  const { data } = useSuspenseQuery(
    packageOptions(params.project, params.package),
  );
  const session = useSession();
  const expired = useSessionExpired();
  return (
    <UploadForm
      key={JSON.stringify([params.project, params.package])}
      params={params}
      head={data.current?.rev ?? 0}
      canEdit={Boolean(
        session.data?.user &&
        !expired &&
        data.permissions.source_access &&
        data.permissions.edit_sources,
      )}
    />
  );
}
