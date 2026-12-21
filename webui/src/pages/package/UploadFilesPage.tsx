import { useSuspenseQuery } from "@tanstack/react-query";
import { Link, useNavigate, useParams } from "@tanstack/react-router";
import { ArrowLeft, RotateCcw, Upload } from "lucide-react";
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
import { Button, buttonVariants } from "../../components/ui/button";
import { Input } from "../../components/ui/input";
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
    <div className="core-page source-page">
      <header className="core-header">
        <h2>Add Files</h2>
        {!canEdit && (
          <Link
            className="body-link source-back"
            to={overview}
            params={params}
            search={{}}
          >
            <ArrowLeft aria-hidden="true" />
            Back to package
          </Link>
        )}
      </header>
      {!canEdit && (
        <p className="core-muted">
          You do not have permission to change this package’s sources.
        </p>
      )}
      {commit.error && (
        <div
          className={`source-alert ${stale ? "source-warning" : "core-error"}`}
          role="alert"
        >
          <p>{problemMessage(commit.error)}</p>
          {stale && canEdit && (
            <>
              <p>
                Reload to retry against the latest revision. Your files and
                commit message will be kept.
              </p>
              <Button
                type="button"
                variant="outline"
                disabled={busy}
                onClick={() => void reload()}
              >
                <RotateCcw aria-hidden="true" />
                Reload latest
              </Button>
            </>
          )}
        </div>
      )}
      {reloadError && (
        <p className="core-error" role="alert">
          {reloadError}
        </p>
      )}
      <form
        className="core-panel source-form"
        method="post"
        hidden={!canEdit}
        onSubmit={submit}
      >
        <fieldset className="source-fields" disabled={busy || !canEdit}>
          <legend className="tw:sr-only">Source file changes</legend>
          <div className="source-field">
            <label htmlFor={`${id}-files`}>Files</label>
            <Input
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
          <div className="source-field">
            <label htmlFor={`${id}-filename`}>Filename</label>
            <Input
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
            <p id={`${id}-filename-hint`} className="core-muted">
              To create an empty file, enter its filename without selecting
              files.
            </p>
          </div>
          <CommitMessageField value={comment} onChange={setComment} />
          {formError && (
            <p className="core-error" role="alert">
              {formError}
            </p>
          )}
          <div className="core-toolbar">
            <Button type="submit" disabled={stale}>
              <Upload aria-hidden="true" />
              Commit files
            </Button>
            {busy ? (
              <Button type="button" variant="outline" disabled>
                Cancel
              </Button>
            ) : (
              <Link
                className={buttonVariants({ variant: "outline" })}
                data-slot="button"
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
        <div className="core-panel source-progress">
          <progress aria-label="Files uploaded" value={uploaded} max={total} />
          <p className="core-muted" role="status">
            {uploaded < total
              ? `Uploaded ${uploaded} of ${total} files`
              : "Committing files…"}
          </p>
        </div>
      )}
    </div>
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
