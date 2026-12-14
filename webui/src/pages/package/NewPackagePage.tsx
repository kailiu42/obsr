import { useSuspenseQuery } from "@tanstack/react-query";
import { Link, useNavigate, useParams } from "@tanstack/react-router";
import { useId } from "react";
import { problemMessage } from "../../api/problemMessage";
import { useCreatePackage } from "../../api/queries/create";
import { projectOptions } from "../../api/queries/projects";
import { useSession } from "../../auth";

// The server also allows the reserved OBS metadata package names.
const packageLabel = String.raw`[A-Za-z0-9][A-Za-z0-9_.+\-]*`;
const packageNamePattern = `(?!0$)(?:${packageLabel}|_project|_pattern|_(?:product|patchinfo)(?::${packageLabel})?)`;

export function CreationMetadataFields() {
  const id = useId();
  return (
    <>
      <div className="mb-3">
        <label className="form-label" htmlFor={`${id}-title`}>
          Title
        </label>
        <input className="form-control" id={`${id}-title`} name="title" />
      </div>
      <div className="mb-3">
        <label className="form-label" htmlFor={`${id}-description`}>
          Description
        </label>
        <textarea
          className="form-control"
          id={`${id}-description`}
          name="description"
          rows={3}
        />
      </div>
    </>
  );
}

export function NewPackagePage() {
  const { project } = useParams({ from: "/package/new/$project" });
  return <PackageCreation key={project} project={project} />;
}

function PackageCreation({ project }: { project: string }) {
  const { data } = useSuspenseQuery(projectOptions(project));
  const session = useSession();
  const create = useCreatePackage(project);
  const busy = create.isPending || create.isSuccess;
  const navigate = useNavigate();

  return (
    <>
      <h2>Create Package</h2>
      {create.error && (
        <div className="alert alert-danger" role="alert">
          {problemMessage(create.error)}
        </div>
      )}
      {session.isPending ? (
        <p role="status">Checking permissions…</p>
      ) : !session.data?.user || !data.permissions.create_package ? (
        <p>You don’t have permission to create a package in this project.</p>
      ) : (
        <form
          method="post"
          onSubmit={(event) => {
            event.preventDefault();
            if (busy) return;
            const fields = new FormData(event.currentTarget);
            create.mutate(
              {
                name: String(fields.get("name")),
                title: String(fields.get("title")),
                description: String(fields.get("description")),
              },
              {
                onSuccess: ({ name }) =>
                  void navigate({
                    to: "/package/show/$project/$package",
                    params: { project, package: name },
                  }),
              },
            );
          }}
        >
          <fieldset disabled={busy}>
            <legend className="visually-hidden">Package details</legend>
            <div className="mb-3">
              <label className="form-label" htmlFor="new-package-name">
                Package name
              </label>
              <input
                className="form-control"
                id="new-package-name"
                name="name"
                required
                maxLength={200}
                pattern={packageNamePattern}
                spellCheck={false}
                aria-describedby="package-name-help"
              />
              <div className="form-text" id="package-name-help">
                Required. Use a package name without spaces or slashes.
              </div>
            </div>
            <CreationMetadataFields />
            <div className="page-actions">
              <button type="submit" className="btn btn-primary">
                {busy ? "Creating…" : "Create Package"}
              </button>
              <Link
                className="btn btn-outline-secondary"
                to="/project/show/$project"
                params={{ project }}
              >
                Cancel
              </Link>
            </div>
          </fieldset>
        </form>
      )}
    </>
  );
}
