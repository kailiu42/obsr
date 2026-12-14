import { useQuery } from "@tanstack/react-query";
import { Link, useNavigate, useSearch } from "@tanstack/react-router";
import { useState } from "react";
import { problemMessage } from "../../api/problemMessage";
import { useCreateProject } from "../../api/queries/create";
import { projectOptions } from "../../api/queries/projects";
import { useSession } from "../../auth";
import { PageHeading } from "../PageHeading";
import { CreationMetadataFields } from "../package/NewPackagePage";
import {
  type RepositoryDraft,
  RepositoriesEditor,
  repositoryInputs,
} from "./RepositoriesEditor";

const projectSegment = String.raw`[A-Za-z0-9+\-][A-Za-z0-9_.+\-]*`;
const projectSuffix = `${projectSegment}(?::${projectSegment})*`;

export function NewProjectPage() {
  const { namespace } = useSearch({ from: "/project/new" });
  return <ProjectCreation key={namespace ?? ""} namespace={namespace} />;
}

function ProjectCreation({ namespace }: { namespace?: string }) {
  const session = useSession();
  const user = session.data?.user;
  const parent = useQuery({
    ...projectOptions(namespace ?? ""),
    enabled: Boolean(user && namespace),
  });
  const create = useCreateProject(namespace);
  const busy = create.isPending || create.isSuccess;
  const navigate = useNavigate();
  const [repositories, setRepositories] = useState<RepositoryDraft[]>([]);
  const heading = namespace ? "Create Subproject" : "Create Project";
  const prefix = namespace ? `${namespace}:` : "";
  const canCreate =
    user && (!namespace || parent.data?.permissions.create_subproject);
  const namePattern = namespace
    ? prefix.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + projectSuffix
    : `(?!0$)${projectSuffix}`;

  return (
    <>
      <PageHeading title={heading} />
      {create.error && (
        <div className="alert alert-danger" role="alert">
          {problemMessage(create.error)}
        </div>
      )}
      {session.isPending || (user && namespace && parent.isPending) ? (
        <p role="status">Checking permissions…</p>
      ) : !user ? (
        <p>Sign in to create a project.</p>
      ) : !canCreate ? (
        <p>You don’t have permission to create a subproject here.</p>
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
                repositories: repositoryInputs(repositories),
              },
              {
                onSuccess: ({ name }) =>
                  void navigate({
                    to: "/project/show/$project",
                    params: { project: name },
                  }),
              },
            );
          }}
        >
          <fieldset disabled={busy}>
            <legend className="visually-hidden">Project details</legend>
            <div className="mb-3">
              <label className="form-label" htmlFor="new-project-name">
                Project name
              </label>
              <input
                className="form-control"
                id="new-project-name"
                name="name"
                defaultValue={prefix || user.home_project || ""}
                required
                maxLength={200}
                pattern={namePattern}
                spellCheck={false}
                aria-describedby="project-name-help"
              />
              <div className="form-text" id="project-name-help">
                {namespace
                  ? `Required. Enter a name after ${prefix}`
                  : "Required. Separate namespaces with colons, for example home:alice."}
              </div>
            </div>
            <CreationMetadataFields />
            <fieldset className="mb-3">
              <legend className="h5">Repositories</legend>
              <p>Optional. Add repositories to configure build targets.</p>
              <RepositoriesEditor
                repositories={repositories}
                onChange={setRepositories}
              />
            </fieldset>
            <div className="page-actions">
              <button type="submit" className="btn btn-primary">
                {busy ? "Creating…" : heading}
              </button>
              {namespace ? (
                <Link
                  className="btn btn-outline-secondary"
                  to="/project/show/$project"
                  params={{ project: namespace }}
                >
                  Cancel
                </Link>
              ) : (
                <Link className="btn btn-outline-secondary" to="/project">
                  Cancel
                </Link>
              )}
            </div>
          </fieldset>
        </form>
      )}
    </>
  );
}
