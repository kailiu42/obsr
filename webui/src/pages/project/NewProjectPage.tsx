import { useQuery } from "@tanstack/react-query";
import { useLocation, useNavigate, useSearch } from "@tanstack/react-router";
import { useState } from "react";
import { problemMessage } from "../../api/problemMessage";
import { useCreateProject } from "../../api/queries/create";
import { projectOptions } from "../../api/queries/projects";
import { useSession } from "../../auth";
import { Input } from "../../components/ui/input";
import { CreationDialog, CreationMetadataFields } from "../CreationDialog";
import {
  type RepositoryDraft,
  RepositoriesEditor,
  repositoryDraftError,
  repositoryInputs,
} from "./RepositoriesEditor";

const projectSegment = String.raw`[A-Za-z0-9+\-][A-Za-z0-9_.+\-]*`;
const projectSuffix = `${projectSegment}(?::${projectSegment})*`;
const formId = "new-project";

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
  const all = useLocation({
    select: (location) => location.state.creationProjectListAll,
  });
  const [repositories, setRepositories] = useState<RepositoryDraft[]>([]);
  const [draftError, setDraftError] = useState<string>();
  const heading = namespace ? "Create Subproject" : "Create Project";
  const prefix = namespace ? `${namespace}:` : "";
  const canCreate =
    user && (!namespace || parent.data?.permissions.create_subproject);
  const namePattern = namespace
    ? prefix.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + projectSuffix
    : `(?!0$)${projectSuffix}`;

  return (
    <CreationDialog
      title={heading}
      description={
        namespace
          ? `Set up a project in the ${namespace} namespace.`
          : "Set up a project to hold packages and their build targets."
      }
      busy={busy}
      formId={canCreate ? formId : undefined}
      onDismiss={() =>
        void (namespace
          ? navigate({
              to: "/project/show/$project",
              params: { project: namespace },
              replace: true,
              state: { focusAfterCreation: "subproject" },
            })
          : navigate({
              to: "/project",
              search: { all },
              replace: true,
              state: { focusAfterCreation: "project" },
            }))
      }
    >
      {create.error && (
        <div className="core-error create-error" role="alert">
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
          id={formId}
          method="post"
          onSubmit={(event) => {
            event.preventDefault();
            if (busy) return;
            const error = repositoryDraftError(repositories);
            setDraftError(error);
            if (error) return;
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
          <fieldset className="create-fields" disabled={busy}>
            <legend className="tw:sr-only">Project details</legend>
            <div className="create-field">
              <label htmlFor="new-project-name">Project name</label>
              <Input
                id="new-project-name"
                name="name"
                defaultValue={prefix || user.home_project || ""}
                required
                maxLength={200}
                pattern={namePattern}
                spellCheck={false}
                aria-describedby="project-name-help"
              />
              <div className="core-muted" id="project-name-help">
                {namespace
                  ? `Required. Enter a name after ${prefix}`
                  : "Required. Separate namespaces with colons, for example home:alice."}
              </div>
            </div>
            <CreationMetadataFields formId={formId} />
            <fieldset className="create-repositories">
              <legend>Repositories</legend>
              <p>Optional. Add repositories to configure build targets.</p>
              <RepositoriesEditor
                repositories={repositories}
                onChange={(next) => {
                  setRepositories(next);
                  setDraftError(undefined);
                }}
              />
              {draftError && <p role="alert">{draftError}</p>}
            </fieldset>
          </fieldset>
        </form>
      )}
    </CreationDialog>
  );
}
