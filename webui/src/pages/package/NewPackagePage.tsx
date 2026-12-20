import { useSuspenseQuery } from "@tanstack/react-query";
import { useNavigate, useParams } from "@tanstack/react-router";
import { problemMessage } from "../../api/problemMessage";
import { useCreatePackage } from "../../api/queries/create";
import { projectOptions } from "../../api/queries/projects";
import { useSession } from "../../auth";
import { Input } from "../../components/ui/input";
import { CreationDialog, CreationMetadataFields } from "../CreationDialog";

// The server also allows the reserved OBS metadata package names.
const packageLabel = String.raw`[A-Za-z0-9][A-Za-z0-9_.+\-]*`;
const packageNamePattern = `(?!0$)(?:${packageLabel}|_project|_pattern|_(?:product|patchinfo)(?::${packageLabel})?)`;
const formId = "new-package";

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
  const canCreate = Boolean(
    session.data?.user && data.permissions.create_package,
  );

  return (
    <CreationDialog
      title="Create Package"
      description={`Add a package to ${project}.`}
      busy={busy}
      formId={canCreate ? formId : undefined}
      onDismiss={() =>
        void navigate({
          to: "/project/show/$project",
          params: { project },
          replace: true,
          state: { focusAfterCreation: "package" },
        })
      }
    >
      {create.error && (
        <div className="core-error create-error" role="alert">
          {problemMessage(create.error)}
        </div>
      )}
      {session.isPending ? (
        <p role="status">Checking permissions…</p>
      ) : !canCreate ? (
        <p>You don’t have permission to create a package in this project.</p>
      ) : (
        <form
          id={formId}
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
          <fieldset className="create-fields" disabled={busy}>
            <legend className="tw:sr-only">Package details</legend>
            <div className="create-field">
              <label htmlFor="new-package-name">Package name</label>
              <Input
                id="new-package-name"
                name="name"
                required
                maxLength={200}
                pattern={packageNamePattern}
                spellCheck={false}
                aria-describedby="package-name-help"
              />
              <div className="core-muted" id="package-name-help">
                Required. Use a package name without spaces or slashes.
              </div>
            </div>
            <CreationMetadataFields formId={formId} />
          </fieldset>
        </form>
      )}
    </CreationDialog>
  );
}
