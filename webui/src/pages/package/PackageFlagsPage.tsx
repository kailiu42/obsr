import { useSuspenseQuery } from "@tanstack/react-query";
import { useParams } from "@tanstack/react-router";
import { packageOptions } from "../../api/queries/packages";
import { projectOptions } from "../../api/queries/projects";
import { FlagMatrix } from "../project/FlagMatrix";

export function PackageFlagsPage() {
  const { project, package: packageName } = useParams({
    from: "/package/flags/$project/$package",
  });
  const { data: parent } = useSuspenseQuery(projectOptions(project));
  const source = useSuspenseQuery(packageOptions(project, packageName));

  return (
    <FlagMatrix
      key={JSON.stringify([project, packageName])}
      project={project}
      packageName={packageName}
      repositories={parent.repositories}
      showCheck
      mayEdit={!source.isRefetchError && source.data.permissions.edit_meta}
      refreshPermissions={async () => {
        const latest = await source.refetch();
        return latest.isSuccess ? latest.data.permissions.edit_meta : undefined;
      }}
    />
  );
}
