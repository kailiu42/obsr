import { useQuery } from "@tanstack/react-query";
import { useId, useState } from "react";
import {
  compositionCheckOptions,
  flagBaselineOptions,
  useReplaceCompositionCheck,
} from "../../api/queries/assignments";
import { AssignmentEditor } from "../../components/AssignmentEditor";
import { Button } from "../../components/ui/button";
import { FlagTables } from "../project/FlagMatrix";

type Props = {
  project: string;
  mayEdit: boolean;
  refreshPermissions: () => Promise<boolean | undefined>;
};

export function CompositionCheckEditor(props: Props) {
  const [name, setName] = useState("");
  const [packageName, setPackageName] = useState("");
  const id = useId();
  return (
    <section
      aria-labelledby={id}
      className="tw:grid tw:min-w-0 tw:gap-3 tw:border-t tw:pt-4"
    >
      <h3 id={id} className="tw:text-lg tw:font-semibold">
        Composition package Check
      </h3>
      <p
        id={`${id}-help`}
        className="tw:max-w-prose tw:text-sm tw:text-muted-foreground"
      >
        Open rules by the exact logical mother package name, including packages
        no longer in the composition. Do not use a provider recipe name or a
        flavored build unit in its place. Changes belong to this composition,
        not the provider Layer.
      </p>
      <form
        className="core-toolbar"
        onSubmit={(event) => {
          event.preventDefault();
          setPackageName(name.trim());
        }}
      >
        <label htmlFor={`${id}-package`}>Logical mother package name</label>
        <input
          id={`${id}-package`}
          className="tw:min-w-0 tw:rounded-md tw:border tw:bg-background tw:px-3 tw:py-2"
          aria-describedby={`${id}-help`}
          value={name}
          onChange={(event) => setName(event.currentTarget.value)}
          required
        />
        <Button type="submit" variant="outline" disabled={!name.trim()}>
          Open Check rules
        </Button>
      </form>
      {packageName && (
        <PackageCheckRules
          key={JSON.stringify([props.project, packageName])}
          {...props}
          packageName={packageName}
        />
      )}
    </section>
  );
}

function PackageCheckRules({
  project,
  packageName,
  mayEdit,
  refreshPermissions,
}: Props & { packageName: string }) {
  const baseline = useQuery({
    ...flagBaselineOptions(project),
    refetchOnMount: "always",
  });
  const source = useQuery({
    ...compositionCheckOptions(project, packageName),
    refetchOnMount: "always",
  });
  const save = useReplaceCompositionCheck(project, packageName);
  const clearedUnmatched =
    source.data?.body.unmatched && source.data.body.flags.length === 0;
  const inherited =
    baseline.isFetchedAfterMount && !baseline.isError
      ? baseline.data
      : undefined;

  return (
    <>
      <h4 className="tw:break-words tw:font-semibold">
        Check rules for {packageName}
      </h4>
      {baseline.isError && (
        <div className="core-toolbar">
          <p role="alert">Project Check inheritance is unavailable.</p>
          <Button
            type="button"
            variant="outline"
            disabled={baseline.isFetching}
            onClick={() => void baseline.refetch()}
          >
            Retry project flags
          </Button>
        </div>
      )}
      {baseline.isFetchedAfterMount &&
        baseline.isSuccess &&
        !inherited?.version && (
          <p role="status">
            Check rules are read-only without a project inheritance version.
          </p>
        )}
      <AssignmentEditor
        title="Flags"
        source={{
          ...source,
          data:
            source.isFetchedAfterMount && !source.isError
              ? source.data
              : undefined,
          isPending: !source.isFetchedAfterMount || source.isPending,
        }}
        save={save}
        mayEdit={mayEdit && Boolean(inherited?.version) && !clearedUnmatched}
        baselineVersion={inherited?.version || undefined}
        refreshBaseline={async () => {
          const latest = await baseline.refetch();
          return latest.isSuccess
            ? latest.data.version || undefined
            : undefined;
        }}
        refreshPermissions={refreshPermissions}
      >
        {(body, update) => {
          const unmatched = body.unmatched || source.data?.body.unmatched;
          return (
            <>
              {clearedUnmatched ? (
                <div className="core-toolbar">
                  <p role="status">
                    No saved Check rules remain for this name.
                  </p>
                  <Button
                    type="button"
                    variant="outline"
                    disabled={source.isFetching}
                    onClick={() => void source.refetch()}
                  >
                    Check package availability
                  </Button>
                </div>
              ) : (
                unmatched && (
                  <p className="tw:max-w-prose tw:text-sm tw:text-muted-foreground">
                    This name no longer maps to a unique package in the
                    composition. You can remove saved rules, but cannot add or
                    change overrides.
                  </p>
                )
              )}
              <FlagTables
                mode="check"
                level="package"
                columns={inherited?.targets ?? []}
                inheritedTargets={inherited?.targets ?? []}
                rules={body.flags}
                savedRules={source.data?.body.flags}
                deletionOnly={unmatched}
                onChange={
                  update &&
                  ((flags) => update((current) => ({ ...current, flags })))
                }
              />
            </>
          );
        }}
      </AssignmentEditor>
    </>
  );
}
