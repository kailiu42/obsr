import { useQuery } from "@tanstack/react-query";
import { useId } from "react";
import type { Schema } from "../../api/client";
import { flagsOptions, useReplaceFlags } from "../../api/queries/assignments";
import { AssignmentEditor } from "../../components/AssignmentEditor";
import {
  TableBody,
  TableCaption,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "../../components/ui/table";
import { flagCells, type FlagChoice, setFlagCell } from "./flagRules";

const columns = [
  ["build", "Build"],
  ["publish", "Publish"],
  ["useforbuild", "Use for build"],
  ["debuginfo", "Debuginfo"],
] as const;

type Props = {
  project: string;
  repositories: Schema["ProjectRepository"][];
  mayEdit: boolean;
  refreshPermissions: () => Promise<boolean | undefined>;
};

export function FlagMatrix({
  project,
  repositories,
  mayEdit,
  refreshPermissions,
}: Props) {
  const headingId = useId();
  const helpId = useId();
  const hasTargets = repositories.some(({ archs }) => archs.length > 0);
  const source = useQuery({ ...flagsOptions(project), enabled: hasTargets });
  const save = useReplaceFlags(project);
  const noTargets = (
    <p className="tw:m-0 tw:rounded-lg tw:border tw:border-border tw:bg-muted tw:p-4 tw:text-sm tw:text-muted-foreground">
      Configure a repository with an architecture to edit target flags.
    </p>
  );

  return (
    <section className="tw:grid tw:min-w-0 tw:gap-3">
      <h2 id={headingId} className="tw:m-0 tw:text-lg tw:font-semibold">
        Build flags
      </h2>
      {hasTargets || source.data ? (
        <AssignmentEditor
          title="Flags"
          source={source}
          save={save}
          mayEdit={Boolean(
            hasTargets && source.data?.body.targets.length && mayEdit,
          )}
          refreshPermissions={refreshPermissions}
        >
          {(settings, update) => {
            if (!settings.targets.length || (!hasTargets && !update))
              return noTargets;
            const cell = flagCells(settings);
            return (
              <>
                <p
                  id={helpId}
                  className="tw:m-0 tw:max-w-prose tw:text-sm tw:text-muted-foreground"
                >
                  Inherit removes the rule for that build target and uses a
                  broader rule or the default instead.
                  {settings.maintenanceRelease &&
                    " Changing the first or last Build rule may add rules to keep other build targets unchanged."}
                </p>
                <div
                  className="tw:max-w-full tw:overflow-x-auto tw:rounded-lg tw:border tw:border-border tw:bg-card tw:focus-visible:outline-2 tw:focus-visible:outline-offset-2 tw:focus-visible:outline-focus"
                  role="region"
                  aria-labelledby={headingId}
                  tabIndex={0}
                >
                  <table className="tw:w-full tw:border-collapse tw:text-sm">
                    <TableCaption className="tw:sr-only">
                      Project build flag overrides by target
                    </TableCaption>
                    <TableHeader className="tw:bg-muted">
                      <TableRow>
                        <TableHead scope="col" className="tw:px-3">
                          Build target
                        </TableHead>
                        {columns.map(([kind, label]) => (
                          <TableHead key={kind} scope="col" className="tw:px-3">
                            {label}
                          </TableHead>
                        ))}
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {settings.targets.map(({ repository: name, arch }) => (
                        <TableRow key={`${name}/${arch}`}>
                          <TableHead
                            scope="row"
                            className="tw:px-3 tw:font-mono"
                          >
                            {name} / {arch}
                          </TableHead>
                          {columns.map(([kind, label]) => {
                            const { direct, inherited } = cell(
                              kind,
                              name,
                              arch,
                            );
                            const inheritance =
                              inherited === "enable" ? "enabled" : "disabled";
                            const inheritLabel = `Inherit (${inheritance})`;
                            return (
                              <TableCell key={kind} className="tw:px-3">
                                {update ? (
                                  <select
                                    className="tw:h-9 tw:w-full tw:min-w-36 tw:rounded-md tw:border tw:border-input tw:bg-background tw:px-2 tw:text-sm tw:text-foreground tw:focus-visible:outline-2 tw:focus-visible:outline-offset-1 tw:focus-visible:outline-focus tw:disabled:opacity-50"
                                    name={`${kind}/${name}/${arch}`}
                                    aria-label={`${label} for ${name} / ${arch}`}
                                    aria-describedby={helpId}
                                    value={direct}
                                    onChange={(event) => {
                                      const choice = event.target
                                        .value as FlagChoice;
                                      update((current) =>
                                        setFlagCell(
                                          current,
                                          kind,
                                          name,
                                          arch,
                                          choice,
                                        ),
                                      );
                                    }}
                                  >
                                    <option value="inherit">
                                      {inheritLabel}
                                    </option>
                                    <option value="enable">Enabled</option>
                                    <option value="disable">Disabled</option>
                                  </select>
                                ) : direct === "inherit" ? (
                                  <span className="tw:text-muted-foreground">
                                    {inheritLabel}
                                  </span>
                                ) : direct === "enable" ? (
                                  <span className="tw:font-medium">
                                    Enabled
                                  </span>
                                ) : (
                                  <span className="tw:font-medium">
                                    Disabled
                                  </span>
                                )}
                              </TableCell>
                            );
                          })}
                        </TableRow>
                      ))}
                    </TableBody>
                  </table>
                </div>
              </>
            );
          }}
        </AssignmentEditor>
      ) : (
        noTargets
      )}
    </section>
  );
}
