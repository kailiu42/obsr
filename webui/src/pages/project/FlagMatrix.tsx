import { useQuery } from "@tanstack/react-query";
import { useId } from "react";
import type { Schema } from "../../api/client";
import { flagsOptions, useReplaceFlags } from "../../api/queries/assignments";
import { useSession } from "../../auth";
import { AssignmentEditor } from "../../components/AssignmentEditor";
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
  refreshPermissions: () => Promise<boolean>;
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
  const session = useSession();
  const showFlags = hasTargets && source.data?.body.targets.length !== 0;

  return (
    <section className="mt-4">
      <h2 id={headingId}>Build flags</h2>
      {showFlags ? (
        <AssignmentEditor
          title="Flags"
          source={source}
          save={save}
          mayEdit={Boolean(!session.isError && session.data?.user && mayEdit)}
          refreshPermissions={refreshPermissions}
        >
          {(settings, update) => {
            const cell = flagCells(settings);
            return (
              <>
                <p id={helpId}>
                  Inherit removes the rule for that build target and uses a
                  broader rule or the default instead.
                  {settings.maintenanceRelease &&
                    " Changing the first or last Build rule may add rules to keep other build targets unchanged."}
                </p>
                <div
                  className="table-responsive"
                  role="region"
                  aria-labelledby={headingId}
                  tabIndex={0}
                >
                  <table className="table align-middle">
                    <caption className="visually-hidden">
                      Project build flag overrides by target
                    </caption>
                    <thead>
                      <tr>
                        <th scope="col">Build target</th>
                        {columns.map(([kind, label]) => (
                          <th key={kind} scope="col">
                            {label}
                          </th>
                        ))}
                      </tr>
                    </thead>
                    <tbody>
                      {settings.targets.map(({ repository: name, arch }) => (
                        <tr key={`${name}/${arch}`}>
                          <th scope="row" className="text-nowrap">
                            {name} / {arch}
                          </th>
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
                              <td key={kind} className="text-nowrap">
                                {update ? (
                                  <select
                                    className="form-select"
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
                                  inheritLabel
                                ) : direct === "enable" ? (
                                  "Enabled"
                                ) : (
                                  "Disabled"
                                )}
                              </td>
                            );
                          })}
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </>
            );
          }}
        </AssignmentEditor>
      ) : (
        <p>Configure a repository with an architecture to edit target flags.</p>
      )}
    </section>
  );
}
