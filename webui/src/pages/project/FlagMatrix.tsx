import { useQuery } from "@tanstack/react-query";
import { useLocation } from "@tanstack/react-router";
import { useEffect, useId, useRef } from "react";
import type { Schema } from "../../api/client";
import {
  flagBaselineOptions,
  flagsOptions,
  packageFlagsOptions,
  type ProjectFlags,
  useReplaceFlags,
  useReplacePackageFlags,
} from "../../api/queries/assignments";
import { AssignmentEditor } from "../../components/AssignmentEditor";
import { Pagination } from "../../components/Pagination";
import { Button } from "../../components/ui/button";
import {
  TableBody,
  TableCaption,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "../../components/ui/table";
import { useClientPagination } from "../../pagination/usePagination";
import {
  flagCells,
  packageFlagCells,
  type FlagChoice,
  setFlagRule,
} from "./flagRules";

const columns = [
  ["build", "Build"],
  ["publish", "Publish"],
  ["useforbuild", "Use for build"],
  ["debuginfo", "Debuginfo"],
] as const;

const labels = { inherit: "Inherit", enable: "Enabled", disable: "Disabled" };

type Props = {
  project: string;
  packageName?: string;
  repositories: Schema["ProjectRepository"][];
  mayEdit: boolean;
  refreshPermissions: () => Promise<boolean | undefined>;
};

type Scope = { repository?: string | null; arch?: string | null };

function scopeLabel({ repository, arch }: Scope) {
  if (repository != null && arch != null) return `${repository} / ${arch}`;
  if (repository != null) return `Repository ${repository}`;
  if (arch != null) return `Architecture ${arch}`;
  return "All";
}

function wideScopes(
  repositories: Props["repositories"],
  targets: ProjectFlags["targets"],
  rules: ProjectFlags["flags"],
): Scope[] {
  const repos = new Set(repositories.map(({ name }) => name));
  const archs = new Set<string>();
  for (const { repository, arch } of targets) {
    repos.add(repository);
    archs.add(arch);
  }
  for (const { repository, arch } of rules) {
    if (repository != null && arch == null) repos.add(repository);
    if (arch != null && repository == null) archs.add(arch);
  }
  return [
    {},
    ...Array.from(repos, (repository) => ({ repository })),
    ...Array.from(archs, (arch) => ({ arch })),
  ];
}

const scopeKey = ({ repository, arch }: Scope) =>
  JSON.stringify([repository ?? null, arch ?? null]);

function sourceLabel(
  source: Scope & {
    level: "package" | "project" | "config" | "default" | "unavailable";
  },
) {
  switch (source.level) {
    case "default":
      return "Default";
    case "config":
      return "Configuration";
    case "unavailable":
      return "Unavailable";
    case "package":
      return `Package · ${scopeLabel(source)}`;
    case "project":
      return `Project · ${scopeLabel(source)}`;
  }
}

function FlagTables({
  repositories,
  settings,
  savedRules,
  isPackage = false,
  packageTargets = [],
  update,
}: {
  repositories: Props["repositories"];
  settings: ProjectFlags;
  savedRules: ProjectFlags["flags"];
  isPackage?: boolean;
  packageTargets?: Schema["ProjectFlagTarget"][];
  update?: (change: (body: ProjectFlags) => ProjectFlags) => void;
}) {
  const helpId = useId();
  const cell = isPackage
    ? packageFlagCells(settings.flags, packageTargets)
    : flagCells(settings);
  const level = isPackage ? "Package" : "Project";
  // A refreshed baseline can remove a target while its override is in the
  // draft. Keep that scope reachable so the user can undo it before saving.
  const visibleRules =
    isPackage && settings.flags !== savedRules
      ? [...savedRules, ...settings.flags]
      : savedRules;
  const wide = wideScopes(repositories, settings.targets, visibleRules);
  const targets = new Map(
    settings.targets.map((target) => [scopeKey(target), target]),
  );
  const exact: Scope[] = [...targets.values()];
  const otherTargets = new Set<string>();
  for (const rule of visibleRules) {
    if (rule.repository == null || rule.arch == null) continue;
    const key = scopeKey(rule);
    if (targets.has(key) || otherTargets.has(key)) continue;
    exact.push(rule);
    otherTargets.add(key);
  }

  const exactPage = useClientPagination(exact);
  const widePage = useClientPagination(wide);

  const targetCaption = `${level} build flag overrides by target`;
  const scopeCaption = `${level} build flag overrides by scope`;

  function table(scopes: readonly Scope[], byTarget: boolean) {
    const caption = byTarget ? targetCaption : scopeCaption;
    return (
      <div
        className="tw:max-w-full tw:overflow-x-auto tw:rounded-lg tw:border tw:border-border tw:bg-card tw:focus-visible:outline-2 tw:focus-visible:outline-offset-2 tw:focus-visible:outline-focus"
        role="region"
        aria-label={caption}
        tabIndex={0}
      >
        <table className="tw:w-full tw:border-collapse tw:text-sm">
          <TableCaption className="tw:sr-only">{caption}</TableCaption>
          <TableHeader className="tw:bg-muted">
            <TableRow>
              <TableHead scope="col" className="tw:w-1/5 tw:px-3">
                {byTarget ? "Build target" : "Rule scope"}
              </TableHead>
              {columns.map(([kind, label]) => (
                <TableHead key={kind} scope="col" className="tw:w-1/5 tw:px-3">
                  {label}
                </TableHead>
              ))}
            </TableRow>
          </TableHeader>
          <TableBody>
            {scopes.map((scope, index) => {
              const { repository = null, arch = null } = scope;
              const key = scopeKey(scope);
              const configured = byTarget && targets.has(key);
              const name = scopeLabel(scope);
              return (
                <TableRow key={key}>
                  <TableHead scope="row" className="tw:px-3 tw:py-2">
                    {name}
                    {byTarget && !configured && (
                      <span className="tw:block tw:font-normal tw:text-muted-foreground">
                        Not configured
                      </span>
                    )}
                  </TableHead>
                  {columns.map(([kind, label]) => {
                    const value = cell(kind, repository, arch);
                    const { direct, inherited, effective, source } = value;
                    const inheritLabel = configured
                      ? `Inherit (${inherited === null ? "unknown" : labels[inherited].toLowerCase()})`
                      : labels.inherit;
                    const effectiveId = `${helpId}-${byTarget}-${index}-${kind}`;
                    return (
                      <TableCell key={kind} className="tw:px-3">
                        {update ? (
                          <select
                            className="tw:h-9 tw:w-full tw:min-w-36 tw:rounded-md tw:border tw:border-input tw:bg-background tw:px-2 tw:text-sm tw:text-foreground tw:focus-visible:outline-2 tw:focus-visible:outline-offset-1 tw:focus-visible:outline-focus tw:disabled:opacity-50"
                            name={`${kind}/${key}`}
                            aria-label={`${label} for ${name}`}
                            aria-describedby={
                              configured ? effectiveId : undefined
                            }
                            value={direct}
                            onChange={(event) => {
                              const choice = event.target.value as FlagChoice;
                              update((current) =>
                                setFlagRule(
                                  current,
                                  kind,
                                  repository,
                                  arch,
                                  choice,
                                  isPackage,
                                ),
                              );
                            }}
                          >
                            <option value="inherit">{inheritLabel}</option>
                            <option value="enable">Enabled</option>
                            <option value="disable">Disabled</option>
                          </select>
                        ) : (
                          <span
                            className={
                              direct === "inherit"
                                ? "tw:text-muted-foreground"
                                : "tw:font-medium"
                            }
                          >
                            {direct === "inherit"
                              ? inheritLabel
                              : labels[direct]}
                          </span>
                        )}
                        {configured && (
                          <span
                            id={effectiveId}
                            className="tw:mt-1 tw:block tw:text-xs tw:text-muted-foreground"
                          >
                            Effective:{" "}
                            {effective === null ? "Unknown" : labels[effective]}{" "}
                            ({sourceLabel(source)})
                            {direct !== "inherit" &&
                              "inheritedSource" in value && (
                                <span className="tw:block">
                                  Without override:{" "}
                                  {inherited === null
                                    ? "Unknown"
                                    : labels[inherited]}{" "}
                                  ({sourceLabel(value.inheritedSource)})
                                </span>
                              )}
                          </span>
                        )}
                      </TableCell>
                    );
                  })}
                </TableRow>
              );
            })}
          </TableBody>
        </table>
      </div>
    );
  }

  return (
    <>
      <p className="tw:m-0 tw:max-w-prose tw:text-sm tw:text-muted-foreground">
        Inherit removes the rule at that scope. Target values use the most
        specific matching rule: target, repository, architecture, then All.
        {isPackage
          ? " Package rules take precedence over project rules."
          : settings.maintenanceRelease &&
            " Changing the first or last exact Build rule may add rules to keep other targets unchanged."}
      </p>
      {exact.length > 0 && (
        <>
          {table(exactPage.items, true)}
          <Pagination {...exactPage.pagination} label={targetCaption} />
        </>
      )}
      {targets.size === 0 && (
        <p className="tw:m-0 tw:text-sm tw:text-muted-foreground">
          No build targets are configured. You can still set rules by scope.
        </p>
      )}
      {table(widePage.items, false)}
      <Pagination {...widePage.pagination} label={scopeCaption} />
    </>
  );
}

export function FlagMatrix(props: Props) {
  const { project, packageName } = props;
  const heading = useRef<HTMLHeadingElement>(null);
  const hash = useLocation({ select: (location) => location.hash });
  useEffect(() => {
    if (packageName === undefined && hash === "flags") {
      heading.current?.focus({ preventScroll: true });
      heading.current?.scrollIntoView();
    }
  }, [hash, packageName, project]);

  return (
    <section className="tw:grid tw:min-w-0 tw:gap-3">
      <h2
        ref={heading}
        id={packageName === undefined ? "flags" : undefined}
        tabIndex={packageName === undefined ? -1 : undefined}
        className="tw:m-0 tw:scroll-mt-4 tw:text-lg tw:font-semibold"
      >
        {packageName === undefined ? "Project Flags" : "Package Flags"}
      </h2>
      {packageName === undefined ? (
        <ProjectFlagEditor key={project} {...props} />
      ) : (
        <PackageFlagEditor
          key={JSON.stringify([project, packageName])}
          {...props}
          packageName={packageName}
        />
      )}
    </section>
  );
}

function ProjectFlagEditor({
  project,
  repositories,
  mayEdit,
  refreshPermissions,
}: Props) {
  const source = useQuery(flagsOptions(project));
  const save = useReplaceFlags(project);
  return (
    <AssignmentEditor
      title="Flags"
      source={source}
      save={save}
      mayEdit={mayEdit}
      refreshPermissions={refreshPermissions}
    >
      {(settings, update) => (
        <FlagTables
          repositories={repositories}
          savedRules={source.data?.body.flags ?? settings.flags}
          settings={settings}
          update={update}
        />
      )}
    </AssignmentEditor>
  );
}

function PackageFlagEditor({
  project,
  packageName,
  repositories,
  mayEdit,
  refreshPermissions,
}: Props & { packageName: string }) {
  const projectSource = useQuery(flagBaselineOptions(project));
  const source = useQuery(packageFlagsOptions(project, packageName));
  const save = useReplacePackageFlags(project, packageName);
  const fallback = projectSource.isError ? undefined : projectSource.data;
  return (
    <>
      {projectSource.isError && (
        <div className="tw:grid tw:justify-items-start tw:gap-2">
          <p role="alert" className="tw:m-0 tw:text-sm">
            Could not load project flags. Effective package values are
            unavailable until the project inheritance baseline is loaded.
          </p>
          <Button
            type="button"
            variant="outline"
            disabled={projectSource.isFetching}
            onClick={() => void projectSource.refetch()}
          >
            Retry project flags
          </Button>
        </div>
      )}
      {fallback && (
        <p className="tw:m-0 tw:break-all tw:text-xs tw:text-muted-foreground">
          Project inheritance version: {fallback.version}
        </p>
      )}
      <AssignmentEditor
        title="Flags"
        source={source}
        save={save}
        mayEdit={mayEdit && Boolean(fallback)}
        baselineVersion={fallback?.version}
        refreshPermissions={async () => {
          const [permission, baseline] = await Promise.all([
            refreshPermissions(),
            projectSource.refetch(),
          ]);
          return baseline.isSuccess ? permission : undefined;
        }}
      >
        {(body, update) =>
          !projectSource.isPending ? (
            <FlagTables
              repositories={repositories}
              savedRules={source.data?.body.flags ?? body.flags}
              settings={{
                maintenanceRelease: false,
                targets: fallback?.targets ?? [],
                flags: body.flags,
              }}
              isPackage
              packageTargets={fallback?.targets}
              update={
                update &&
                ((change) =>
                  update((current) => {
                    const next = change({
                      maintenanceRelease: false,
                      targets: fallback?.targets ?? [],
                      flags: current.flags,
                    });
                    return next.flags === current.flags
                      ? current
                      : { flags: next.flags };
                  }))
              }
            />
          ) : (
            <p className="tw:m-0 tw:text-sm tw:text-muted-foreground">
              Loading project flags…
            </p>
          )
        }
      </AssignmentEditor>
    </>
  );
}
