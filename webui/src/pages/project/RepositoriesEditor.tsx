import { useQuery } from "@tanstack/react-query";
import { useId, useRef } from "react";
import type { Schema } from "../../api/client";
import { problemMessage } from "../../api/problemMessage";
import { architecturesOptions } from "../../api/queries/create";
import { Button } from "../../components/ui/button";
import { Input } from "../../components/ui/input";

type PathDraft = Schema["RepositoryPathInput"] & { id: number };
export type RepositoryDraft = Omit<Schema["RepositoryInput"], "paths"> & {
  id: number;
  paths: PathDraft[];
};

export function repositoryDrafts(
  repositories: Schema["ProjectRepository"][],
): RepositoryDraft[] {
  // Existing rows use nonpositive IDs; newly added rows get positive IDs.
  return repositories.map(({ name, archs, paths }, index) => ({
    id: -index,
    name,
    archs,
    paths: paths.map((path, i) => ({ ...path, id: -i })),
  }));
}

export function repositoryInputs(
  drafts: RepositoryDraft[],
): Schema["RepositoryInput"][] {
  return drafts.map(({ name, archs, paths }) => ({
    name,
    archs,
    paths: paths.map(({ project, repository }) => ({ project, repository })),
  }));
}

type Props = {
  repositories: RepositoryDraft[];
  onChange: (repositories: RepositoryDraft[]) => void;
};

export function RepositoriesEditor({ repositories, onChange }: Props) {
  const nextId = useRef(1);
  const catalog = useQuery({
    ...architecturesOptions(),
    enabled: repositories.length > 0,
  });

  return (
    <>
      {repositories.length > 0 && (
        <>
          {catalog.isPending && (
            <p
              className="tw:m-0 tw:text-sm tw:text-muted-foreground"
              role="status"
            >
              Loading architectures…
            </p>
          )}
          {catalog.isError && (
            <div
              className="tw:box-border tw:w-full tw:space-y-3 tw:rounded-lg tw:border tw:border-border tw:bg-muted tw:p-4 tw:text-sm"
              role="alert"
            >
              <p className="tw:m-0">{problemMessage(catalog.error)}</p>
              <Button
                type="button"
                variant="outline"
                disabled={catalog.isFetching}
                onClick={() => void catalog.refetch()}
              >
                Retry loading architectures
              </Button>
            </div>
          )}
        </>
      )}
      {repositories.map((repository, index) => (
        <RepositoryFields
          key={repository.id}
          index={index}
          draft={repository}
          catalog={catalog.data}
          onChange={(next) => onChange(repositories.with(index, next))}
          onRemove={() =>
            onChange(repositories.filter(({ id }) => id !== repository.id))
          }
          newPath={() => ({
            id: nextId.current++,
            project: "",
            repository: "",
          })}
        />
      ))}
      <Button
        type="button"
        variant="outline"
        onClick={() =>
          onChange([
            ...repositories,
            { id: nextId.current++, name: "", paths: [], archs: [] },
          ])
        }
      >
        Add repository
      </Button>
    </>
  );
}

const repositoryNamePattern = String.raw`(?!0$)(?![_.])[^:\/]+`;

function RepositoryFields({
  index,
  draft,
  catalog,
  onChange,
  onRemove,
  newPath,
}: {
  index: number;
  draft: RepositoryDraft;
  catalog: Schema["Architecture"][] | undefined;
  onChange: (value: RepositoryDraft) => void;
  onRemove: () => void;
  newPath: () => PathDraft;
}) {
  const field = useId();
  const { name, archs, paths } = draft;
  // The API preserves settings outside this form only for unchanged names.
  const existing = draft.id <= 0;
  const unlisted = archs.filter(
    (name) => !catalog?.some((architecture) => architecture.name === name),
  );

  function toggleArch(archName: string, checked: boolean) {
    onChange({
      ...draft,
      archs: checked
        ? [...archs, archName]
        : archs.filter((arch) => arch !== archName),
    });
  }

  function updatePath(index: number, path: PathDraft) {
    onChange({ ...draft, paths: paths.with(index, path) });
  }

  return (
    <fieldset className="tw:m-0 tw:box-border tw:grid tw:w-full tw:min-w-0 tw:justify-items-start tw:gap-5 tw:rounded-lg tw:border tw:border-border tw:bg-card tw:p-4">
      <legend className="tw:w-auto tw:px-2 tw:text-sm tw:font-semibold">
        Repository {index + 1}
      </legend>
      <div className="tw:grid tw:w-full tw:max-w-lg tw:gap-1.5">
        <label className="tw:text-sm tw:font-medium" htmlFor={`${field}-name`}>
          Repository name
          {existing && " (read-only)"}
        </label>
        <Input
          className="tw:bg-background tw:font-mono tw:read-only:bg-muted tw:disabled:opacity-50"
          id={`${field}-name`}
          name="repository_name"
          value={name}
          readOnly={existing}
          required={!existing}
          maxLength={200}
          pattern={repositoryNamePattern}
          spellCheck={false}
          onChange={(event) => onChange({ ...draft, name: event.target.value })}
        />
      </div>
      <fieldset className="tw:m-0 tw:min-w-0 tw:border-0 tw:p-0">
        <legend className="tw:mb-1.5 tw:text-sm tw:font-semibold">
          Architectures
        </legend>
        {catalog?.length === 0 && (
          <p className="tw:m-0 tw:text-sm tw:text-muted-foreground">
            No architectures are listed.
          </p>
        )}
        <div className="tw:flex tw:flex-wrap tw:gap-x-4 tw:gap-y-2 tw:[&_input]:m-0 tw:[&_input]:size-4 tw:[&_input]:shrink-0 tw:[&_input]:accent-primary tw:[&_input]:focus-visible:outline-2 tw:[&_input]:focus-visible:outline-offset-2 tw:[&_input]:focus-visible:outline-focus tw:[&_label]:inline-flex tw:[&_label]:min-h-7 tw:[&_label]:flex-wrap tw:[&_label]:items-center tw:[&_label]:gap-1.5 tw:[&_label]:text-sm">
          {catalog?.map(({ name, available }) => (
            <label key={name}>
              <input
                type="checkbox"
                name="architecture"
                value={name}
                checked={archs.includes(name)}
                onChange={(event) => toggleArch(name, event.target.checked)}
              />
              <span className="tw:font-mono">{name}</span>
              {!available && (
                <span className="tw:text-muted-foreground">
                  {" (unavailable for scheduling)"}
                </span>
              )}
            </label>
          ))}
          {unlisted.map((name) => (
            <label key={name}>
              <input
                type="checkbox"
                name="architecture"
                value={name}
                checked
                onChange={() => toggleArch(name, false)}
              />
              <span className="tw:font-mono">{name}</span>
              {catalog && (
                <span className="tw:text-muted-foreground">
                  {" (not in catalog)"}
                </span>
              )}
            </label>
          ))}
        </div>
      </fieldset>
      <fieldset className="tw:m-0 tw:grid tw:w-full tw:min-w-0 tw:justify-items-start tw:gap-3 tw:border-0 tw:p-0">
        <legend className="tw:mb-2 tw:text-sm tw:font-semibold">
          Dependency paths
        </legend>
        {paths.map((path, i) => {
          const pathId = `${field}-path-${path.id}`;
          return (
            <fieldset
              className="tw:m-0 tw:box-border tw:w-full tw:min-w-0 tw:space-y-3 tw:rounded-md tw:border tw:border-border tw:p-3"
              key={path.id}
            >
              <legend className="tw:w-auto tw:px-2 tw:text-sm tw:font-medium">
                Path {i + 1}
              </legend>
              <div className="tw:grid tw:gap-3 tw:sm:grid-cols-2">
                <div className="tw:grid tw:min-w-0 tw:gap-1.5">
                  <label
                    className="tw:text-sm tw:font-medium"
                    htmlFor={`${pathId}-project`}
                  >
                    Path project
                  </label>
                  <Input
                    className="tw:bg-background tw:font-mono"
                    id={`${pathId}-project`}
                    name="path_project"
                    value={path.project}
                    required
                    maxLength={200}
                    spellCheck={false}
                    onChange={(event) =>
                      updatePath(i, { ...path, project: event.target.value })
                    }
                  />
                </div>
                <div className="tw:grid tw:min-w-0 tw:gap-1.5">
                  <label
                    className="tw:text-sm tw:font-medium"
                    htmlFor={`${pathId}-repository`}
                  >
                    Path repository
                  </label>
                  <Input
                    className="tw:bg-background tw:font-mono"
                    id={`${pathId}-repository`}
                    name="path_repository"
                    value={path.repository}
                    required
                    maxLength={200}
                    pattern={repositoryNamePattern}
                    spellCheck={false}
                    onChange={(event) =>
                      updatePath(i, { ...path, repository: event.target.value })
                    }
                  />
                </div>
              </div>
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() =>
                  onChange({
                    ...draft,
                    paths: paths.filter(({ id }) => id !== path.id),
                  })
                }
              >
                Remove path
              </Button>
            </fieldset>
          );
        })}
        <Button
          type="button"
          variant="outline"
          size="sm"
          onClick={() => onChange({ ...draft, paths: [...paths, newPath()] })}
        >
          Add path
        </Button>
      </fieldset>
      <Button type="button" variant="destructive" size="sm" onClick={onRemove}>
        Remove repository
      </Button>
    </fieldset>
  );
}
