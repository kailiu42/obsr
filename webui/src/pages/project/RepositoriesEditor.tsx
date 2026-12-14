import { useQuery } from "@tanstack/react-query";
import { useId, useRef } from "react";
import type { Schema } from "../../api/client";
import { problemMessage } from "../../api/problemMessage";
import { architecturesOptions } from "../../api/queries/create";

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
          {catalog.isPending && <p role="status">Loading architectures…</p>}
          {catalog.isError && (
            <div className="alert alert-warning" role="alert">
              <p>{problemMessage(catalog.error)}</p>
              <button
                type="button"
                className="btn btn-outline-secondary"
                disabled={catalog.isFetching}
                onClick={() => void catalog.refetch()}
              >
                Retry loading architectures
              </button>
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
      <button
        type="button"
        className="btn btn-outline-primary"
        onClick={() =>
          onChange([
            ...repositories,
            { id: nextId.current++, name: "", paths: [], archs: [] },
          ])
        }
      >
        Add repository
      </button>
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
    <fieldset className="border rounded p-3 mb-3">
      <legend className="float-none w-auto px-2 h6">
        Repository {index + 1}
      </legend>
      <div className="mb-3">
        <label className="form-label" htmlFor={`${field}-name`}>
          Repository name
          {existing && " (read-only)"}
        </label>
        <input
          className="form-control"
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
      <fieldset className="mb-3">
        <legend className="h6">Architectures</legend>
        {catalog?.length === 0 && <p>No architectures are listed.</p>}
        <div className="d-flex flex-wrap gap-3">
          {catalog?.map(({ name, available }) => (
            <label className="form-check mb-0" key={name}>
              <input
                className="form-check-input"
                type="checkbox"
                name="architecture"
                value={name}
                checked={archs.includes(name)}
                onChange={(event) => toggleArch(name, event.target.checked)}
              />
              {name}
              {!available && " (unavailable for scheduling)"}
            </label>
          ))}
          {unlisted.map((name) => (
            <label className="form-check mb-0" key={name}>
              <input
                className="form-check-input"
                type="checkbox"
                name="architecture"
                value={name}
                checked
                onChange={() => toggleArch(name, false)}
              />
              {name}
              {catalog && " (not in catalog)"}
            </label>
          ))}
        </div>
      </fieldset>
      <fieldset className="mb-3">
        <legend className="h6">Dependency paths</legend>
        {paths.map((path, i) => {
          const pathId = `${field}-path-${path.id}`;
          return (
            <fieldset className="mb-3" key={path.id}>
              <legend className="h6">Path {i + 1}</legend>
              <div className="row g-2 mb-2">
                <div className="col-sm">
                  <label className="form-label" htmlFor={`${pathId}-project`}>
                    Path project
                  </label>
                  <input
                    className="form-control"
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
                <div className="col-sm">
                  <label
                    className="form-label"
                    htmlFor={`${pathId}-repository`}
                  >
                    Path repository
                  </label>
                  <input
                    className="form-control"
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
              <button
                type="button"
                className="btn btn-outline-secondary btn-sm"
                onClick={() =>
                  onChange({
                    ...draft,
                    paths: paths.filter(({ id }) => id !== path.id),
                  })
                }
              >
                Remove path
              </button>
            </fieldset>
          );
        })}
        <button
          type="button"
          className="btn btn-outline-secondary btn-sm"
          onClick={() => onChange({ ...draft, paths: [...paths, newPath()] })}
        >
          Add path
        </button>
      </fieldset>
      <button
        type="button"
        className="btn btn-outline-danger btn-sm"
        onClick={onRemove}
      >
        Remove repository
      </button>
    </fieldset>
  );
}
