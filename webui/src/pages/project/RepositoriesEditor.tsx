import { useInfiniteQuery, useQuery } from "@tanstack/react-query";
import { useEffect, useId, useLayoutEffect, useRef, useState } from "react";
import type { Schema } from "../../api/client";
import { problemMessage } from "../../api/problemMessage";
import { architecturesOptions } from "../../api/queries/create";
import { projectOptions, projectsOptions } from "../../api/queries/projects";
import { Pagination } from "../../components/Pagination";
import { Autocomplete } from "../../components/ui/autocomplete";
import { Button } from "../../components/ui/button";
import { Input } from "../../components/ui/input";
import { useDebouncedValue } from "../../hooks/useDebouncedValue";
import { pageSizes } from "../../pagination/pageSizePreference";
import { useClientPagination } from "../../pagination/usePagination";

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

type UpdateRepository = (
  update: (draft: RepositoryDraft) => RepositoryDraft,
) => void;

type DefaultsState = {
  nameTouched?: boolean;
  archsTouched?: boolean;
  used?: boolean;
};

export function RepositoriesEditor({ repositories, onChange }: Props) {
  const nextId = useRef(1);
  const latest = useRef(repositories);
  const defaults = useRef(new Map<number, DefaultsState>());
  const { items, pagination, page, pageSize, goToPage } =
    useClientPagination(repositories);
  const catalog = useQuery({
    ...architecturesOptions(),
    enabled: repositories.length > 0,
  });

  useLayoutEffect(() => {
    latest.current = repositories;
  }, [repositories]);

  function change(next: RepositoryDraft[]) {
    latest.current = next;
    onChange(next);
  }

  function updateRepository(
    id: number,
    update: (draft: RepositoryDraft) => RepositoryDraft,
  ) {
    // Two path lookups can resolve in one render. Compose their updates rather
    // than writing back the same, older render's array.
    const current = latest.current;
    const index = current.findIndex((draft) => draft.id === id);
    const previous = current[index];
    if (!previous) return;
    const next = update(previous);
    if (next !== previous) change(current.with(index, next));
  }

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
      {items.map((repository, index) => (
        <RepositoryFields
          key={repository.id}
          index={(page - 1) * pageSize + index}
          draft={repository}
          catalog={catalog.data}
          duplicateName={hasDuplicateName(repositories, repository)}
          getDefaults={() => {
            let state = defaults.current.get(repository.id);
            if (!state) {
              state = {};
              defaults.current.set(repository.id, state);
            }
            return state;
          }}
          onChange={(update) => updateRepository(repository.id, update)}
          onRemove={() => {
            defaults.current.delete(repository.id);
            change(latest.current.filter(({ id }) => id !== repository.id));
          }}
          newPath={() => ({
            id: nextId.current++,
            project: "",
            repository: "",
          })}
        />
      ))}
      {repositories.length > 0 && (
        <Pagination {...pagination} label="Repository settings" />
      )}
      <Button
        type="button"
        variant="outline"
        onClick={() => {
          const next = [
            ...latest.current,
            { id: nextId.current++, name: "", paths: [], archs: [] },
          ];
          change(next);
          goToPage(Math.ceil(next.length / pageSize));
        }}
      >
        Add repository
      </Button>
    </>
  );
}

const repositoryNamePattern = String.raw`(?!0$)(?![_.])[^:\/]+`;
const repositoryName = new RegExp(`^(?:${repositoryNamePattern})$`, "v");

function hasDuplicateName(
  repositories: readonly RepositoryDraft[],
  draft: RepositoryDraft,
) {
  return (
    draft.id > 0 &&
    draft.name !== "" &&
    repositories.some(({ id, name }) => id !== draft.id && name === draft.name)
  );
}

// Visible controls retain native validation; also validate every off-page
// input before sending a replacement or creation request.
export function repositoryDraftError(
  repositories: readonly RepositoryDraft[],
): string | undefined {
  for (const [index, draft] of repositories.entries()) {
    const row = `Repository ${index + 1}`;
    if (draft.id > 0) {
      if (draft.name.length > 200 || !repositoryName.test(draft.name))
        return `${row}: enter a valid repository name.`;
      if (hasDuplicateName(repositories, draft))
        return `${row}: choose a different repository name.`;
    }
    for (const [pathIndex, path] of draft.paths.entries()) {
      const pathRow = `${row}, path ${pathIndex + 1}`;
      if (!path.project || path.project.length > 200)
        return `${pathRow}: enter a project name.`;
      if (path.repository.length > 200 || !repositoryName.test(path.repository))
        return `${pathRow}: enter a valid repository name.`;
    }
  }
}

function RepositoryFields({
  index,
  draft,
  catalog,
  duplicateName,
  getDefaults,
  onChange,
  onRemove,
  newPath,
}: {
  index: number;
  draft: RepositoryDraft;
  catalog: Schema["Architecture"][] | undefined;
  duplicateName: boolean;
  getDefaults: () => DefaultsState;
  onChange: UpdateRepository;
  onRemove: () => void;
  newPath: () => PathDraft;
}) {
  const field = useId();
  const nameInput = useRef<HTMLInputElement>(null);
  const { name, archs, paths } = draft;
  const pathPage = useClientPagination(paths);
  // The API preserves settings outside this form only for unchanged names.
  const existing = draft.id <= 0;
  const unlisted = archs.filter(
    (name) => !catalog?.some((architecture) => architecture.name === name),
  );

  const nameError = duplicateName ? "Choose a different repository name." : "";
  useLayoutEffect(() => {
    nameInput.current?.setCustomValidity(nameError);
  }, [nameError]);

  function toggleArch(archName: string, checked: boolean) {
    getDefaults().archsTouched = true;
    onChange((current) => ({
      ...current,
      archs: checked
        ? [...current.archs, archName]
        : current.archs.filter((arch) => arch !== archName),
    }));
  }

  function applyDefaults(path: PathDraft, target: Schema["ProjectRepository"]) {
    const defaults = getDefaults();
    if (defaults.used) return;
    onChange((current) => {
      if (!current.paths.includes(path)) return current;
      defaults.used = true;
      const name =
        !defaults.nameTouched && !current.name ? target.name : current.name;
      const archs =
        !defaults.archsTouched &&
        current.archs.length === 0 &&
        target.archs.length
          ? target.archs
          : current.archs;
      return name === current.name && archs === current.archs
        ? current
        : { ...current, name, archs };
    });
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
          ref={nameInput}
          id={`${field}-name`}
          name="repository_name"
          value={name}
          readOnly={existing}
          required={!existing}
          maxLength={200}
          pattern={repositoryNamePattern}
          spellCheck={false}
          aria-invalid={duplicateName || undefined}
          aria-describedby={duplicateName ? `${field}-name-error` : undefined}
          onChange={(event) => {
            getDefaults().nameTouched = true;
            const name = event.target.value;
            onChange((current) => ({ ...current, name }));
          }}
        />
        {duplicateName && (
          <p
            id={`${field}-name-error`}
            className="tw:m-0 tw:text-sm tw:text-destructive"
          >
            {nameError}
          </p>
        )}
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
        {pathPage.items.map((path, i) => (
          <PathFields
            key={path.id}
            index={(pathPage.page - 1) * pathPage.pageSize + i}
            path={path}
            onMatch={existing ? undefined : applyDefaults}
            onChange={(next) =>
              onChange((current) => {
                const index = current.paths.findIndex(
                  ({ id }) => id === path.id,
                );
                if (index < 0) return current;
                return { ...current, paths: current.paths.with(index, next) };
              })
            }
            onRemove={() =>
              onChange((current) => ({
                ...current,
                paths: current.paths.filter(({ id }) => id !== path.id),
              }))
            }
          />
        ))}
        {paths.length > pageSizes[0] && (
          <Pagination
            {...pathPage.pagination}
            label={`Repository ${index + 1} dependency paths`}
          />
        )}
        <Button
          type="button"
          variant="outline"
          onClick={() => {
            const path = newPath();
            pathPage.goToPage(
              Math.ceil((paths.length + 1) / pathPage.pageSize),
            );
            onChange((current) => ({
              ...current,
              paths: [...current.paths, path],
            }));
          }}
        >
          Add path
        </Button>
      </fieldset>
      <Button type="button" variant="destructive-outline" onClick={onRemove}>
        Remove repository
      </Button>
    </fieldset>
  );
}

function PathFields({
  index,
  path,
  onChange,
  onMatch,
  onRemove,
}: {
  index: number;
  path: PathDraft;
  onChange: (path: PathDraft) => void;
  onMatch?: (path: PathDraft, target: Schema["ProjectRepository"]) => void;
  onRemove: () => void;
}) {
  const field = useId();
  const [projectFocused, setProjectFocused] = useState(false);
  const [confirmedProject, setConfirmedProject] = useState("");
  const [confirmedRepository, setConfirmedRepository] = useState("");
  const project = path.project.trim();
  const debounced = useDebouncedValue(project);
  const searching =
    projectFocused && project !== "" && project !== confirmedProject;
  const projects = useInfiniteQuery({
    ...projectsOptions(debounced),
    enabled: searching && project === debounced,
  });
  const selectedProject = project === confirmedProject ? confirmedProject : "";
  const detail = useQuery({
    ...projectOptions(selectedProject),
    enabled: selectedProject !== "",
  });
  const repositories =
    selectedProject && detail.isSuccess ? detail.data.repositories : undefined;

  useEffect(() => {
    if (
      !onMatch ||
      !confirmedRepository ||
      confirmedRepository !== path.repository
    )
      return;
    const target = repositories?.find(
      ({ name }) => name === confirmedRepository,
    );
    if (target) onMatch(path, target);
  }, [confirmedRepository, onMatch, path, repositories]);

  const projectNames =
    searching && project === debounced && projects.isSuccess
      ? projects.data.pages[0]?.items.map(({ name }) => name)
      : undefined;
  const projectStatus = searching
    ? project !== debounced || projects.isPending
      ? "Loading projects…"
      : projects.isError
        ? "Could not load projects. You can enter a project name."
        : !projectNames?.length
          ? "No matching projects. You can enter a project name."
          : undefined
    : undefined;
  const repositoryQuery = path.repository.trim().toLowerCase();
  const repositoryNames = repositories
    ?.filter(({ name }) => name.toLowerCase().includes(repositoryQuery))
    .map(({ name }) => name);
  const repositoryStatus = selectedProject
    ? detail.isPending
      ? "Loading repositories…"
      : detail.isError
        ? "Could not load repositories. You can enter a repository name."
        : !repositoryNames?.length
          ? "No matching repositories. You can enter a repository name."
          : undefined
    : undefined;

  function changeProject(value: string, confirm: boolean) {
    const nextProject = value.trim();
    const changed = nextProject !== project;
    if (changed) setConfirmedRepository("");
    if (confirm || changed) setConfirmedProject(confirm ? nextProject : "");
    if (value !== path.project)
      onChange({
        ...path,
        project: value,
        repository: changed ? "" : path.repository,
      });
  }

  function changeRepository(value: string, confirm: boolean) {
    setConfirmedRepository(confirm ? value : "");
    if (value !== path.repository) onChange({ ...path, repository: value });
  }

  return (
    <fieldset className="tw:m-0 tw:box-border tw:w-full tw:min-w-0 tw:space-y-3 tw:rounded-md tw:border tw:border-border tw:p-3">
      <legend className="tw:w-auto tw:px-2 tw:text-sm tw:font-medium">
        Path {index + 1}
      </legend>
      <div className="tw:grid tw:gap-3 tw:sm:grid-cols-2">
        <div className="tw:grid tw:min-w-0 tw:gap-1.5">
          <label
            className="tw:text-sm tw:font-medium"
            htmlFor={`${field}-project`}
          >
            Path project
          </label>
          <Autocomplete
            className="tw:bg-background tw:font-mono"
            id={`${field}-project`}
            name="path_project"
            value={path.project}
            required
            maxLength={200}
            spellCheck={false}
            autoCorrect="off"
            autoCapitalize="none"
            suggestions={projectNames ?? []}
            status={projectStatus}
            onValueChange={(value) => changeProject(value, false)}
            onSelect={(value) => changeProject(value, true)}
            onFocus={() => setProjectFocused(true)}
            onBlur={() => {
              setProjectFocused(false);
              setConfirmedProject(project);
            }}
          />
        </div>
        <div className="tw:grid tw:min-w-0 tw:gap-1.5">
          <label
            className="tw:text-sm tw:font-medium"
            htmlFor={`${field}-repository`}
          >
            Path repository
          </label>
          <Autocomplete
            className="tw:bg-background tw:font-mono"
            id={`${field}-repository`}
            name="path_repository"
            value={path.repository}
            required
            maxLength={200}
            pattern={repositoryNamePattern}
            spellCheck={false}
            autoCorrect="off"
            autoCapitalize="none"
            suggestions={repositoryNames ?? []}
            status={repositoryStatus}
            onValueChange={(value) => changeRepository(value, false)}
            onSelect={(value) => changeRepository(value, true)}
            onFocus={() => setConfirmedProject(project)}
            onBlur={() => setConfirmedRepository(path.repository)}
          />
        </div>
      </div>
      <Button type="button" variant="destructive-outline" onClick={onRemove}>
        Remove path
      </Button>
    </fieldset>
  );
}
