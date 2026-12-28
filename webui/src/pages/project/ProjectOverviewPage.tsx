import { useQuery, useSuspenseQuery } from "@tanstack/react-query";
import {
  Link,
  useLoaderDeps,
  useLocation,
  useNavigate,
  useParams,
  useRouter,
  useRouterState,
} from "@tanstack/react-router";
import { FolderPlus, LockKeyhole, PackagePlus, Star } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import type { Schema } from "../../api/client";
import { documentOptions } from "../../api/queries/meta";
import { packagesOptions, projectOptions } from "../../api/queries/projects";
import { yoctoRoleOptions } from "../../api/queries/yocto";
import { useSession } from "../../auth";
import { ProjectBuildResults } from "../../build/BuildResultsBox";
import {
  BuildStatusDetailsScope,
  packageDetailsKey,
  useActiveBuildDetailsRow,
  useValidateBuildDetailsRow,
} from "../../build/BuildStatusDetails";
import { InlineBuildDetails } from "../../build/InlineBuildDetails";
import { RebuildButton } from "../../build/RebuildButton";
import { useProjectResultsStream } from "../../build/useResultsStream";
import { DeleteResourceDialog } from "../../components/DeleteResourceDialog";
import { Badge } from "../../components/ui/badge";
import { Button, buttonVariants } from "../../components/ui/button";
import { Card, CardContent } from "../../components/ui/card";
import { Input } from "../../components/ui/input";
import { VirtualTable } from "../../components/VirtualTable";
import { useProjectShortcuts } from "../../layout/projectShortcuts";
import { ScmsyncStatus } from "../../scmsync/ScmsyncStatus";
import { useCreationReturnFocus } from "../CreationDialog";
import { isLayerProject } from "./isLayerProject";
import { PackageBuildStatus } from "./PackageBuildStatus";
import {
  packageListRequest,
  packageListUrl,
  readPackageListSearch,
} from "./packageListSearch";
import {
  packagePageSizes,
  parsePackagePageSize,
  writePackagePageSize,
} from "./packagePageSizePreference";
import { isKirkstone, kirkstoneAdvisory } from "./yoctoRelease";

type PackageItem = Schema["SourceSummary"];
const overview = "/project/show/$project";
const getPackageKey = ({ name }: PackageItem) => packageDetailsKey(name);
const ownsPackageRow = (key: string) => key.startsWith('["package",');
const statusWidth = "min(16rem, 55cqi)";

function Packages({
  project,
  results,
}: {
  project: string;
  results: ReturnType<typeof useProjectResultsStream>["data"];
}) {
  const deps = useLoaderDeps({ from: overview });
  const [unsavedSize, setUnsavedSize] = useState<{
    project: string;
    size: (typeof packagePageSizes)[number];
  }>();
  if (unsavedSize && unsavedSize.project !== project) setUnsavedSize(undefined);
  const search =
    unsavedSize?.project === project
      ? packageListRequest(deps, unsavedSize.size)
      : deps;
  const { q, page, pageSize } = search;
  const location = useLocation();
  const navigate = useNavigate({ from: overview });
  const router = useRouter();
  const navigating = useRouterState({ select: (state) => state.isLoading });
  const {
    data: { items, total, projectTotal },
  } = useSuspenseQuery(packagesOptions(project, search));
  const activeRow = useActiveBuildDetailsRow();
  useValidateBuildDetailsRow(
    (key) => items.some((item) => getPackageKey(item) === key),
    ownsPackageRow,
  );
  const intended = readPackageListSearch(location.search);
  const [draft, setDraft] = useState({ location, value: q });
  if (draft.location !== location) {
    setDraft({ location, value: intended.q });
  }
  const filter = draft.value;
  const timer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);
  useEffect(() => {
    const cancel = () => clearTimeout(timer.current);
    const unsubscribe = router.history.subscribe(cancel);
    return () => {
      unsubscribe();
      cancel();
    };
  }, [router]);

  function applyFilter(value: string) {
    clearTimeout(timer.current);
    const next = readPackageListSearch({ q: value });
    void navigate({
      search: packageListUrl(next),
      replace: true,
      resetScroll: false,
    });
  }

  const lastPage = Math.max(1, Math.ceil(total / pageSize));
  useEffect(() => {
    if (page > lastPage && !navigating) {
      void navigate({
        search: packageListUrl({ q, page: lastPage }),
        replace: true,
        resetScroll: false,
      });
    }
  }, [lastPage, navigate, navigating, page, q]);

  function goToPage(next: number) {
    clearTimeout(timer.current);
    void navigate({
      search: packageListUrl({ ...search, page: next }),
      resetScroll: false,
    });
  }

  const pages = [...new Set([1, page - 1, page, page + 1, lastPage])].filter(
    (number) => number >= 1 && number <= lastPage,
  );
  const hasStatus = !!results?.targets.length;
  const columns = useMemo(
    () => [
      {
        header: "Package",
        cell: ({ name }: PackageItem) => (
          <Link
            className="body-link"
            to="/package/show/$project/$package"
            params={{ project, package: name }}
          >
            {name}
          </Link>
        ),
      },
      { header: "Title", cell: ({ title }: PackageItem) => title },
      ...(results?.targets.length
        ? [
            {
              header: "Status",
              width: statusWidth,
              cell: ({ name }: PackageItem) => {
                const index = results.rowIndex.get(name);
                return (
                  <PackageBuildStatus
                    project={project}
                    row={index === undefined ? undefined : results.rows[index]}
                    targets={results.targets}
                  />
                );
              },
            },
          ]
        : []),
    ],
    [project, results],
  );

  return (
    <section className="core-panel browse-panel browse-packages">
      <div className="browse-panel-head">
        <h2 tabIndex={-1} data-create-return>
          Packages
        </h2>
        {projectTotal > 0 ? (
          <form
            role="search"
            aria-label="Packages"
            className="core-toolbar"
            onSubmit={(event) => {
              event.preventDefault();
              applyFilter(filter);
            }}
          >
            <label htmlFor="package-filter">Filter packages</label>
            <Input
              type="search"
              id="package-filter"
              className="browse-filter"
              value={filter}
              onChange={(event) => {
                const value = event.currentTarget.value;
                setDraft({ location, value });
                clearTimeout(timer.current);
                const trimmed = value.trim();
                if (!value) applyFilter(value);
                else if (trimmed !== intended.q) {
                  timer.current = setTimeout(() => applyFilter(value), 250);
                }
              }}
            />
            <span role="status" className="core-muted browse-status">
              {total} of {projectTotal}
            </span>
          </form>
        ) : (
          <p className="core-muted browse-empty">
            This project has no packages.
          </p>
        )}
        {projectTotal > 0 && total === 0 && (
          <p className="core-muted browse-empty">No matching packages.</p>
        )}
      </div>
      {items.length > 0 && (
        <VirtualTable
          key={JSON.stringify([q, page, pageSize])}
          label="Packages"
          data={items}
          columns={columns}
          minWidth={
            hasStatus
              ? `calc(min(20rem, 42cqi) + 10rem + ${statusWidth})`
              : "22rem"
          }
          expandable={
            results
              ? {
                  getKey: getPackageKey,
                  expandedKey: activeRow,
                  renderDetails: (item, wrap) => (
                    <InlineBuildDetails
                      rowKey={getPackageKey(item)}
                      wrap={wrap}
                    />
                  ),
                }
              : undefined
          }
        />
      )}
      {projectTotal > 0 && page <= lastPage && (
        <div className="core-toolbar browse-pager">
          <label className="core-toolbar">
            Packages per page
            <select
              value={pageSize}
              onChange={(event) => {
                const size = parsePackagePageSize(event.currentTarget.value);
                if (size === undefined) return;
                clearTimeout(timer.current);
                setUnsavedSize(
                  writePackagePageSize(size) ? undefined : { project, size },
                );
                void navigate({
                  search: packageListUrl(readPackageListSearch({ q: filter })),
                  resetScroll: false,
                });
              }}
            >
              {packagePageSizes.map((size) => (
                <option key={size} value={size}>
                  {size}
                </option>
              ))}
            </select>
          </label>
          <nav className="core-toolbar" aria-label="Package pages">
            <Button
              type="button"
              variant="outline"
              disabled={page === 1}
              onClick={() => goToPage(page - 1)}
            >
              Previous page
            </Button>
            {pages.map((number, index) => (
              <span key={number} className="browse-page-number">
                {index > 0 && number - pages[index - 1]! > 1 && (
                  <span aria-hidden="true">…</span>
                )}
                <Button
                  type="button"
                  variant={page === number ? "default" : "outline"}
                  aria-label={`Page ${number}`}
                  aria-current={page === number ? "page" : undefined}
                  onClick={() => {
                    if (number !== page) goToPage(number);
                  }}
                >
                  {number}
                </Button>
              </span>
            ))}
            <Button
              type="button"
              variant="outline"
              disabled={page === lastPage}
              onClick={() => goToPage(page + 1)}
            >
              Next page
            </Button>
          </nav>
        </div>
      )}
    </section>
  );
}

function ProjectFavorite({ project }: { project: string }) {
  const { identity, favorites, toggleFavorite, recordVisit } =
    useProjectShortcuts();
  const favorite = favorites.includes(project);
  const recordedProject = useRef<string>(undefined);
  useEffect(() => {
    // Resolving a session can finish a visit; switching identities must not
    // copy an already recorded visit to the new identity.
    if (identity === undefined || recordedProject.current === project) return;
    recordedProject.current = project;
    recordVisit(project);
  }, [identity, project, recordVisit]);
  return (
    <Button
      variant="outline"
      aria-pressed={favorite}
      disabled={identity === undefined}
      onClick={() => toggleFavorite(project)}
    >
      <Star aria-hidden="true" fill={favorite ? "currentColor" : "none"} />
      Favorite project
    </Button>
  );
}

export function ProjectOverviewPage() {
  const { project } = useParams({ from: "/project/show/$project" });
  const { data } = useSuspenseQuery(projectOptions(project));
  const { data: session } = useSession();
  const { data: yocto, isError: roleError } = useQuery(
    yoctoRoleOptions(project),
  );
  const role = roleError ? undefined : yocto?.role;
  const layer = isLayerProject(role);
  const composition = role === "composition";
  const results = useProjectResultsStream(project, !layer);
  const buildResults = layer ? undefined : results.data;
  const { data: config, isSuccess: configReadable } = useQuery({
    ...documentOptions(project, undefined, "yocto"),
    enabled: composition,
  });
  const {
    create_package,
    create_subproject,
    rebuild,
    delete: canDelete,
  } = data.permissions;
  const signedIn = Boolean(session?.user);
  const canCreatePackage = !layer && create_package;
  const canRebuild = !layer && !composition && rebuild;
  const showActions =
    composition ||
    (signedIn &&
      (canCreatePackage || create_subproject || canRebuild || canDelete));
  const root = useRef<HTMLDivElement>(null);
  useCreationReturnFocus(root, "overview");
  return (
    <div className="core-page core-browse" ref={root}>
      {(data.title || data.description || data.locked) && (
        <Card className="core-panel browse-intro" size="sm">
          <CardContent>
            {(data.title || data.locked) && (
              <div className="core-header">
                {data.title && <h2>{data.title}</h2>}
                {data.locked && (
                  <Badge variant="outline" className="browse-lock">
                    <LockKeyhole aria-hidden="true" />
                    This project is locked.
                  </Badge>
                )}
              </div>
            )}
            {data.description && (
              <p className="core-muted browse-description">
                {data.description}
              </p>
            )}
          </CardContent>
        </Card>
      )}
      {configReadable && isKirkstone(config.content) && (
        <p className="core-panel browse-note browse-note-warning">
          {kirkstoneAdvisory}
        </p>
      )}
      <ScmsyncStatus key={project} project={project} />
      {!layer && (
        <div className="tw:grid tw:justify-items-start tw:gap-1">
          <p className="tw:m-0">
            <Link
              className="body-link"
              to="/repositories/$project"
              params={{ project }}
              hash="flags"
            >
              Project Flags
            </Link>
          </p>
          <p className="core-muted tw:m-0">
            Manage Build, Publish, Use for build, and Debuginfo rules.
          </p>
        </div>
      )}
      <div className="core-toolbar">
        <ProjectFavorite key={project} project={project} />
        {composition && (
          <Link
            className={buttonVariants()}
            data-slot="button"
            to="/projects/$project/yocto-builds"
            params={{ project }}
          >
            Yocto Builds
          </Link>
        )}
        {signedIn && canCreatePackage && (
          <Link
            className={buttonVariants()}
            data-slot="button"
            data-create-trigger="package"
            to="/package/new/$project"
            params={{ project }}
          >
            <PackagePlus aria-hidden="true" />
            Create Package
          </Link>
        )}
        {signedIn && create_subproject && (
          <Link
            className={buttonVariants({ variant: "outline" })}
            data-slot="button"
            data-create-trigger="subproject"
            to="/project/new"
            search={{ namespace: project }}
          >
            <FolderPlus aria-hidden="true" />
            Create Subproject
          </Link>
        )}
        {showActions && signedIn && !composition && (
          <RebuildButton
            key={`rebuild/${project}`}
            project={project}
            canRebuild={canRebuild ?? false}
          />
        )}
        {showActions && signedIn && (
          <DeleteResourceDialog
            key={`delete/${project}`}
            project={project}
            canDelete={canDelete === true}
          />
        )}
      </div>
      <BuildStatusDetailsScope
        key={`build-details/${project}`}
        project={project}
        targets={buildResults?.targets}
        rows={buildResults?.rows}
      >
        <div
          className={
            layer ? "browse-stack" : "browse-overview project-overview"
          }
        >
          {!layer && (
            <Card className="core-panel browse-results" size="sm">
              <ProjectBuildResults project={project} stream={results} />
            </Card>
          )}
          <Packages key={project} project={project} results={buildResults} />
        </div>
      </BuildStatusDetailsScope>
    </div>
  );
}
