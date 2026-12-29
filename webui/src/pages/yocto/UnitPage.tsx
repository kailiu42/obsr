import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useParams } from "@tanstack/react-router";
import { useId, useState } from "react";
import { api, sessionOptions, unwrap, type Schema } from "../../api/client";
import { ProblemError } from "../../api/problem";
import { problemMessage } from "../../api/problemMessage";
import { yoctoPlansOptions } from "../../api/queries/yoctoPlans";
import { useSession } from "../../auth";
import { Pagination } from "../../components/Pagination";
import { Button } from "../../components/ui/button";
import { useClientPagination } from "../../pagination/usePagination";
import { UnitGraph, UnitLink } from "./UnitGraph";

const targetRoute = "/projects/$project/yocto-builds/$repository/$arch";
const unitRoute = `${targetRoute}/units/$unit` as const;
const plansPath = "/ui-api/v1/projects/{project}/yocto/plans";
const unitPath = `${plansPath}/{repo}/{arch}/units/{unit}` as const;
const sigdiffPath = `${unitPath}/sigdiff/{task}` as const;

type Target = { project: string; repository: string; arch: string };
type RouteParams = Target & { unit: string };
type Installed = Schema["YoctoInstalledPlan"];
type GuardedRead = <T>(
  signal: AbortSignal,
  request: () => Promise<T>,
) => Promise<T>;

function installedFor(plans: Schema["YoctoTargetPlan"][], target: Target) {
  return plans.find(
    (plan) =>
      plan.repository === target.repository && plan.arch === target.arch,
  )?.installed;
}

function accessLost(error: unknown) {
  return (
    error instanceof ProblemError &&
    (error.status === 401 ||
      error.status === 403 ||
      (error.status === 404 && error.code !== "unknown_sigdiff"))
  );
}

function sessionIdentity(session: Schema["Session"]) {
  return JSON.stringify([session.user?.login, session.expires_at]);
}

export function UnitPage() {
  const { project, repository, arch, unit } = useParams({ from: unitRoute });
  const session = useSession();
  const identity =
    session.data && !session.isError
      ? sessionIdentity(session.data)
      : undefined;

  return (
    <div className="tw:grid tw:gap-4 tw:min-w-0">
      <p>
        <Link
          className="body-link"
          to={targetRoute}
          params={{ project, repository, arch }}
        >
          Back to {repository} / {arch}
        </Link>
      </p>
      <h2 className="tw:break-all">
        Unit <code>{unit}</code>
      </h2>
      {session.isError ? (
        <p role="alert">{problemMessage(session.error)}</p>
      ) : identity === undefined ? (
        <p role="status">Checking session…</p>
      ) : (
        <UnitTarget
          key={JSON.stringify([identity, project, repository, arch, unit])}
          identity={identity}
          target={{ project, repository, arch, unit }}
        />
      )}
    </div>
  );
}

function UnitTarget({
  identity,
  target,
}: {
  identity: string;
  target: RouteParams;
}) {
  const [denied, setDenied] = useState<Error>();
  const client = useQueryClient();
  const options = yoctoPlansOptions(target.project, identity);
  const plans = useQuery({
    ...options,
    enabled: !denied,
    refetchOnMount: "always",
    refetchInterval: (query) =>
      denied || accessLost(query.state.error) ? false : 5_000,
    refetchOnWindowFocus: (query) => !denied && !accessLost(query.state.error),
    refetchOnReconnect: (query) => !denied && !accessLost(query.state.error),
  });
  const installed = plans.data && installedFor(plans.data, target);
  const error = denied ?? plans.error;
  if (error) {
    return (
      <>
        <p role="alert">Unit unavailable: {problemMessage(error)}</p>
        {!accessLost(error) && (
          <Button type="button" onClick={() => void plans.refetch()}>
            Retry installed plan
          </Button>
        )}
      </>
    );
  }
  if (plans.isPending || (plans.isFetching && !plans.isFetchedAfterMount)) {
    return <p role="status">Checking installed plan…</p>;
  }
  if (!installed) return <p>No visible installed plan for this target.</p>;

  return (
    <InstalledUnit
      key={`${installed.id}:${installed.generation}`}
      target={target}
      identity={identity}
      installed={installed}
      onDenied={(error) => {
        setDenied(error);
        void client.invalidateQueries({
          queryKey: options.queryKey,
          exact: true,
          refetchType: "none",
        });
      }}
      recheckPlan={() => void plans.refetch()}
    />
  );
}

function InstalledUnit({
  target,
  identity,
  installed,
  onDenied,
  recheckPlan,
}: {
  target: RouteParams;
  identity: string;
  installed: Installed;
  onDenied: (error: Error) => void;
  recheckPlan: () => void;
}) {
  const [moved, setMoved] = useState(false);
  const client = useQueryClient();
  const { project, repository, arch, unit } = target;
  const path = { project, repo: repository, arch, unit };
  const scope = [
    "yocto-unit",
    identity,
    project,
    repository,
    arch,
    unit,
    installed.id,
    installed.generation,
  ] as const;
  const plansKey = yoctoPlansOptions(project, identity).queryKey;

  async function read<T>(signal: AbortSignal, request: () => Promise<T>) {
    function checkScope() {
      signal.throwIfAborted();
      const current = client.getQueryData(sessionOptions.queryKey);
      if (!current || sessionIdentity(current) !== identity) {
        throw new DOMException("The session changed.", "AbortError");
      }
      const plans = client.getQueryData(plansKey);
      const observed = plans && installedFor(plans, target);
      if (
        observed?.id !== installed.id ||
        observed.generation !== installed.generation
      ) {
        throw new DOMException("The installed plan changed.", "AbortError");
      }
    }

    async function checkPlan() {
      checkScope();
      // Unit endpoints always resolve the current plan. Read the identity
      // after each request, without reusing an earlier in-flight list read.
      const current = installedFor(
        unwrap(
          await api.GET(plansPath, {
            params: { path: { project } },
            signal,
            cache: "no-store",
          }),
        ),
        target,
      );
      checkScope();
      if (
        current?.id !== installed.id ||
        current.generation !== installed.generation
      ) {
        setMoved(true);
        recheckPlan();
        throw new DOMException("The installed plan changed.", "AbortError");
      }
    }

    checkScope();
    try {
      const result = await request().then(
        (data) => ({ data }),
        (error: unknown) => {
          if (error instanceof ProblemError && error.status === 404)
            return { error };
          throw error;
        },
      );
      await checkPlan();
      if ("error" in result) throw result.error;
      return result.data;
    } catch (error) {
      checkScope();
      if (error instanceof Error && accessLost(error)) onDenied(error);
      throw error;
    }
  }

  const detail = useQuery({
    queryKey: [...scope, "detail"],
    queryFn: ({ signal }) =>
      read(signal, async () =>
        unwrap(await api.GET(unitPath, { params: { path }, signal })),
      ),
    staleTime: Infinity,
    gcTime: 0,
    retry: false,
  });
  const pageScope = JSON.stringify(scope);
  const causes = useClientPagination(
    detail.data?.reason?.direct ?? [],
    pageScope,
  );
  const appends = useClientPagination(detail.data?.appends ?? [], pageScope);
  const tasks = useClientPagination(
    detail.data?.sigdiff_tasks ?? [],
    pageScope,
  );
  const reverseDeps = useClientPagination(
    detail.data?.reverse_dependencies?.units ?? [],
    pageScope,
  );

  if (moved)
    return <p role="status">The installed plan changed. Refreshing…</p>;
  if (detail.isError) {
    return (
      <>
        <p role="alert">Could not load unit: {problemMessage(detail.error)}</p>
        <Button type="button" onClick={() => void detail.refetch()}>
          Retry unit
        </Button>
      </>
    );
  }
  if (!detail.data) return <p role="status">Loading unit attribution…</p>;

  const { data } = detail;
  return (
    <>
      <p className="browse-note">
        Installed plan generation {installed.generation}
      </p>
      <section aria-labelledby="yocto-unit-attribution">
        <h3 id="yocto-unit-attribution">Attribution</h3>
        <dl className="tw:grid tw:gap-x-4 tw:gap-y-1 tw:sm:grid-cols-[max-content_minmax(0,1fr)]">
          <dt>Status</dt>
          <dd>{data.status ?? "Unknown"}</dd>
          <dt>Recipe</dt>
          <dd>
            <code className="tw:break-all">{data.pn}</code>
          </dd>
          <dt>Source layer</dt>
          <dd>{data.layer}</dd>
          <dt>Recipe path</dt>
          <dd>
            <code className="tw:break-all">{data.recipe_path}</code>
          </dd>
          <dt>Source commit</dt>
          <dd>
            <code className="tw:break-all">{data.commit}</code>
          </dd>
          <dt>Root cause</dt>
          <dd>
            {data.reason?.root_unit ? (
              <UnitLink target={target} unit={data.reason.root_unit} />
            ) : (
              "Not recorded"
            )}
          </dd>
          <dt>Origin</dt>
          <dd>{data.reason?.origin ?? "Not recorded"}</dd>
          <dt>Current signature</dt>
          <dd>
            <code className="tw:break-all">{data.signature}</code>
          </dd>
          <dt>Last successful signature</dt>
          <dd>
            {data.last_success_signature ? (
              <code className="tw:break-all">
                {data.last_success_signature}
              </code>
            ) : (
              "Not recorded"
            )}
          </dd>
        </dl>
        <h4>Direct causes</h4>
        {data.reason?.direct.length ? (
          <ol>
            {causes.items.map((cause, index) => (
              <li key={index}>
                {cause.kind === "variable" ? (
                  <>
                    Variable <code>{cause.name}</code>
                  </>
                ) : cause.kind === "file" ? (
                  <>
                    File <code className="tw:break-all">{cause.path}</code> in{" "}
                    {cause.layer}
                  </>
                ) : (
                  <>
                    Dependency <UnitLink target={target} unit={cause.unit} />
                  </>
                )}
              </li>
            ))}
          </ol>
        ) : (
          <p>No direct causes were recorded.</p>
        )}
        {data.reason?.direct.length ? (
          <Pagination {...causes.pagination} label="Direct causes" />
        ) : null}
      </section>
      <section aria-labelledby="yocto-unit-appends">
        <h3 id="yocto-unit-appends">Effective appends</h3>
        {data.appends.length ? (
          <div
            className="core-scroll"
            tabIndex={0}
            role="region"
            aria-label="Effective appends"
          >
            <table className="core-table">
              <caption className="tw:sr-only">Effective appends</caption>
              <thead>
                <tr>
                  <th scope="col">Path</th>
                  <th scope="col">Layer</th>
                  <th scope="col">Commit</th>
                </tr>
              </thead>
              <tbody>
                {appends.items.map(({ path, layer, commit }) => (
                  <tr key={JSON.stringify([layer, commit, path])}>
                    <th scope="row">
                      <code>{path}</code>
                    </th>
                    <td>{layer}</td>
                    <td>
                      <code>{commit}</code>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <p>No appends apply to this unit.</p>
        )}
        {data.appends.length > 0 && (
          <Pagination {...appends.pagination} label="Effective appends" />
        )}
      </section>
      <section aria-labelledby="yocto-unit-sigdiff">
        <h3 id="yocto-unit-sigdiff">Task signature differences</h3>
        {data.sigdiff_tasks?.length ? (
          <ul className="tw:grid tw:gap-2">
            {tasks.items.map((task) => (
              <li key={task}>
                <TaskDiff task={task} path={path} scope={scope} read={read} />
              </li>
            ))}
          </ul>
        ) : (
          <p>No task signature differences are available.</p>
        )}
        {data.sigdiff_tasks?.length ? (
          <Pagination
            {...tasks.pagination}
            label="Task signature differences"
          />
        ) : null}
      </section>
      <section aria-labelledby="yocto-unit-impact">
        <h3 id="yocto-unit-impact">Reverse dependencies</h3>
        <p>
          These units depend on <code>{unit}</code>.
        </p>
        {data.reverse_dependencies ? (
          <>
            <p>
              Loaded {data.reverse_dependencies.units.length} of{" "}
              {data.reverse_dependencies.count}.
            </p>
            <ul>
              {reverseDeps.items.map((neighbor) => (
                <li key={neighbor}>
                  <UnitLink target={target} unit={neighbor} />
                </li>
              ))}
            </ul>
            <Pagination
              {...reverseDeps.pagination}
              label="Reverse dependencies"
            />
          </>
        ) : (
          <p>Reverse dependencies are not available.</p>
        )}
      </section>
      <UnitGraph target={target} unit={unit} scope={scope} read={read} />
    </>
  );
}

function TaskDiff({
  task,
  path,
  scope,
  read,
}: {
  task: string;
  path: { project: string; repo: string; arch: string; unit: string };
  scope: readonly unknown[];
  read: GuardedRead;
}) {
  const id = useId();
  const [open, setOpen] = useState(false);
  const diff = useQuery({
    queryKey: [...scope, "sigdiff", task],
    enabled: open,
    queryFn: ({ signal }) =>
      read(signal, async () =>
        unwrap(
          await api.GET(sigdiffPath, {
            params: { path: { ...path, task } },
            signal,
          }),
        ),
      ),
    staleTime: Infinity,
    gcTime: 0,
    retry: false,
  });
  return (
    <>
      <Button
        type="button"
        variant="outline"
        size="sm"
        aria-controls={id}
        aria-expanded={open}
        aria-label={`${open ? "Hide" : "Show"} signature difference for ${task}`}
        onClick={() => setOpen(!open)}
      >
        <code>{task}</code>
      </Button>
      <div id={id} hidden={!open}>
        {open && diff.isFetching && (
          <p role="status">Loading signature difference…</p>
        )}
        {open && diff.isError && (
          <>
            <p role="alert">{problemMessage(diff.error)}</p>
            <Button type="button" onClick={() => void diff.refetch()}>
              Retry signature difference
            </Button>
          </>
        )}
        {open && diff.isSuccess && (
          <>
            {diff.data.truncated && (
              <p>
                Signature difference truncated ({diff.data.bytes} bytes
                originally).
              </p>
            )}
            {diff.data.text ? (
              <pre className="tw:whitespace-pre-wrap tw:break-all">
                {diff.data.text}
              </pre>
            ) : (
              <p>The signature difference is empty.</p>
            )}
          </>
        )}
      </div>
    </>
  );
}
