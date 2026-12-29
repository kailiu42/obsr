import {
  useIsMutating,
  useMutation,
  useMutationState,
  useQuery,
  useQueryClient,
} from "@tanstack/react-query";
import { Link, useParams } from "@tanstack/react-router";
import {
  useCallback,
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
} from "react";
import { api, sessionOptions, unwrap, type Schema } from "../../api/client";
import { keys } from "../../api/keys";
import {
  invalidatePermissions,
  problemMessage,
} from "../../api/problemMessage";
import {
  isYoctoAccessError,
  yoctoPlanOptions,
  yoctoPlansOptions,
  yoctoUnitsOptions,
} from "../../api/queries/yoctoPlans";
import { useSession } from "../../auth";
import { useYoctoBuildStream } from "../../build/useYoctoBuildStream";
import { Pagination } from "../../components/Pagination";
import { Button, buttonVariants } from "../../components/ui/button";
import { pageSizes } from "../../pagination/pageSizePreference";
import {
  useClientPagination,
  useCursorPagination,
} from "../../pagination/usePagination";
import { kirkstoneAdvisory } from "../project/yoctoRelease";
import { CompositionCheckEditor } from "./CompositionCheckEditor";

const targetsRoute = "/projects/$project/yocto-builds";
const targetRoute = `${targetsRoute}/$repository/$arch` as const;
const unitRoute = `${targetRoute}/units/$unit` as const;
const updateInterval = 5_000;
const percent = new Intl.NumberFormat(undefined, {
  style: "percent",
  maximumFractionDigits: 1,
});

type Target = { project: string; repository: string; arch: string };
type TargetPlan = Schema["YoctoTargetPlan"];
type Unit = Schema["YoctoPlanUnit"];
type Jobs = Schema["YoctoBuildSnapshot"]["jobs"];
type Requested = Schema["YoctoRequestedPlan"];
type UnitAction = { kind: "rebuild" | "abort"; row: Unit };
type PendingControl = {
  action: UnitAction;
  jobs: Jobs | undefined;
  observed: boolean;
};

function sameTarget(
  a: Pick<Target, "repository" | "arch">,
  b: Pick<Target, "repository" | "arch">,
) {
  return a.repository === b.repository && a.arch === b.arch;
}

function requestState(request: Requested, target: TargetPlan | undefined) {
  if (target?.installed && target.installed.generation >= request.generation) {
    return target.phase === "failed" ? "failed" : "installed";
  }
  return "waiting";
}

function activeUnit(row: Unit) {
  return row.status === "building" || row.status === "scheduled";
}

function usePlanRequests(project: string, sessionKey: string) {
  const client = useQueryClient();
  const options = yoctoPlansOptions(project, sessionKey);
  const mutationKey = ["request-yocto-plan", sessionKey, project];
  const mutation = useMutation({
    mutationKey,
    async mutationFn(body: Schema["YoctoPlanScope"]) {
      const session = await client.ensureQueryData(sessionOptions);
      if (!session.csrf_token)
        throw new Error("Sign in again to request a plan.");
      return unwrap(
        await api.POST("/ui-api/v1/projects/{project}/yocto/plans", {
          params: {
            path: { project },
            header: { "X-CSRF-Token": session.csrf_token },
          },
          body,
        }),
      );
    },
    async onSuccess() {
      await client.invalidateQueries({
        queryKey: options.queryKey,
        exact: true,
      });
    },
    onError(error) {
      invalidatePermissions(error, project);
    },
  });
  const accepted = useMutationState({
    filters: { mutationKey, exact: true, status: "success" },
    select: (entry) => entry.state.data as Requested[],
  });
  const requests = new Map<string, Requested>();
  for (const entries of accepted) {
    for (const entry of entries) {
      const key = JSON.stringify([entry.repository, entry.arch]);
      if ((requests.get(key)?.generation ?? -1) < entry.generation)
        requests.set(key, entry);
    }
  }
  const submitting = useIsMutating({ mutationKey, exact: true }) > 0;
  return { requests: [...requests.values()], mutation, submitting };
}

function useCompositionPermissions(project: string, sessionKey: string) {
  const session = useSession();
  const detail = useQuery({
    queryKey: [...keys.project(project), sessionKey],
    queryFn: async ({ signal }) =>
      unwrap(
        await api.GET("/ui-api/v1/projects/{project}", {
          params: { path: { project } },
          signal,
        }),
      ),
    enabled: !!session.data?.user,
    refetchOnMount: "always",
    retry: false,
  });
  const permissions =
    !!session.data?.user &&
    !session.isError &&
    detail.isFetchedAfterMount &&
    detail.isSuccess &&
    !detail.data.locked
      ? detail.data.permissions
      : undefined;
  return {
    canWrite: !!permissions?.rebuild,
    mayEdit: !!permissions?.edit_meta,
    refreshPermissions: async () => {
      const latest = await detail.refetch();
      return latest.isSuccess
        ? !latest.data.locked && latest.data.permissions.edit_meta
        : undefined;
    },
  };
}

function TargetPhase({ target }: { target: TargetPlan }) {
  const phase = {
    idle: target.installed ? "Plan installed" : "No installed plan",
    resolving: "Resolving sources",
    planning: "Planning",
    failed: "Planning failed",
  }[target.phase];
  return (
    <>
      {phase}
      {target.state && <> · Build: {target.state}</>}
      {target.installed && (
        <> · Installed generation {target.installed.generation}</>
      )}
      {target.requested_generation > (target.installed?.generation ?? 0) && (
        <> · Requested generation {target.requested_generation}</>
      )}
    </>
  );
}

function RequestResult({
  request,
  target,
}: {
  request: Requested;
  target?: TargetPlan;
}) {
  const state = requestState(request, target);
  return (
    <p role="status">
      {state === "waiting" &&
        `Request accepted. Waiting for generation ${request.generation}.`}
      {state === "failed" &&
        `Planning failed for ${request.repository} / ${request.arch}.`}
      {state === "installed" &&
        `Plan generation ${target?.installed?.generation} installed.`}
    </p>
  );
}

function Targets({
  project,
  sessionKey,
}: {
  project: string;
  sessionKey: string;
}) {
  const { canWrite, mayEdit, refreshPermissions } = useCompositionPermissions(
    project,
    sessionKey,
  );
  const { requests, mutation, submitting } = usePlanRequests(
    project,
    sessionKey,
  );
  const { denial, deny } = useAccessRevocation(project, sessionKey);
  const query = useQuery({
    ...yoctoPlansOptions(project, sessionKey),
    enabled: !denial,
    refetchOnMount: "always",
    refetchInterval(query) {
      if (isYoctoAccessError(query.state.error)) return false;
      const rows = query.state.data;
      return rows?.some(
        (row) => row.phase === "planning" || row.phase === "resolving",
      ) ||
        requests.some(
          (request) =>
            requestState(
              request,
              rows?.find((row) => sameTarget(row, request)),
            ) === "waiting",
        )
        ? updateInterval
        : false;
    },
  });
  const accessError = query.error;
  const targets = useClientPagination(
    query.data ?? [],
    JSON.stringify([project, sessionKey]),
  );
  useEffect(() => {
    if (!denial && accessError && isYoctoAccessError(accessError))
      deny(accessError);
  }, [accessError, denial, deny]);
  const waiting = requests.some(
    (request) =>
      requestState(
        request,
        query.data?.find((row) => sameTarget(row, request)),
      ) === "waiting",
  );
  return (
    <div className="tw:min-w-0 tw:space-y-5">
      <h2 className="tw:text-2xl tw:font-semibold">Yocto build targets</h2>
      <p className="tw:text-muted-foreground">
        Choose a repository and architecture in {project}.
      </p>
      {denial || query.isError ? (
        <p role="alert">{problemMessage(denial ?? query.error)}</p>
      ) : !query.isFetchedAfterMount || !query.data ? (
        <p role="status">Loading build targets…</p>
      ) : !query.data.length ? (
        <>
          <p>No Yocto build targets are configured.</p>
          <CompositionCheckEditor
            project={project}
            mayEdit={mayEdit}
            refreshPermissions={refreshPermissions}
          />
        </>
      ) : (
        <>
          {canWrite && (
            <div className="tw:space-y-2">
              <Button
                disabled={submitting || waiting}
                onClick={() => mutation.mutate({})}
              >
                Request plan
              </Button>
              <p className="tw:text-sm tw:text-muted-foreground">
                Request planning for all targets. The scheduler can dispatch
                builds when needed.
              </p>
            </div>
          )}
          {mutation.isError && (
            <p role="alert">{problemMessage(mutation.error)}</p>
          )}
          <ul className="tw:divide-y tw:rounded-md tw:border">
            {targets.items.map((target) => {
              const request = requests.find((item) => sameTarget(item, target));
              return (
                <li
                  key={JSON.stringify([target.repository, target.arch])}
                  className="tw:space-y-1 tw:p-4"
                >
                  <Link
                    className="tw:font-semibold tw:underline"
                    to={targetRoute}
                    params={{
                      project,
                      repository: target.repository,
                      arch: target.arch,
                    }}
                  >
                    {target.repository} / {target.arch}
                  </Link>
                  <p className="tw:text-sm tw:text-muted-foreground">
                    <TargetPhase target={target} />
                  </p>
                  {request && (
                    <RequestResult request={request} target={target} />
                  )}
                </li>
              );
            })}
          </ul>
          <Pagination {...targets.pagination} label="Build targets" />
        </>
      )}
    </div>
  );
}

function useAccessRevocation(project: string, sessionKey: string) {
  const client = useQueryClient();
  const [denial, deny] = useState<Error>();
  useEffect(() => {
    if (!denial) return;
    client.removeQueries({
      queryKey: yoctoPlansOptions(project, sessionKey).queryKey,
    });
    client.removeQueries({
      queryKey: [...keys.project(project), sessionKey],
      exact: true,
    });
  }, [client, denial, project, sessionKey]);
  return { denial, deny };
}

function BuildTarget({
  target,
  sessionKey,
}: {
  target: Target;
  sessionKey: string;
}) {
  const { project, repository, arch } = target;
  const client = useQueryClient();
  const { canWrite, mayEdit, refreshPermissions } = useCompositionPermissions(
    project,
    sessionKey,
  );
  const { requests, mutation, submitting } = usePlanRequests(
    project,
    sessionKey,
  );
  const request = requests.find((item) => sameTarget(item, target));
  const { denial, deny } = useAccessRevocation(project, sessionKey);
  const query = useQuery({
    ...yoctoPlansOptions(project, sessionKey),
    enabled: !denial,
    refetchOnMount: "always",
    refetchInterval: (query) =>
      isYoctoAccessError(query.state.error) ? false : updateInterval,
  });
  const row =
    !denial && !query.isError && query.isFetchedAfterMount
      ? query.data?.find((item) => sameTarget(item, target))
      : undefined;
  const plan = row?.installed?.id;
  const selected = useMemo(
    () =>
      plan === undefined ? undefined : { project, repository, arch, plan },
    [project, repository, arch, plan],
  );
  const refresh = useCallback(() => {
    void client.invalidateQueries({
      queryKey: yoctoPlansOptions(project, sessionKey).queryKey,
    });
  }, [client, project, sessionKey]);
  const stream = useYoctoBuildStream(selected, sessionKey, refresh);
  const accessError = isYoctoAccessError(query.error)
    ? query.error
    : stream.error;
  useEffect(() => {
    if (!denial && accessError && isYoctoAccessError(accessError))
      deny(accessError);
  }, [accessError, denial, deny]);
  const streamDenied = isYoctoAccessError(stream.error);
  const snapshot =
    stream.snapshot?.plan_id === plan ? stream.snapshot : undefined;
  const waiting = !!request && requestState(request, row) === "waiting";

  return (
    <div className="tw:min-w-0 tw:space-y-6">
      <Link
        className="tw:text-sm tw:underline"
        to={targetsRoute}
        params={{ project }}
      >
        Yocto build targets
      </Link>
      <header className="tw:space-y-2">
        <h2 className="tw:break-words tw:text-2xl tw:font-semibold">
          {repository} / {arch}
        </h2>
        <p className="tw:text-muted-foreground">{project}</p>
        {row && !query.isError && !streamDenied && (
          <p>
            <TargetPhase target={row} />
          </p>
        )}
      </header>
      {denial || query.isError || streamDenied ? (
        <p role="alert">
          {problemMessage(denial ?? query.error ?? stream.error)}
        </p>
      ) : !query.isFetchedAfterMount || !query.data ? (
        <p role="status">Loading build target…</p>
      ) : !row ? (
        <p role="alert">This Yocto build target is not available.</p>
      ) : (
        <>
          {canWrite && (
            <div className="tw:space-y-2">
              <Button
                onClick={() => mutation.mutate({ repository, arch })}
                disabled={submitting || waiting}
              >
                Build target
              </Button>
              <p className="tw:text-sm tw:text-muted-foreground">
                Request planning for this target. The scheduler dispatches
                builds as needed.
              </p>
            </div>
          )}
          {mutation.isError && (
            <p role="alert">{problemMessage(mutation.error)}</p>
          )}
          {request && <RequestResult request={request} target={row} />}
          <CompositionCheckEditor
            project={project}
            mayEdit={mayEdit}
            refreshPermissions={refreshPermissions}
          />
          {plan === undefined ? (
            <p>No plan has been installed for this target.</p>
          ) : (
            <>
              {stream.status === "polling" && (
                <p role="status">
                  Live updates disconnected. Checking for updates periodically.
                </p>
              )}
              {stream.status === "unavailable" && (
                <p role="status">Live build updates are unavailable.</p>
              )}
              <InstalledPlan
                onDenied={deny}
                key={plan}
                target={target}
                sessionKey={sessionKey}
                planId={plan}
                canWrite={canWrite}
                snapshot={snapshot}
                refresh={refresh}
                refreshBuild={stream.refresh}
              />
            </>
          )}
        </>
      )}
    </div>
  );
}

function PlanSummary({
  plan,
  snapshot,
}: {
  plan: Schema["YoctoPlanDetail"];
  snapshot?: Schema["YoctoBuildSnapshot"];
}) {
  const { context } = plan;
  const cache = snapshot?.cache;
  const layers = useClientPagination(context.layers);
  const roots = useClientPagination(plan.root_groups);
  const waves = useClientPagination(plan.waves);
  const jobs = useMemo(
    () =>
      new Map(
        snapshot?.jobs.map((job) => [`${job.job_id}:${job.attempt}`, job]),
      ),
    [snapshot?.jobs],
  );
  return (
    <>
      <section className="tw:space-y-3 tw:border-t tw:pt-4">
        <h3 className="tw:text-lg tw:font-semibold">
          Installed plan #{plan.id}
        </h3>
        <p>
          Generation {plan.generation} ·{" "}
          <time dateTime={plan.created_at}>{plan.created_at}</time>
        </p>
        {plan.failure && (
          <p role="alert">
            Planning failed ({plan.failure.code}): {plan.failure.message}
          </p>
        )}
        {context.release === "kirkstone" && <p>{kirkstoneAdvisory}</p>}
        <dl className="tw:grid tw:grid-cols-[max-content_minmax(0,1fr)] tw:gap-x-4 tw:gap-y-1 tw:text-sm">
          <dt>Release</dt>
          <dd>{context.release}</dd>
          <dt>Machine</dt>
          <dd>{context.machine}</dd>
          <dt>Distribution</dt>
          <dd>{context.distro}</dd>
          <dt>Targets</dt>
          <dd className="tw:break-words">{context.targets.join(", ")}</dd>
          <dt>BitBake</dt>
          <dd className="tw:break-all">
            {context.bitbake.project} <code>{context.bitbake.commit}</code>
          </dd>
          <dt>Configuration</dt>
          <dd>Revision {context.config_rev}</dd>
        </dl>
        <h4 className="tw:font-semibold">Layers in plan order</h4>
        <ol
          className="tw:list-decimal tw:space-y-1 tw:pl-6"
          start={(layers.page - 1) * layers.pageSize + 1}
        >
          {layers.items.map((layer) => (
            <li
              key={JSON.stringify([layer.project, layer.commit])}
              className="tw:break-all"
            >
              {layer.project} <code className="tw:text-sm">{layer.commit}</code>
            </li>
          ))}
        </ol>
        {context.layers.length > pageSizes[0] && (
          <Pagination {...layers.pagination} label="Plan layers" />
        )}
        {plan.status_counts && (
          <p>
            Unit status:{" "}
            {Object.entries(plan.status_counts)
              .map(([code, count]) => `${count} ${code}`)
              .join(", ") || "No statuses reported"}
          </p>
        )}
        {plan.root_groups.length > 0 && (
          <div className="tw:space-y-1">
            <h4 className="tw:font-semibold">Root causes</h4>
            <ul className="tw:list-disc tw:pl-6">
              {roots.items.map(({ root_unit, origin, affected }) => (
                <li
                  className="tw:break-words"
                  key={JSON.stringify([root_unit, origin])}
                >
                  {root_unit ?? "Unknown root"}
                  {origin && ` (${origin})`}: {affected} affected
                </li>
              ))}
            </ul>
            {plan.root_groups.length > pageSizes[0] && (
              <Pagination {...roots.pagination} label="Root causes" />
            )}
          </div>
        )}
      </section>
      <section className="tw:space-y-3 tw:border-t tw:pt-4">
        <h3 className="tw:text-lg tw:font-semibold">Dispatch and settlement</h3>
        <p>
          {snapshot
            ? snapshot.dispatched
              ? "Build dispatched."
              : "Build not dispatched."
            : "Dispatch status unknown."}
        </p>
        <p>
          Shared-state cache:{" "}
          {cache
            ? `${percent.format(cache.ratio)} (${cache.hits} hits / ${cache.queries} queries)`
            : "unknown (no cache samples available)"}
        </p>
        {plan.waves.length === 0 && <p>No build waves reported.</p>}
        {waves.items.map((wave) => (
          <div
            key={wave.plan_id}
            className="tw:space-y-1 tw:rounded-md tw:border tw:p-3"
          >
            <h4 className="tw:font-semibold">
              Wave #{wave.plan_id} · Generation {wave.generation}
            </h4>
            <p>
              {wave.settled_units} / {wave.total_units} units settled ·{" "}
              {wave.settled_jobs} / {wave.dispatched_jobs ?? "unknown"} jobs
              settled
            </p>
            {wave.retention !== "complete" && (
              <p className="tw:text-sm tw:text-muted-foreground">
                {wave.retention === "unknown"
                  ? "Job retention unknown."
                  : "Some or all job records were pruned."}
              </p>
            )}
            <WaveJobs
              wave={wave}
              liveJobs={wave.plan_id === snapshot?.plan_id ? jobs : undefined}
            />
          </div>
        ))}
        {plan.waves.length > pageSizes[0] && (
          <Pagination {...waves.pagination} label="Build waves" />
        )}
      </section>
    </>
  );
}

function WaveJobs({
  wave,
  liveJobs,
}: {
  wave: Schema["YoctoPlanDetail"]["waves"][number];
  liveJobs?: ReadonlyMap<string, Jobs[number]>;
}) {
  const { items, pagination } = useClientPagination(wave.jobs);
  return (
    <>
      <ul className="tw:list-disc tw:pl-5 tw:text-sm">
        {items.map((job) => {
          const key = `${job.job_id}:${job.attempt}`;
          const live = liveJobs?.get(key);
          return (
            <li key={key}>
              Job {job.job_id}, attempt {job.attempt}: {job.mode}
              {job.mode_reason && ` (${job.mode_reason})`} ·{" "}
              {live?.state ?? job.state}
              {live?.cancel_requested && " · Cancellation requested"}
            </li>
          );
        })}
      </ul>
      {wave.jobs.length > pageSizes[0] && (
        <Pagination {...pagination} label={`Wave ${wave.plan_id} jobs`} />
      )}
    </>
  );
}

function ControlConfirmation({
  action,
  target,
  dismiss,
  submit,
}: {
  action: UnitAction;
  target: Target;
  dismiss: () => void;
  submit: (action: UnitAction) => void;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  const cancel = useRef<HTMLButtonElement>(null);
  const id = useId();
  useEffect(() => {
    const element = dialog.current;
    if (element && !element.open) {
      element.showModal();
      cancel.current?.focus();
    }
  }, []);
  const abort = action.kind === "abort";
  const name = abort ? "Abort build" : "Rebuild unit";
  return (
    <dialog
      ref={dialog}
      onClose={dismiss}
      aria-labelledby={`${id}-title`}
      aria-describedby={`${id}-description`}
      className="tw:m-auto tw:max-w-[min(30rem,calc(100vw-2rem))] tw:overscroll-contain tw:rounded-lg tw:border tw:bg-background tw:p-6 tw:text-foreground tw:shadow-lg tw:backdrop:overflow-hidden tw:backdrop:overscroll-contain tw:backdrop:bg-black/50"
    >
      <h1 id={`${id}-title`} className="tw:text-lg tw:font-semibold">
        {name}
      </h1>
      <p id={`${id}-description`} className="tw:mt-2 tw:break-words">
        {abort ? (
          <>
            Cancel the entire BitBake job containing{" "}
            <strong>{action.row.unit}</strong>. Other units in that job will
            also be cancelled.
          </>
        ) : (
          <>
            Rebuild <strong>{action.row.unit}</strong> without using
            shared-state cache (sstate) for <strong>{action.row.pn}</strong>.
          </>
        )}{" "}
        Target: {target.repository} / {target.arch}.
      </p>
      <form
        method="dialog"
        className="tw:mt-5 tw:flex tw:flex-wrap tw:justify-end tw:gap-2"
      >
        <button
          ref={cancel}
          className={buttonVariants({ variant: "outline" })}
          type="submit"
        >
          Cancel
        </button>
        <Button
          type="button"
          variant={abort ? "destructive" : "default"}
          onClick={() => {
            dialog.current?.close();
            submit(action);
          }}
        >
          {name}
        </Button>
      </form>
    </dialog>
  );
}

function InstalledPlan({
  target,
  sessionKey,
  planId,
  canWrite,
  snapshot,
  refresh,
  refreshBuild,
  onDenied,
}: {
  target: Target;
  sessionKey: string;
  planId: number;
  canWrite: boolean;
  snapshot?: Schema["YoctoBuildSnapshot"];
  refresh: () => void;
  refreshBuild: () => void;
  onDenied: (error: Error) => void;
}) {
  const client = useQueryClient();
  const [all, setAll] = useState(false);
  const { cursor, pageSize, getPagination } = useCursorPagination(
    JSON.stringify([
      target.project,
      target.repository,
      target.arch,
      sessionKey,
      planId,
      all,
    ]),
  );
  const [confirm, setConfirm] = useState<UnitAction>();
  const [accepted, setAccepted] = useState<PendingControl[]>([]);
  const id = useId();
  const details = useQuery(yoctoPlanOptions(target, sessionKey, planId));
  const units = useQuery({
    ...yoctoUnitsOptions(target, sessionKey, planId, cursor, pageSize),
    enabled: details.isSuccess && !details.data.failure,
  });
  const jobs = snapshot?.jobs;
  const progressByUnit = useMemo(() => {
    const byUnit = new Map<string, Jobs[number]>();
    for (const job of jobs ?? []) {
      if (job.progress && !job.cancel_requested)
        byUnit.set(job.progress.unit, job);
    }
    return byUnit;
  }, [jobs]);
  function observed(control: PendingControl) {
    if (control.observed) return false;
    const { action } = control;
    const row = units.data?.units.find((unit) => unit.unit === action.row.unit);
    if (row && row.status !== action.row.status) return true;
    if (action.kind === "rebuild") {
      const job = progressByUnit.get(action.row.unit);
      return (
        !!job &&
        control.jobs !== undefined &&
        !control.jobs.some(
          (prior) =>
            prior.job_id === job.job_id && prior.attempt === job.attempt,
        )
      );
    }
    const baseline = control.jobs?.find(
      (job) => job.progress?.unit === action.row.unit,
    );
    return (
      !!baseline &&
      !!jobs?.some(
        (job) =>
          job.job_id === baseline.job_id &&
          job.attempt === baseline.attempt &&
          job.cancel_requested,
      )
    );
  }
  if (accepted.some(observed)) {
    setAccepted(
      accepted.map((control) =>
        observed(control) ? { ...control, observed: true } : control,
      ),
    );
  }
  const pending = accepted.some((control) => !control.observed);

  const control = useMutation({
    async mutationFn({ action }: PendingControl) {
      const session = await client.ensureQueryData(sessionOptions);
      if (!session.csrf_token)
        throw new Error("Sign in again to change a build.");
      const { project, repository, arch } = target;
      const header = { "X-CSRF-Token": session.csrf_token };
      if (action.kind === "rebuild") {
        await api.POST("/ui-api/v1/projects/{project}/rebuild", {
          params: { path: { project }, header },
          body: { repository, arch, packages: [action.row.unit] },
        });
      } else {
        await api.POST(
          "/ui-api/v1/projects/{project}/packages/{package}/abortbuild",
          {
            params: { path: { project, package: action.row.unit }, header },
            body: { repository, arch },
          },
        );
      }
    },
    onSuccess(_response, acceptedControl) {
      setAccepted((controls) => [
        ...controls.filter(
          ({ action }) =>
            action.kind !== acceptedControl.action.kind ||
            action.row.unit !== acceptedControl.action.row.unit,
        ),
        acceptedControl,
      ]);
      refresh();
      refreshBuild();
    },
    onError(error) {
      invalidatePermissions(error, target.project);
    },
  });
  const readError = details.error ?? units.error;
  useEffect(() => {
    if (readError && isYoctoAccessError(readError)) onDenied(readError);
  }, [onDenied, readError]);
  const currentConfirmation =
    confirm && units.data?.units.find((row) => row.unit === confirm.row.unit);
  const confirmAllowed =
    canWrite &&
    !readError &&
    !!confirm &&
    !!currentConfirmation &&
    (confirm.kind === "rebuild" ||
      activeUnit(currentConfirmation) ||
      progressByUnit.has(currentConfirmation.unit));
  if (confirm && !confirmAllowed) setConfirm(undefined);
  useEffect(() => {
    if (!pending || isYoctoAccessError(readError)) return;
    const timer = window.setInterval(refresh, updateInterval);
    return () => window.clearInterval(timer);
  }, [pending, readError, refresh]);

  if (details.error || isYoctoAccessError(units.error))
    return <p role="alert">{problemMessage(readError)}</p>;
  if (!details.data) return <p role="status">Loading installed plan…</p>;
  const rows = all
    ? units.data?.units
    : units.data?.units.filter(
        (row) =>
          !!row.root_unit ||
          row.status === "failed" ||
          row.status === "broken" ||
          row.status === "unresolvable",
      );
  function disabled(kind: UnitAction["kind"], row: Unit) {
    return (
      control.isPending ||
      accepted.some(
        (item) =>
          item.action.kind === kind &&
          item.action.row.unit === row.unit &&
          !item.observed,
      )
    );
  }
  const last = accepted.at(-1);
  return (
    <>
      <PlanSummary plan={details.data} snapshot={snapshot} />
      {!details.data.failure && (
        <section className="tw:min-w-0 tw:space-y-3 tw:border-t tw:pt-4">
          <h3 id={id} className="tw:text-lg tw:font-semibold">
            Build units
          </h3>
          <label className="tw:inline-flex tw:min-h-11 tw:cursor-pointer tw:items-center tw:gap-2">
            <input
              className="tw:size-4 tw:accent-primary"
              type="checkbox"
              checked={all}
              onChange={(event) => setAll(event.currentTarget.checked)}
            />
            Show all units
          </label>
          {!all && (
            <p className="tw:text-sm tw:text-muted-foreground">
              Showing units with a root cause or a failure on this page.
            </p>
          )}
          {control.isError && (
            <p role="alert">{problemMessage(control.error)}</p>
          )}
          {last && (
            <p role="status">
              {last.action.kind === "rebuild" ? "Rebuild" : "Abort"} accepted
              for {last.action.row.unit}.{" "}
              {last.observed
                ? "A build update has been observed."
                : "Waiting for a build update."}
            </p>
          )}
          {units.isError ? (
            <div className="core-toolbar">
              <p role="alert">{problemMessage(units.error)}</p>
              <Button
                type="button"
                variant="outline"
                onClick={() => void units.refetch()}
              >
                Retry units
              </Button>
            </div>
          ) : !rows ? (
            <p role="status">Loading units…</p>
          ) : rows.length === 0 ? (
            <p role="status">
              {all
                ? "No units on this page."
                : "No units with a root cause or a failure on this page."}
            </p>
          ) : (
            <div
              tabIndex={0}
              role="region"
              aria-labelledby={id}
              className="tw:max-h-[65vh] tw:max-w-full tw:overflow-auto tw:rounded-md tw:border"
            >
              <table
                aria-labelledby={id}
                className="tw:w-full tw:border-separate tw:border-spacing-0 tw:text-left tw:text-sm"
              >
                <thead className="tw:sticky tw:top-0 tw:z-10 tw:bg-muted">
                  <tr>
                    <th scope="col" className="tw:p-3">
                      Unit
                    </th>
                    <th scope="col" className="tw:p-3">
                      Provider recipe (PN)
                    </th>
                    <th scope="col" className="tw:p-3">
                      Layer
                    </th>
                    <th scope="col" className="tw:p-3">
                      Status
                    </th>
                    <th scope="col" className="tw:p-3">
                      Root unit
                    </th>
                    <th scope="col" className="tw:whitespace-nowrap tw:p-3">
                      Task progress
                    </th>
                    {canWrite && (
                      <th scope="col" className="tw:p-3">
                        Actions
                      </th>
                    )}
                  </tr>
                </thead>
                <tbody>
                  {rows.map((row) => {
                    const job = progressByUnit.get(row.unit);
                    const progress = job?.progress;
                    return (
                      <tr key={row.unit}>
                        <th
                          scope="row"
                          className="tw:sticky tw:left-0 tw:max-w-[40vw] tw:break-words tw:border-t tw:bg-background tw:p-3 tw:font-medium"
                        >
                          <Link
                            className="tw:underline"
                            to={unitRoute}
                            params={{ ...target, unit: row.unit }}
                          >
                            {row.unit}
                          </Link>
                        </th>
                        <td className="tw:border-t tw:p-3">{row.pn}</td>
                        <td className="tw:border-t tw:p-3">{row.layer}</td>
                        <td className="tw:border-t tw:p-3">
                          {row.status ?? "Unknown"}
                        </td>
                        <td className="tw:border-t tw:p-3">
                          {row.root_unit ?? "—"}
                        </td>
                        <td className="tw:whitespace-nowrap tw:border-t tw:p-3">
                          {progress
                            ? `${progress.completed} / ${progress.total} tasks`
                            : "Unknown"}
                        </td>
                        {canWrite && (
                          <td className="tw:space-x-2 tw:whitespace-nowrap tw:border-t tw:p-3">
                            <Button
                              size="sm"
                              variant="outline"
                              disabled={disabled("rebuild", row)}
                              onClick={() =>
                                setConfirm({ kind: "rebuild", row })
                              }
                            >
                              Rebuild unit
                            </Button>
                            {(job || activeUnit(row)) && (
                              <Button
                                size="sm"
                                variant="outline"
                                disabled={disabled("abort", row)}
                                onClick={() =>
                                  setConfirm({ kind: "abort", row })
                                }
                              >
                                Abort build
                              </Button>
                            )}
                          </td>
                        )}
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
          <Pagination
            {...getPagination(
              units.isError ? undefined : units.data?.units.length,
              units.isError ? undefined : units.data?.next_cursor,
            )}
            label="Build units"
          />
          {confirm &&
            confirmAllowed &&
            currentConfirmation &&
            !disabled(confirm.kind, currentConfirmation) && (
              <ControlConfirmation
                action={confirm}
                target={target}
                dismiss={() => setConfirm(undefined)}
                submit={(action) => {
                  setConfirm(undefined);
                  control.mutate({
                    action: { ...action, row: currentConfirmation },
                    jobs,
                    observed: false,
                  });
                }}
              />
            )}
        </section>
      )}
    </>
  );
}

export function CompositionTargetsPage() {
  const { project } = useParams({ from: targetsRoute });
  const { data, error } = useSession();
  if (!data)
    return error ? (
      <p role="alert">{problemMessage(error)}</p>
    ) : (
      <p>Loading session…</p>
    );
  const sessionKey = JSON.stringify([data.user?.login, data.expires_at]);
  return (
    <Targets
      key={JSON.stringify([project, sessionKey])}
      project={project}
      sessionKey={sessionKey}
    />
  );
}

export function CompositionPage() {
  const target = useParams({ from: targetRoute });
  const { data, error } = useSession();
  if (!data)
    return error ? (
      <p role="alert">{problemMessage(error)}</p>
    ) : (
      <p>Loading session…</p>
    );
  const sessionKey = JSON.stringify([data.user?.login, data.expires_at]);
  return (
    <BuildTarget
      key={JSON.stringify([
        target.project,
        target.repository,
        target.arch,
        sessionKey,
      ])}
      target={target}
      sessionKey={sessionKey}
    />
  );
}
