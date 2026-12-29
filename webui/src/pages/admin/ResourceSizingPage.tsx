import { useQuery } from "@tanstack/react-query";
import { useId, useMemo, useState, type ReactNode } from "react";
import type { Schema } from "../../api/client";
import {
  resourcePoolsOptions,
  resourceStatisticsOptions,
} from "../../api/queries/resources";
import { useSession } from "../../auth";
import { Pagination } from "../../components/Pagination";
import { Badge } from "../../components/ui/badge";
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
  formatBytes,
  formatCores,
  formatDuration,
  formatNumber,
  formatPercent,
  noData,
} from "../../resources/format";
import { enforceThresholds, shadowThresholds } from "../../resources/rollout";
import { AdminPage, adminProblemMessage } from "./AdminPage";

type Pool = Schema["ResourcePool"];
type Statistics = Schema["PoolStatistics"];
type Thresholds = Schema["RolloutThresholds"];
type Mode = Schema["ModeStatistics"];

const resourceMetrics = [
  { name: "CPU", quantity: "cpu_millis", ratio: "cpu", format: formatCores },
  {
    name: "Memory",
    quantity: "memory_bytes",
    ratio: "memory",
    format: formatBytes,
  },
  { name: "Disk", quantity: "disk_bytes", ratio: "disk", format: formatBytes },
] as const;
const timestamp = new Intl.DateTimeFormat(undefined, {
  dateStyle: "medium",
  timeStyle: "short",
});
const quiet = "tw:m-0! tw:text-sm tw:text-muted-foreground";
const sectionHeading = "tw:m-0! tw:text-lg! tw:font-semibold!";
const detailHeading = "tw:m-0! tw:text-base! tw:font-semibold!";

export function ResourceSizingPage() {
  return (
    <AdminPage title="Resource Sizing">
      <AuthorizedResourceSizing />
    </AdminPage>
  );
}

function AuthorizedResourceSizing() {
  const user = useSession().data?.user;
  return user?.is_admin === true ? (
    <ResourceSizing key={user.login} login={user.login} />
  ) : null;
}

function ResourceSizing({ login }: { login: string }) {
  const id = useId();
  const [days, setDays] = useState(14);
  const pools = useQuery(resourcePoolsOptions(login));
  const statistics = useQuery(resourceStatisticsOptions(login, days));
  const poolSnapshot = pools.data?.snapshot;
  const statsSnapshot = statistics.data?.snapshot;
  const groups = useMemo(() => {
    const poolsByName = new Map<string, { live?: Pool; stats?: Statistics }>();
    for (const live of poolSnapshot?.pools ?? []) {
      poolsByName.set(live.pool, { live });
    }
    for (const stats of statsSnapshot?.pools ?? []) {
      const pool = poolsByName.get(stats.pool);
      if (pool) pool.stats = stats;
      else poolsByName.set(stats.pool, { stats });
    }
    return [...poolsByName].sort(([a], [b]) => a.localeCompare(b));
  }, [poolSnapshot, statsSnapshot]);
  const { items, pagination } = useClientPagination(groups, String(days));

  return (
    <div className="tw:grid tw:min-w-0 tw:gap-6">
      <div className="tw:grid tw:min-w-0 tw:gap-3 tw:lg:grid-cols-2">
        <SnapshotPanel
          title="Pools"
          busy={pools.isFetching}
          updatedAt={poolSnapshot ? pools.dataUpdatedAt : undefined}
          error={pools.error ?? pools.data?.denied}
          refresh={() => void pools.refetch()}
        >
          <p className={quiet}>Live worker capacity and in-flight charges.</p>
          {poolSnapshot?.pools.length === 0 && (
            <p className={quiet}>No registered pools.</p>
          )}
        </SnapshotPanel>
        <SnapshotPanel
          title="Rollout statistics"
          busy={statistics.isFetching}
          updatedAt={statsSnapshot ? statistics.dataUpdatedAt : undefined}
          error={statistics.error ?? statistics.data?.denied}
          refresh={() => void statistics.refetch()}
        >
          <div className="tw:flex tw:flex-wrap tw:items-center tw:gap-2">
            <label htmlFor={`${id}-window`}>Statistics window</label>
            <select
              className="tw:rounded-md tw:border tw:border-input tw:bg-background tw:px-2 tw:py-1 tw:text-foreground tw:focus-visible:outline-2 tw:focus-visible:outline-focus"
              id={`${id}-window`}
              value={days}
              onChange={(event) => setDays(Number(event.currentTarget.value))}
            >
              <option value={14}>14 days</option>
              <option value={30}>30 days</option>
            </select>
          </div>
          {statsSnapshot && (
            <p className={quiet}>
              From{" "}
              <Timestamp milliseconds={statsSnapshot.window.start * 1000} /> to{" "}
              <Timestamp milliseconds={statsSnapshot.window.end * 1000} />.
            </p>
          )}
          <p className={quiet}>
            Thresholds are advisory. This page does not change sizing mode.
          </p>
          {statsSnapshot?.pools.length === 0 && groups.length === 0 && (
            <p className={quiet}>No samples in this window.</p>
          )}
        </SnapshotPanel>
      </div>

      {items.map(([name, { live, stats }], index) => {
        const heading = `${id}-pool-${index}`;
        return (
          <section
            className="tw:grid tw:min-w-0 tw:gap-4 tw:rounded-lg tw:border tw:border-border tw:bg-card tw:p-3 tw:text-card-foreground tw:sm:p-5"
            aria-labelledby={heading}
            key={name}
          >
            <h2 id={heading} className={`${sectionHeading} tw:wrap-anywhere`}>
              Pool {name}
            </h2>
            {live ? (
              <PoolCapacity pool={live} />
            ) : poolSnapshot ? (
              <p className={quiet}>No registered workers in this pool.</p>
            ) : null}
            {stats && statsSnapshot ? (
              <PoolRollout
                statistics={stats}
                limits={statsSnapshot.thresholds}
              />
            ) : statsSnapshot ? (
              <p className={quiet}>No samples in this window.</p>
            ) : null}
          </section>
        );
      })}
      {groups.length > 0 && <Pagination {...pagination} label="Pools" />}
    </div>
  );
}

function Timestamp({ milliseconds }: { milliseconds: number }) {
  const date = new Date(milliseconds);
  return <time dateTime={date.toISOString()}>{timestamp.format(date)}</time>;
}

function SnapshotPanel({
  title,
  busy,
  updatedAt,
  error,
  refresh,
  children,
}: {
  title: string;
  busy: boolean;
  updatedAt?: number;
  error: unknown;
  refresh: () => void;
  children: ReactNode;
}) {
  const heading = useId();
  const name = title.toLowerCase();
  return (
    <section
      aria-labelledby={heading}
      className="tw:grid tw:min-w-0 tw:content-start tw:gap-2 tw:rounded-lg tw:border tw:border-border tw:bg-card tw:p-3 tw:text-sm tw:text-card-foreground tw:sm:p-4"
    >
      <div className="tw:flex tw:flex-wrap tw:items-center tw:justify-between tw:gap-2">
        <h2 className={sectionHeading} id={heading}>
          {title}
        </h2>
        <Button
          variant="outline"
          type="button"
          onClick={refresh}
          disabled={busy}
        >
          Refresh {name}
        </Button>
      </div>
      <div role="status" className="tw:grid tw:gap-1 tw:text-muted-foreground">
        {updatedAt != null && (
          <span>
            Last updated: <Timestamp milliseconds={updatedAt} />
          </span>
        )}
        {busy && (
          <span>
            {updatedAt == null ? "Loading" : "Refreshing"} {name}…
          </span>
        )}
      </div>
      {error != null && (
        <p
          className="tw:m-0! tw:rounded-lg tw:border tw:border-destructive/30 tw:bg-destructive/5 tw:p-3 tw:text-status-failed-foreground"
          role="alert"
        >
          {updatedAt == null
            ? `Could not load ${name}.`
            : `Could not refresh ${name}. Showing a stale snapshot.`}{" "}
          {adminProblemMessage(error)}
        </p>
      )}
      {children}
    </section>
  );
}

function SizingTable({
  caption,
  columns,
  children,
}: {
  caption: string;
  columns: readonly string[];
  children: ReactNode;
}) {
  const id = useId();
  return (
    <div
      className="tw:min-w-0 tw:overflow-x-auto tw:rounded-md tw:border tw:border-border tw:focus-visible:outline-2 tw:focus-visible:outline-offset-2 tw:focus-visible:outline-focus"
      role="region"
      aria-labelledby={id}
      tabIndex={0}
    >
      <table className="tw:w-full tw:border-collapse tw:text-sm">
        <TableCaption className="tw:sr-only" id={id}>
          {caption}
        </TableCaption>
        <TableHeader className="tw:bg-muted/50">
          <TableRow>
            {columns.map((column) => (
              <TableHead scope="col" key={column}>
                {column}
              </TableHead>
            ))}
          </TableRow>
        </TableHeader>
        <TableBody>{children}</TableBody>
      </table>
    </div>
  );
}

function Row({ name, children }: { name: string; children: ReactNode }) {
  return (
    <TableRow>
      <th scope="row" className="tw:px-2 tw:py-2 tw:text-left tw:font-medium">
        {name}
      </th>
      {children}
    </TableRow>
  );
}

function JobCounts({ jobs }: { jobs: Schema["InFlight"] }) {
  return (
    <>
      {formatNumber(jobs.priced_jobs)} priced,{" "}
      {formatNumber(jobs.unpriced_jobs)} unpriced
    </>
  );
}

function PoolCapacity({ pool: { online, offline } }: { pool: Pool }) {
  const reasons: string[] = [];
  if (online.utilization == null) {
    if (online.workers === 0) reasons.push("No online workers.");
    if (online.workers_without_capacity > 0) {
      reasons.push(
        `Capacity is unknown for ${formatNumber(online.workers_without_capacity)} online ${online.workers_without_capacity === 1 ? "worker" : "workers"}.`,
      );
    }
    if (online.in_flight.unpriced_jobs > 0) {
      reasons.push("Some in-flight jobs on online workers are unpriced.");
    }
  }
  const utilization = online.utilization;
  const hasZeroCapacity =
    utilization != null &&
    resourceMetrics.some(({ ratio }) => utilization[ratio] == null);
  return (
    <div className="tw:grid tw:min-w-0 tw:gap-2">
      <h3 className={detailHeading}>Capacity and in-flight jobs</h3>
      <dl className="tw:m-0! tw:flex tw:flex-wrap tw:gap-x-5 tw:gap-y-2 tw:text-sm">
        <div>
          <dt>Online workers</dt>
          <dd>{formatNumber(online.workers)}</dd>
        </div>
        <div>
          <dt>Offline workers</dt>
          <dd>{formatNumber(offline.workers)}</dd>
        </div>
        <div>
          <dt>Jobs on online workers</dt>
          <dd>
            <JobCounts jobs={online.in_flight} />
          </dd>
        </div>
        <div>
          <dt>Jobs on offline workers</dt>
          <dd>
            <JobCounts jobs={offline.in_flight} />
          </dd>
        </div>
      </dl>
      <SizingTable
        caption="Capacity and in-flight jobs"
        columns={[
          "Resource",
          online.workers_without_capacity > 0
            ? "Known online capacity"
            : "Online capacity",
          "Online charged",
          "Online utilization",
          "Offline charged",
        ]}
      >
        {resourceMetrics.map(({ name, quantity, ratio, format }) => (
          <Row name={name} key={name}>
            <TableCell>{format(online.capacity?.[quantity])}</TableCell>
            <TableCell>
              {format(online.in_flight.charged?.[quantity])}
            </TableCell>
            <TableCell>
              <Utilization ratio={utilization?.[ratio]} />
            </TableCell>
            <TableCell>
              {format(offline.in_flight.charged?.[quantity])}
            </TableCell>
          </Row>
        ))}
      </SizingTable>
      {online.utilization == null && (
        <p className={quiet}>
          Utilization: {noData}. {reasons.join(" ")}
        </p>
      )}
      {hasZeroCapacity && (
        <p className={quiet}>
          Utilization is unavailable for resources with zero capacity.
        </p>
      )}
    </div>
  );
}

function Utilization({ ratio }: { ratio: number | null | undefined }) {
  if (ratio == null) return noData;
  return (
    <div className="tw:grid tw:gap-1 tw:tabular-nums">
      <span>{formatPercent(ratio)}</span>
      <div
        aria-hidden="true"
        className="tw:h-1.5 tw:w-20 tw:overflow-hidden tw:rounded-full tw:bg-muted"
      >
        <div
          className="tw:h-full tw:rounded-full tw:bg-primary"
          style={{ width: `${Math.min(1, ratio) * 100}%` }}
        />
      </div>
    </div>
  );
}

function PoolRollout({
  statistics,
  limits,
}: {
  statistics: Statistics;
  limits: Thresholds;
}) {
  return (
    <div className="tw:grid tw:min-w-0 tw:gap-3 tw:border-t tw:border-border tw:pt-3">
      <h3 className={detailHeading}>Observed rollout</h3>
      <p className={quiet}>
        Latest observed mode: <strong>{statistics.latest_observed_mode}</strong>
        . This is the dispatch mode of the latest completed attempt, not the
        current configuration.
      </p>
      <p className={quiet}>
        Failed KVM builds lack guest memory statistics, which can bias observed
        memory coverage upward.
      </p>
      {statistics.modes.map((mode) => (
        <ModeRollout key={mode.mode} mode={mode} limits={limits} />
      ))}
    </div>
  );
}

function formatRatio(value: number | null | undefined) {
  return value == null ? noData : `${formatNumber(value)}×`;
}

function ModeRollout({ mode, limits }: { mode: Mode; limits: Thresholds }) {
  const shadow = mode.mode === "shadow" ? shadowThresholds(mode, limits) : null;
  const enforce =
    mode.mode === "enforce" ? enforceThresholds(mode, limits) : null;
  const coverage = mode.memory_coverage;
  const oom = mode.first_attempts;
  return (
    <div className="tw:grid tw:min-w-0 tw:gap-2">
      <h4 className={detailHeading}>Mode: {mode.mode}</h4>
      <SizingTable
        caption={`${mode.mode} rollout metrics`}
        columns={["Metric", "Observed", "Threshold", "Status"]}
      >
        <Metric
          name="Samples"
          value={formatNumber(mode.samples)}
          threshold={shadow && `≥ ${formatNumber(limits.min_samples)}`}
          status={shadow?.samples}
        />
        <Metric
          name="Sample span"
          value={formatDuration(mode.span_seconds * 1000)}
          threshold={
            shadow && `≥ ${formatDuration(limits.min_span_seconds * 1000)}`
          }
          status={shadow?.span}
        />
        <Metric
          name="Memory coverage"
          value={
            <>
              {formatPercent(coverage?.rate)}
              <div className={quiet}>
                {formatNumber(coverage?.known ?? 0)} /{" "}
                {formatNumber(mode.samples)} known
              </div>
            </>
          }
          threshold={shadow && `≥ ${formatPercent(limits.min_memory_coverage)}`}
          status={shadow?.coverage}
        />
        <Metric
          name="Median recommended memory / working-set peak"
          value={formatRatio(mode.memory_ratio_median)}
          threshold={
            shadow && `≤ ${formatRatio(limits.max_memory_ratio_median)}`
          }
          status={shadow?.median}
        />
        <Metric
          name="Replay makespan reduction"
          value={
            <>
              {noData}
              <div className={quiet}>Provided by the offline simulator.</div>
            </>
          }
          threshold={
            shadow && `≥ ${formatPercent(limits.min_replay_makespan_reduction)}`
          }
          status={shadow ? noData : undefined}
        />
        <Metric
          name="First-attempt OOM rate"
          value={
            <>
              {formatPercent(oom?.oom_rate)}
              {oom && (
                <div className={quiet}>
                  {formatNumber(oom.oom_strong)} strong,{" "}
                  {formatNumber(oom.oom_weak)} weak / {formatNumber(oom.total)}{" "}
                  first attempts
                </div>
              )}
            </>
          }
          threshold={
            enforce && `≤ ${formatPercent(limits.max_first_attempt_oom_rate)}`
          }
          status={enforce?.oom}
        />
        {enforce && (
          <Metric
            name="First-attempt OOM rollback line"
            value={formatPercent(oom?.oom_rate)}
            threshold={`> ${formatPercent(limits.rollback_first_attempt_oom_rate)}`}
            status={enforce.rollback}
          />
        )}
      </SizingTable>
      <GrantComparison mode={mode} />
    </div>
  );
}

function Metric({
  name,
  value,
  threshold,
  status,
}: {
  name: string;
  value: ReactNode;
  threshold: string | null;
  status: string | undefined;
}) {
  const alert = status === "Not met" || status === "Rollback line exceeded";
  return (
    <Row name={name}>
      <TableCell>{value}</TableCell>
      <TableCell>{threshold ?? "—"}</TableCell>
      <TableCell>
        {status ? (
          <Badge
            variant="outline"
            className={
              alert
                ? "tw:bg-status-failed tw:text-status-failed-foreground"
                : undefined
            }
          >
            {status}
          </Badge>
        ) : (
          "—"
        )}
      </TableCell>
    </Row>
  );
}

function GrantComparison({ mode }: { mode: Mode }) {
  const grants = mode.shadow;
  if (!grants) {
    return mode.mode === "shadow" || mode.mode === "enforce" ? (
      <p className={quiet}>Grant comparison: {noData}.</p>
    ) : null;
  }
  return (
    <div className="tw:grid tw:min-w-0 tw:gap-2">
      <p className={quiet}>
        Recommended and actual totals across {formatNumber(grants.samples)}{" "}
        matched attempts.
      </p>
      <SizingTable
        caption={`${mode.mode} grant comparison`}
        columns={[
          "Resource",
          "Recommended",
          mode.mode === "shadow" ? "Actual (static sizing)" : "Actual",
          "Recommended / actual",
        ]}
      >
        {resourceMetrics.map(({ name, quantity, ratio, format }) => (
          <Row name={name} key={name}>
            <TableCell>{format(grants.recommended[quantity])}</TableCell>
            <TableCell>{format(grants.actual[quantity])}</TableCell>
            <TableCell>{formatPercent(grants.ratio[ratio])}</TableCell>
          </Row>
        ))}
      </SizingTable>
    </div>
  );
}
