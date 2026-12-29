import { useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { useId, useMemo, type ReactNode } from "react";
import type { Schema } from "../../api/client";
import { workerStatusOptions } from "../../api/queries/instance";
import { sourcePackageName } from "../../build/sourcePackage";
import { ArchitectureReadiness } from "../../components/ArchitectureReadiness";
import { SlidingNumber } from "../../components/motion-primitives/sliding-number";
import { Spotlight } from "../../components/motion-primitives/spotlight";
import { Pagination, type PaginationProps } from "../../components/Pagination";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card, CardContent } from "../../components/ui/card";
import {
  TableBody,
  TableCaption,
  TableCell,
  TableHead,
  TableHeader,
} from "../../components/ui/table";
import { useClientPagination } from "../../pagination/usePagination";
import { AdminPage, adminProblemMessage } from "./AdminPage";

type Snapshot = Schema["WorkerOverview"];
const number = new Intl.NumberFormat();
const time = new Intl.DateTimeFormat(undefined, {
  dateStyle: "medium",
  timeStyle: "medium",
});
const workerCounts = [
  ["online", "Online"],
  ["building", "Building"],
  ["available", "Available"],
  ["down", "Down"],
  ["dead", "Dead"],
  ["away", "Away"],
] as const;
const schedulerQueues = [
  ["high", "High", "tw:bg-chart-5"],
  ["medium", "Medium", "tw:bg-chart-4"],
  ["low", "Low", "tw:bg-chart-2"],
  ["next", "Next", "tw:bg-chart-1"],
] as const;
const quietText = "tw:m-0! tw:text-sm tw:text-muted-foreground";
const tableRow = "tw:border-b tw:border-border";
const identifier = "tw:font-mono tw:text-xs";

export function WorkerMonitorPage() {
  return (
    <AdminPage title="Worker Monitor">
      <WorkerMonitor />
    </AdminPage>
  );
}

function WorkerMonitor() {
  const status = useQuery(workerStatusOptions());
  const snapshot = status.data?.snapshot;
  const error = status.error ?? status.data?.denied;
  const stale = snapshot != null && error != null;
  return (
    <div className="tw:grid tw:min-w-0 tw:grid-cols-1 tw:gap-6 tw:[&_h2]:mb-2! tw:[&_h2]:text-lg! tw:[&_h2]:font-semibold!">
      <div className="core-toolbar">
        <Button
          variant="outline"
          type="button"
          onClick={() => void status.refetch()}
          disabled={status.isFetching}
        >
          Refresh
        </Button>
        <div
          role="status"
          className="tw:flex tw:flex-wrap tw:gap-x-3 tw:text-sm tw:text-muted-foreground"
        >
          {snapshot && (
            <span>
              Last updated: <Timestamp milliseconds={status.dataUpdatedAt} />
            </span>
          )}
          {status.isFetching && (
            <span>
              {snapshot
                ? "Refreshing worker status…"
                : "Loading worker status…"}
            </span>
          )}
        </div>
      </div>
      {error && (
        <p
          className="tw:m-0! tw:rounded-lg tw:border tw:border-destructive/30 tw:bg-destructive/5 tw:p-4 tw:text-sm tw:text-status-failed-foreground"
          role="alert"
        >
          {stale
            ? "Could not refresh worker status. Showing a stale snapshot."
            : "Could not load worker status."}{" "}
          {adminProblemMessage(error)}
        </p>
      )}
      {snapshot && (
        <>
          <section aria-labelledby="worker-counts">
            <h2 id="worker-counts">Worker counts</h2>
            <p className={quietText}>
              A worker with spare slots can count as both building and
              available.
            </p>
            <ul
              role="list"
              className="tw:mt-4! tw:mb-0! tw:grid tw:list-none tw:grid-cols-2 tw:gap-3 tw:p-0! tw:sm:grid-cols-3 tw:xl:grid-cols-6"
            >
              {workerCounts.map(([key, label]) => (
                <li key={key} className="tw:flex">
                  <Card size="sm" className="tw:relative tw:w-full">
                    <Spotlight
                      size={140}
                      className="tw:from-primary/12 tw:via-primary/6 tw:to-transparent tw:dark:from-primary/16 tw:dark:via-primary/8 tw:dark:to-transparent"
                    />
                    <CardContent className="tw:relative tw:grid tw:gap-2">
                      <span className="tw:text-sm tw:font-medium tw:text-muted-foreground">
                        {label}
                      </span>
                      <span className="tw:text-3xl tw:leading-none tw:font-semibold">
                        <SlidingNumber value={snapshot.workers[key]} />
                      </span>
                    </CardContent>
                  </Card>
                </li>
              ))}
            </ul>
          </section>
          <ArchitectureReadiness
            architectureReadiness={snapshot.architecture_readiness}
            detailed
          />
          <section aria-labelledby="job-queues">
            <h2 id="job-queues">Job queues</h2>
            <JobQueues waiting={snapshot.waiting} blocked={snapshot.blocked} />
          </section>
          <section aria-labelledby="schedulers">
            <h2 id="schedulers">Schedulers</h2>
            <Schedulers schedulers={snapshot.schedulers} />
          </section>
          <section aria-labelledby="current-jobs">
            <h2 id="current-jobs">
              Current jobs ({number.format(snapshot.building_job_count)})
            </h2>
            <Jobs jobs={snapshot.building_jobs} />
          </section>
        </>
      )}
    </div>
  );
}

function Timestamp({ milliseconds }: { milliseconds: number }) {
  const date = new Date(milliseconds);
  return <time dateTime={date.toISOString()}>{time.format(date)}</time>;
}

function MonitorTable({
  caption,
  columns,
  children,
  pagination,
}: {
  caption: string;
  columns: readonly string[];
  children: ReactNode;
  pagination: Omit<PaginationProps, "label">;
}) {
  const captionId = useId();
  return (
    <>
      <div
        className="tw:relative tw:overflow-x-auto tw:rounded-lg tw:border tw:border-border tw:bg-card tw:text-card-foreground tw:focus-visible:outline-2 tw:focus-visible:outline-offset-2 tw:focus-visible:outline-focus"
        role="region"
        aria-labelledby={captionId}
        tabIndex={0}
      >
        <table className="tw:w-full tw:border-collapse tw:text-sm">
          <TableCaption className="tw:sr-only" id={captionId}>
            {caption}
          </TableCaption>
          <TableHeader className="tw:bg-muted/50">
            <tr>
              {columns.map((column) => (
                <TableHead className="tw:px-3" scope="col" key={column}>
                  {column}
                </TableHead>
              ))}
            </tr>
          </TableHeader>
          <TableBody>{children}</TableBody>
        </table>
      </div>
      <Pagination {...pagination} label={caption} />
    </>
  );
}

function QueueCell({
  count,
  max,
  color,
}: {
  count: number | null | undefined;
  max: number;
  color: string;
}) {
  return (
    <TableCell className="tw:px-3 tw:tabular-nums">
      {count == null ? (
        <>
          <span aria-hidden="true">—</span>
          <span className="tw:sr-only">Not reported</span>
        </>
      ) : (
        <>
          {number.format(count)}
          <div
            aria-hidden="true"
            className="tw:mt-1 tw:h-1.5 tw:w-20 tw:overflow-hidden tw:rounded-full tw:bg-muted"
          >
            <div
              className={`tw:h-full tw:rounded-full ${color}`}
              style={{ width: `${(count / max) * 100}%` }}
            />
          </div>
        </>
      )}
    </TableCell>
  );
}

function JobQueues({
  waiting,
  blocked,
}: Pick<Snapshot, "waiting" | "blocked">) {
  const { rows, max } = useMemo(() => {
    const arches = new Map<string, { waiting: number; blocked: number }>();
    for (const { arch, jobs } of waiting)
      arches.set(arch, { waiting: jobs, blocked: 0 });
    for (const { arch, jobs } of blocked) {
      const row = arches.get(arch);
      if (row) row.blocked = jobs;
      else arches.set(arch, { waiting: 0, blocked: jobs });
    }
    let max = 1;
    for (const counts of arches.values()) {
      max = Math.max(max, counts.waiting, counts.blocked);
    }
    return {
      rows: [...arches].sort(([a], [b]) => a.localeCompare(b)),
      max,
    };
  }, [waiting, blocked]);
  const { items, pagination } = useClientPagination(rows);
  if (!rows.length)
    return <p className={quietText}>No waiting or blocked jobs.</p>;

  return (
    <MonitorTable
      caption="Jobs by architecture"
      columns={["Architecture", "Waiting", "Blocked"]}
      pagination={pagination}
    >
      {items.map(([arch, counts]) => (
        <tr className={tableRow} key={arch}>
          <TableHead scope="row" className={`tw:px-3 ${identifier}`}>
            {arch}
          </TableHead>
          <QueueCell count={counts.waiting} max={max} color="tw:bg-chart-2" />
          <QueueCell count={counts.blocked} max={max} color="tw:bg-chart-5" />
        </tr>
      ))}
    </MonitorTable>
  );
}

function Schedulers({ schedulers }: Pick<Snapshot, "schedulers">) {
  const { items, pagination } = useClientPagination(schedulers);
  const max = useMemo(() => {
    let max = 1;
    for (const { queue } of schedulers) {
      for (const [name] of schedulerQueues) {
        max = Math.max(max, queue?.[name] ?? 0);
      }
    }
    return max;
  }, [schedulers]);
  if (!schedulers.length) {
    return <p className={quietText}>No scheduler status reported.</p>;
  }

  return (
    <MonitorTable
      caption="Scheduler queues by architecture"
      columns={[
        "Architecture",
        "Partition",
        "State",
        "Started",
        ...schedulerQueues.map(([, label]) => label),
      ]}
      pagination={pagination}
    >
      {items.map(({ arch, partition, state, start_time, queue }) => (
        <tr className={tableRow} key={`${arch}/${partition ?? ""}`}>
          <TableHead scope="row" className={`tw:px-3 ${identifier}`}>
            {arch}
          </TableHead>
          <TableCell className={identifier}>{partition ?? "—"}</TableCell>
          <TableCell>
            <Badge variant="secondary">{state}</Badge>
          </TableCell>
          <TableCell>
            {start_time == null ? (
              "—"
            ) : (
              <Timestamp milliseconds={start_time * 1000} />
            )}
          </TableCell>
          {schedulerQueues.map(([name, , color]) => (
            <QueueCell
              key={name}
              count={queue?.[name]}
              max={max}
              color={color}
            />
          ))}
        </tr>
      ))}
    </MonitorTable>
  );
}

function Jobs({ jobs }: { jobs: Snapshot["building_jobs"] }) {
  const { items, pagination } = useClientPagination(jobs);
  if (!jobs.length) {
    return <p className={quietText}>No jobs are currently building.</p>;
  }
  return (
    <MonitorTable
      caption="Current build jobs"
      columns={[
        "Worker",
        "Host architecture",
        "Build architecture",
        "Started",
        "Target",
        "Repository",
      ]}
      pagination={pagination}
    >
      {items.map(
        ({ worker_id, host_arch, arch, start_time, target }, index) => (
          <tr className={tableRow} key={(pagination.start ?? 1) + index}>
            <TableHead scope="row" className={`tw:px-3 ${identifier}`}>
              {worker_id}
            </TableHead>
            <TableCell className={identifier}>{host_arch}</TableCell>
            <TableCell className={identifier}>{arch}</TableCell>
            <TableCell>
              <Timestamp milliseconds={start_time * 1000} />
            </TableCell>
            {target ? (
              <>
                <TableCell className={identifier}>
                  <Link
                    className="body-link"
                    to="/package/show/$project/$package"
                    params={{
                      project: target.project,
                      package: sourcePackageName(target.package),
                    }}
                    search={{}}
                  >
                    {target.project} / {target.package}
                  </Link>
                </TableCell>
                <TableCell className={identifier}>
                  {target.repository}
                </TableCell>
              </>
            ) : (
              <TableCell colSpan={2}>
                <Badge variant="outline">Restricted</Badge>
              </TableCell>
            )}
          </tr>
        ),
      )}
    </MonitorTable>
  );
}
