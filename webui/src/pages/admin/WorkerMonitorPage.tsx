import { useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { useId, type ReactNode } from "react";
import type { Schema } from "../../api/client";
import { workerStatusOptions } from "../../api/queries/instance";
import { sourcePackageName } from "../../build/sourcePackage";
import { adminAccessDenied, AdminPage, adminProblemMessage } from "./AdminPage";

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

export function WorkerMonitorPage() {
  return (
    <AdminPage title="Worker Monitor">
      <WorkerMonitor />
    </AdminPage>
  );
}

function WorkerMonitor() {
  const status = useQuery(workerStatusOptions());
  const snapshot = adminAccessDenied(status.error) ? undefined : status.data;
  return (
    <>
      <div className="page-actions align-items-center mb-3">
        <button
          className="btn btn-secondary"
          type="button"
          onClick={() => void status.refetch()}
          disabled={status.isFetching}
        >
          Refresh
        </button>
        <span role="status">
          {status.isFetching ? (
            snapshot ? (
              "Refreshing worker status…"
            ) : (
              "Loading worker status…"
            )
          ) : snapshot ? (
            <>
              Last updated: <Timestamp milliseconds={status.dataUpdatedAt} />
            </>
          ) : null}
        </span>
      </div>
      {status.error && (
        <p className="alert alert-danger" role="alert">
          {snapshot
            ? "Could not refresh worker status. Showing the last snapshot."
            : "Could not load worker status."}{" "}
          {adminProblemMessage(status.error)}
        </p>
      )}
      {snapshot && (
        <>
          <h2>Worker counts</h2>
          <dl className="row row-cols-2 row-cols-sm-3 row-cols-xl-6">
            {workerCounts.map(([key, label]) => (
              <div className="col" key={key}>
                <dt>{label}</dt>
                <dd>{number.format(snapshot.workers[key])}</dd>
              </div>
            ))}
          </dl>
          <p>
            A worker with spare slots can count as both building and available.
          </p>
          <h2>Job queues</h2>
          <JobQueues waiting={snapshot.waiting} blocked={snapshot.blocked} />
          <h2>Schedulers</h2>
          <Schedulers schedulers={snapshot.schedulers} />
          <h2>Current jobs ({number.format(snapshot.building_job_count)})</h2>
          <Jobs jobs={snapshot.building_jobs} />
        </>
      )}
    </>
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
}: {
  caption: string;
  columns: readonly string[];
  children: ReactNode;
}) {
  const captionId = useId();
  return (
    <div
      className="table-responsive mb-3"
      role="region"
      aria-labelledby={captionId}
      tabIndex={0}
    >
      <table className="table">
        <caption className="visually-hidden" id={captionId}>
          {caption}
        </caption>
        <thead>
          <tr>
            {columns.map((column) => (
              <th scope="col" key={column}>
                {column}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>{children}</tbody>
      </table>
    </div>
  );
}

function JobQueues({
  waiting,
  blocked,
}: Pick<Snapshot, "waiting" | "blocked">) {
  const arches = new Map<string, { waiting: number; blocked: number }>();
  for (const { arch, jobs } of waiting)
    arches.set(arch, { waiting: jobs, blocked: 0 });
  for (const { arch, jobs } of blocked) {
    const row = arches.get(arch);
    if (row) row.blocked = jobs;
    else arches.set(arch, { waiting: 0, blocked: jobs });
  }
  if (!arches.size) return <p>No waiting or blocked jobs.</p>;

  return (
    <MonitorTable
      caption="Jobs by architecture"
      columns={["Architecture", "Waiting", "Blocked"]}
    >
      {[...arches]
        .sort(([a], [b]) => a.localeCompare(b))
        .map(([arch, row]) => (
          <tr key={arch}>
            <th scope="row">{arch}</th>
            <td>{number.format(row.waiting)}</td>
            <td>{number.format(row.blocked)}</td>
          </tr>
        ))}
    </MonitorTable>
  );
}

function Schedulers({ schedulers }: Pick<Snapshot, "schedulers">) {
  if (!schedulers.length) return <p>No scheduler status reported.</p>;
  return (
    <MonitorTable
      caption="Scheduler queues by architecture"
      columns={[
        "Architecture",
        "Partition",
        "State",
        "Started",
        "High",
        "Medium",
        "Low",
        "Next",
      ]}
    >
      {schedulers.map(({ arch, partition, state, start_time, queue }) => (
        <tr key={`${arch}/${partition ?? ""}`}>
          <th scope="row">{arch}</th>
          <td>{partition ?? "—"}</td>
          <td>{state}</td>
          <td>
            {start_time == null ? (
              "—"
            ) : (
              <Timestamp milliseconds={start_time * 1000} />
            )}
          </td>
          {(["high", "medium", "low", "next"] as const).map((name) => {
            const count = queue?.[name];
            return (
              <td key={name}>{count == null ? "—" : number.format(count)}</td>
            );
          })}
        </tr>
      ))}
    </MonitorTable>
  );
}

function Jobs({ jobs }: { jobs: Snapshot["building_jobs"] }) {
  if (!jobs.length) return <p>No jobs are currently building.</p>;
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
    >
      {jobs.map(({ worker_id, host_arch, arch, start_time, target }, index) => (
        <tr key={index}>
          <th scope="row">{worker_id}</th>
          <td>{host_arch}</td>
          <td>{arch}</td>
          <td>
            <Timestamp milliseconds={start_time * 1000} />
          </td>
          {target ? (
            <>
              <td>
                <Link
                  to="/package/show/$project/$package"
                  params={{
                    project: target.project,
                    package: sourcePackageName(target.package),
                  }}
                  search={{}}
                >
                  {target.project} / {target.package}
                </Link>
              </td>
              <td>{target.repository}</td>
            </>
          ) : (
            <td colSpan={2}>Restricted</td>
          )}
        </tr>
      ))}
    </MonitorTable>
  );
}
