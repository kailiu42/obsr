import { useId } from "react";
import type { Schema } from "../api/client";
import { useClientPagination } from "../pagination/usePagination";
import { Pagination } from "./Pagination";
import { Badge } from "./ui/badge";
import {
  TableBody,
  TableCaption,
  TableCell,
  TableHead,
  TableHeader,
} from "./ui/table";

const success = "tw:bg-status-succeeded tw:text-status-succeeded-foreground";
const warning = "tw:bg-status-blocked tw:text-status-blocked-foreground";
const failure = "tw:bg-status-failed tw:text-status-failed-foreground";
const muted = "tw:bg-muted tw:text-muted-foreground";

const readinessCopy = {
  ready: [
    "Ready",
    "An active scheduler and eligible workers can run builds.",
    success,
  ],
  no_workers: [
    "No workers",
    "The scheduler can calculate dependencies, but no eligible workers are online to run builds.",
    warning,
  ],
  no_scheduler: [
    "No scheduler",
    "Without a scheduler, dependencies cannot be calculated and builds cannot be assigned.",
    warning,
  ],
  offline: [
    "Offline / Degraded",
    "A scheduler is expected, but none is active. Builds cannot be scheduled.",
    failure,
  ],
  unknown: [
    "Unknown",
    "Scheduler or worker status could not be established.",
    muted,
  ],
} satisfies Record<Schema["Readiness"], readonly [string, string, string]>;

const schedulerCopy = {
  missing: "Missing",
  dead: "Offline",
  booting: "Booting",
  running: "Running",
  unknown: "Unknown",
} satisfies Record<Schema["SchedulerState"], string>;

const countColumns = [
  ["online", "Online"],
  ["available", "Available"],
  ["building", "Building"],
  ["offline", "Offline"],
] as const;
const number = new Intl.NumberFormat();
const quietText = "tw:m-0! tw:text-sm tw:text-muted-foreground";

export function ArchitectureReadiness({
  architectureReadiness,
  detailed = false,
}: {
  architectureReadiness: Schema["ArchitectureReadiness"][] | null | undefined;
  detailed?: boolean;
}) {
  const headingId = useId();
  const captionId = useId();
  const { items, pagination } = useClientPagination(
    architectureReadiness ?? [],
  );

  return (
    <section aria-labelledby={headingId} className="tw:min-w-0">
      <h2 id={headingId}>Architecture readiness</h2>
      {architectureReadiness == null ? (
        <p className={quietText}>Architecture readiness is unavailable.</p>
      ) : architectureReadiness.length === 0 ? (
        <p className={quietText}>No architectures were found.</p>
      ) : (
        <div
          className="tw:relative tw:overflow-x-auto tw:rounded-lg tw:border tw:border-border tw:bg-card tw:text-card-foreground tw:focus-visible:outline-2 tw:focus-visible:outline-offset-2 tw:focus-visible:outline-focus"
          role="region"
          aria-labelledby={captionId}
          tabIndex={0}
        >
          <table className="tw:w-full tw:border-collapse tw:text-sm">
            <TableCaption className="tw:sr-only" id={captionId}>
              Readiness by architecture
            </TableCaption>
            <TableHeader className="tw:bg-muted/50">
              <tr>
                <TableHead className="tw:px-3" scope="col">
                  Architecture
                </TableHead>
                <TableHead scope="col">Readiness</TableHead>
                <TableHead scope="col">Reason</TableHead>
                {detailed && (
                  <>
                    <TableHead scope="col">Scheduler</TableHead>
                    {countColumns.map(([key, label]) => (
                      <TableHead
                        className="tw:text-right"
                        scope="col"
                        key={key}
                      >
                        {label}
                      </TableHead>
                    ))}
                  </>
                )}
              </tr>
            </TableHeader>
            <TableBody>
              {items.map((row) => {
                const { arch, readiness, scheduler_state, workers } = row;
                const [label, reason, color] = readinessCopy[readiness];
                return (
                  <tr className="tw:border-b tw:border-border" key={arch}>
                    <th
                      className="tw:px-3 tw:text-left tw:font-mono tw:text-xs"
                      scope="row"
                    >
                      {arch}
                    </th>
                    <TableCell>
                      <Badge variant="outline" className={color}>
                        {label}
                      </Badge>
                    </TableCell>
                    <TableCell className="tw:min-w-48 tw:whitespace-normal">
                      {reason}
                    </TableCell>
                    {detailed && (
                      <>
                        <TableCell>{schedulerCopy[scheduler_state]}</TableCell>
                        {countColumns.map(([key]) => {
                          const count = workers[key];
                          return (
                            <TableCell
                              className="tw:text-right tw:tabular-nums"
                              key={key}
                            >
                              {count == null ? "Unknown" : number.format(count)}
                            </TableCell>
                          );
                        })}
                      </>
                    )}
                  </tr>
                );
              })}
            </TableBody>
          </table>
        </div>
      )}
      {items.length > 0 && (
        <Pagination {...pagination} label="Architecture readiness" />
      )}
    </section>
  );
}
