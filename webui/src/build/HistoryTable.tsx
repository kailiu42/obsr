import { useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { type SubmitEvent, useCallback, useId, useState } from "react";
import { type Schema, sessionOptions } from "../api/client";
import { ProblemError } from "../api/problem";
import { type HistorySearch, historyQuery } from "../api/queries/history";
import { Pagination } from "../components/Pagination";
import { Button } from "../components/ui/button";
import { Input } from "../components/ui/input";
import {
  TableBody,
  TableCaption,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "../components/ui/table";
import { useCursorPagination } from "../pagination/usePagination";
import { BuildStatusBadge } from "./BuildStatusBadge";

const beijingOffset = 8 * 60 * 60 * 1000;
const beijingTime = new Intl.DateTimeFormat("en-GB", {
  dateStyle: "medium",
  timeStyle: "medium",
  timeZone: "Asia/Shanghai",
});

const fields = [
  ["package", "Package or flavor", "text"],
  ["repository", "Repository", "text"],
  ["arch", "Architecture", "text"],
  ["code", "Result code", "text"],
  ["since", "Finished since (Beijing)", "datetime-local"],
  ["before", "Finished before (Beijing)", "datetime-local"],
  ["min_duration", "Minimum duration (seconds)", "number"],
  ["max_duration", "Maximum duration (seconds)", "number"],
  ["worker", "Worker ID", "text"],
  ["reason", "Scheduling reason contains", "text"],
] as const;

type Filter = (typeof fields)[number][0];
type HistoryProps = {
  project: string;
  packageName?: string;
  search: HistorySearch;
  onSearch: (search: HistorySearch, replace?: boolean) => void;
};

function dateInput(value?: string) {
  if (!value) return undefined;
  return new Date(Date.parse(value) + beijingOffset).toISOString().slice(0, -1);
}

function HistoryFilters({
  search,
  packageName,
  onSearch,
}: Omit<HistoryProps, "project">) {
  const id = useId();
  const [error, setError] = useState<{
    field: Filter;
    message: string;
  }>();
  const errorId = `${id}-error`;

  function apply(event: SubmitEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const values = new FormData(form);
    const text = (name: Filter) =>
      String(values.get(name) ?? "").trim() || undefined;
    const utcBound = (name: "since" | "before") => {
      const input = form.elements.namedItem(name) as HTMLInputElement;
      return input.value
        ? new Date(input.valueAsNumber - beijingOffset).toISOString()
        : undefined;
    };
    const duration = (name: "min_duration" | "max_duration") => {
      const value = text(name);
      return value === undefined ? undefined : Number(value);
    };
    const since = utcBound("since");
    const before = utcBound("before");
    const minDuration = duration("min_duration");
    const maxDuration = duration("max_duration");
    const invalid =
      since && before && since > before
        ? {
            field: "before" as const,
            message: "Finished before must be on or after finished since.",
          }
        : minDuration !== undefined &&
            maxDuration !== undefined &&
            minDuration > maxDuration
          ? {
              field: "max_duration" as const,
              message:
                "Maximum duration must be at least the minimum duration.",
            }
          : undefined;
    setError(invalid);
    if (invalid) {
      const input = form.elements.namedItem(invalid.field) as HTMLInputElement;
      input.focus();
      return;
    }
    onSearch({
      mode: search.mode,
      package: text("package"),
      repository: text("repository"),
      arch: text("arch"),
      code: text("code"),
      since,
      before,
      min_duration: minDuration,
      max_duration: maxDuration,
      worker: text("worker"),
      reason: text("reason"),
    });
  }

  return (
    <search className="core-panel tw:p-4">
      <form method="get" aria-label="History filters" onSubmit={apply}>
        <div className="tw:grid tw:grid-cols-[repeat(auto-fit,minmax(min(100%,14rem),1fr))] tw:gap-3">
          {fields.map(([name, label, type]) => {
            if (name === "package" && packageName !== undefined) return null;
            const inputId = `${id}-${name}`;
            const invalid = error?.field === name;
            return (
              <div className="tw:grid tw:min-w-0 tw:gap-1" key={name}>
                <label htmlFor={inputId} className="tw:text-sm tw:font-medium">
                  {label}
                </label>
                <Input
                  id={inputId}
                  name={name}
                  type={type}
                  defaultValue={
                    name === "since" || name === "before"
                      ? dateInput(search[name])
                      : search[name]
                  }
                  min={type === "number" ? 0 : undefined}
                  max={type === "number" ? Number.MAX_SAFE_INTEGER : undefined}
                  step={type === "datetime-local" ? "0.001" : undefined}
                  spellCheck={type === "text" ? false : undefined}
                  aria-invalid={invalid || undefined}
                  aria-describedby={invalid ? errorId : undefined}
                  onChange={() => {
                    if (
                      (error?.field === "before" &&
                        (name === "since" || name === "before")) ||
                      (error?.field === "max_duration" &&
                        (name === "min_duration" || name === "max_duration"))
                    ) {
                      setError(undefined);
                    }
                  }}
                />
              </div>
            );
          })}
        </div>
        <div id={errorId} role="status" className="tw:text-destructive">
          {error?.message}
        </div>
        <Button type="submit" className="tw:mt-3">
          Apply filters
        </Button>
      </form>
    </search>
  );
}

export function HistoryView({
  project,
  packageName,
  search,
  onSearch,
}: HistoryProps) {
  const session = useQuery(sessionOptions);
  const onCursorChange = useCallback(
    (cursor?: string, replace?: boolean) => {
      const next = { ...search, cursor };
      if (replace) onSearch(next, true);
      else onSearch(next);
    },
    [onSearch, search],
  );
  const { cursor, pageSize, getPagination } = useCursorPagination(
    JSON.stringify([
      project,
      packageName,
      session.data?.user?.login,
      search.mode,
      ...fields.map(([name]) => search[name]),
    ]),
    search.cursor,
    onCursorChange,
  );
  const query = useQuery({
    ...historyQuery(
      project,
      packageName,
      { ...search, cursor },
      pageSize,
      session.data?.user?.login,
    ),
    enabled: session.isSuccess,
  });
  const heading =
    search.mode === "jobs" || packageName === undefined
      ? "Job History"
      : "Build History";
  const hasFilters = fields.some(([name]) => search[name] !== undefined);
  const error = session.error ?? query.error;
  const denied =
    error instanceof ProblemError &&
    (error.status === 401 || error.status === 403);
  const data = !error ? query.data : undefined;

  return (
    <div className="core-page tw:grid tw:min-w-0 tw:grid-cols-1 tw:gap-4">
      <header className="core-header">
        <h1 className="tw:m-0!">{heading}</h1>
        {packageName !== undefined && (
          <div
            role="group"
            aria-label="History mode"
            className="tw:flex tw:flex-wrap tw:gap-2"
          >
            <Button
              variant={search.mode !== "jobs" ? "default" : "outline"}
              type="button"
              aria-pressed={search.mode !== "jobs"}
              onClick={() =>
                onSearch({ ...search, mode: undefined, cursor: undefined })
              }
            >
              Builds
            </Button>
            <Button
              variant={search.mode === "jobs" ? "default" : "outline"}
              type="button"
              aria-pressed={search.mode === "jobs"}
              onClick={() =>
                onSearch({ ...search, mode: "jobs", cursor: undefined })
              }
            >
              All jobs
            </Button>
          </div>
        )}
      </header>
      <HistoryFilters
        key={JSON.stringify([
          project,
          packageName,
          ...fields.map(([name]) => search[name]),
        ])}
        packageName={packageName}
        search={search}
        onSearch={onSearch}
      />
      {error ? (
        <div className="core-panel tw:p-4">
          <p role="alert">
            {denied
              ? "You do not have permission to view this history."
              : error instanceof ProblemError && error.status === 404
                ? "This history is not available or you do not have permission to view it."
                : "Could not load history."}
          </p>
          {!denied && (
            <Button
              variant="outline"
              type="button"
              disabled={session.isFetching || query.isFetching}
              onClick={() =>
                void (session.isError ? session.refetch() : query.refetch())
              }
            >
              Retry
            </Button>
          )}
        </div>
      ) : data?.items.length ? (
        <HistoryTable items={data.items} />
      ) : (
        <p role="status" className="core-muted">
          {data
            ? hasFilters
              ? "No history matches these filters."
              : "No history on this page."
            : "Loading history…"}
        </p>
      )}
      <Pagination
        {...getPagination(data?.items.length, data?.next_cursor)}
        label="History"
      />
    </div>
  );
}

function Timestamp({ value }: { value: string | null }) {
  return value ? (
    <time dateTime={value}>{beijingTime.format(new Date(value))}</time>
  ) : (
    "—"
  );
}

function HistoryTable({ items }: { items: Schema["BuildHistoryItem"][] }) {
  const caption = useId();
  return (
    <div
      role="region"
      tabIndex={0}
      aria-labelledby={caption}
      className="core-panel core-scroll tw:max-h-[70vh] tw:focus-visible:outline-2 tw:focus-visible:outline-focus"
    >
      <table className="core-table">
        <TableCaption id={caption} className="tw:sr-only">
          History results (Beijing time)
        </TableCaption>
        <TableHeader className="tw:sticky tw:top-0 tw:z-10 tw:bg-muted">
          <tr>
            {[
              "Package",
              "Target",
              "Version / build count",
              "Started (Beijing)",
              "Finished (Beijing)",
              "Duration",
              "Result",
              "Worker",
              "Scheduling reason",
              "Failure reason",
              "Logs",
            ].map((heading) => (
              <TableHead key={heading} scope="col">
                {heading}
              </TableHead>
            ))}
          </tr>
        </TableHeader>
        <TableBody>
          {items.map((item) => (
            <HistoryRow key={`${item.job_id}:${item.attempt}`} item={item} />
          ))}
        </TableBody>
      </table>
    </div>
  );
}

const logRoute = "/package/live_build_log/$project/$package/$repository/$arch";
const reasonCell =
  "tw:min-w-40 tw:max-w-80 tw:whitespace-pre-wrap tw:wrap-anywhere";

function HistoryRow({ item }: { item: Schema["BuildHistoryItem"] }) {
  const { target, log } = item;
  return (
    <TableRow className="tw:[&>*]:border-b tw:[&>*]:border-border">
      <th
        scope="row"
        className="tw:sticky tw:left-0 tw:max-w-56 tw:bg-card tw:p-2 tw:text-left tw:wrap-anywhere"
      >
        {item.rev ? (
          <Link
            className="body-link"
            to="/package/show/$project/$package"
            params={{ project: target.project, package: item.base_package }}
            search={{ rev: item.rev }}
          >
            {item.package} (revision {item.rev})
          </Link>
        ) : (
          item.package
        )}
      </th>
      <TableCell>
        {target.project} / {target.repository} / {target.arch}
      </TableCell>
      <TableCell>
        {item.versrel || "—"} / {item.bcnt}
      </TableCell>
      <TableCell>
        <Timestamp value={item.started_at} />
      </TableCell>
      <TableCell>
        <Timestamp value={item.finished_at} />
      </TableCell>
      <TableCell>
        {item.duration_seconds == null ? "—" : `${item.duration_seconds} s`}
      </TableCell>
      <TableCell>
        <BuildStatusBadge code={item.code} />
      </TableCell>
      <TableCell>{item.worker || "—"}</TableCell>
      <TableCell className={reasonCell}>{item.reason || "—"}</TableCell>
      <TableCell className={reasonCell}>{item.failure_reason || "—"}</TableCell>
      <TableCell>
        <div className="tw:flex tw:flex-col tw:items-start tw:gap-1">
          {log ? (
            <Link
              className="body-link"
              to={logRoute}
              params={{
                project: log.project,
                package: log.package,
                repository: log.repository,
                arch: log.arch,
              }}
              search={{ jobId: log.job_id, attempt: log.attempt }}
            >
              View archived log
            </Link>
          ) : (
            <span className="core-muted">Archived log unavailable</span>
          )}
          <Link
            className="body-link"
            to={logRoute}
            params={{ ...target, package: item.package }}
            search={{}}
          >
            Current log
          </Link>
        </div>
      </TableCell>
    </TableRow>
  );
}
