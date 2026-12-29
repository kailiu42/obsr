import { useQuery } from "@tanstack/react-query";
import { useId, useMemo } from "react";
import type { Schema } from "../api/client";
import { componentsOptions } from "../api/queries/instance";
import { ArchitectureReadiness } from "../components/ArchitectureReadiness";
import { Pagination } from "../components/Pagination";
import { Badge } from "../components/ui/badge";
import { Button } from "../components/ui/button";
import {
  TableBody,
  TableCaption,
  TableCell,
  TableHead,
  TableHeader,
} from "../components/ui/table";
import { useClientPagination } from "../pagination/usePagination";

declare const __OBSR_VERSION__: string;
declare const __OBSR_GIT_COMMIT__: string;

type Component = Schema["Component"];

const roles: Record<Component["role"], string> = {
  api: "API",
  control_plane: "Control plane",
  worker: "Worker",
};
const success = "tw:bg-status-succeeded tw:text-status-succeeded-foreground";
const warning = "tw:bg-status-blocked tw:text-status-blocked-foreground";
const failure = "tw:bg-status-failed tw:text-status-failed-foreground";
const statuses = {
  running: ["Running", success],
  healthy: ["Healthy", success],
  degraded: ["Degraded", warning],
  unreachable: ["Unreachable", failure],
  online: ["Online", success],
  offline: ["Offline", failure],
  unknown: ["Unknown", "tw:bg-muted tw:text-muted-foreground"],
} satisfies Record<Component["status"], [string, string]>;
const reasons: Record<Schema["ComponentFailure"], string> = {
  timeout: "Timed out",
  unavailable: "Unavailable",
  invalid_response: "Invalid response",
};
const groupErrors: Record<Schema["ComponentGroupError"], string> = {
  control_plane_unconfigured: "Control plane status is not configured.",
  workers_unavailable: "Worker status is unavailable.",
};
const beijingTime = new Intl.DateTimeFormat("en-GB", {
  dateStyle: "medium",
  timeStyle: "medium",
  timeZone: "Asia/Shanghai",
});

export function ComponentsPage() {
  const captionId = useId();
  const query = useQuery(componentsOptions());
  const data = query.data;
  const components = useMemo(
    () => [undefined, ...(data?.snapshot.components ?? [])],
    [data],
  );
  const { items, pagination } = useClientPagination(components);
  return (
    <div className="tw:grid tw:min-w-0 tw:grid-cols-1 tw:gap-4">
      <div className="tw:flex tw:flex-wrap tw:items-center tw:justify-between tw:gap-3">
        <h1 className="tw:m-0!">Components</h1>
        <Button
          variant="outline"
          type="button"
          disabled={query.isFetching}
          onClick={() => void query.refetch()}
        >
          Refresh
        </Button>
      </div>
      <div className="tw:text-sm tw:text-muted-foreground">
        <p className="tw:m-0!">
          Compare the build loaded in this browser with the versions and status
          reported by the server.
        </p>
        <div role="status">
          {query.isFetching &&
            (data
              ? "Refreshing component status…"
              : "Loading component status…")}
        </div>
      </div>
      {query.isError && (
        <p className={`tw:m-0! tw:rounded-md tw:p-3 ${failure}`} role="alert">
          {data
            ? "Could not refresh component status. Showing the previous snapshot."
            : "Could not load component status."}
        </p>
      )}
      {!!data?.snapshot.errors.length && (
        <div role="status" className={`tw:rounded-md tw:p-3 ${warning}`}>
          <ul className="tw:m-0! tw:pl-5!">
            {data.snapshot.errors.map((error) => (
              <li key={error}>{groupErrors[error]}</li>
            ))}
          </ul>
        </div>
      )}
      <div
        role="region"
        aria-labelledby={captionId}
        tabIndex={0}
        className="tw:overflow-x-auto tw:rounded-lg tw:border tw:border-border tw:bg-card tw:text-card-foreground tw:focus-visible:outline-2 tw:focus-visible:outline-offset-2 tw:focus-visible:outline-focus"
      >
        <table className="tw:w-full tw:border-collapse tw:text-sm">
          <TableCaption id={captionId} className="tw:sr-only">
            Component inventory
          </TableCaption>
          <TableHeader className="tw:bg-muted/50">
            <tr>
              {[
                "Component",
                "Role",
                "Status",
                "Version",
                "Git commit",
                "Details",
              ].map((column) => (
                <TableHead scope="col" key={column}>
                  {column}
                </TableHead>
              ))}
            </tr>
          </TableHeader>
          <TableBody>
            {items.map((component) =>
              component ? (
                <ComponentRow
                  key={`${component.role}:${component.id}${component.role === "worker" ? `:${data?.revision}` : ""}`}
                  component={component}
                />
              ) : (
                <ComponentRow key="browser" />
              ),
            )}
          </TableBody>
        </table>
      </div>
      <Pagination {...pagination} label="Components" />
      {(data || query.isError) && (
        <ArchitectureReadiness
          architectureReadiness={data?.snapshot.architecture_readiness}
        />
      )}
    </div>
  );
}

function BuildValue({ value }: { value?: string | null }) {
  return value ? (
    <code className="tw:font-mono">{value}</code>
  ) : (
    <span className="tw:text-muted-foreground">Not reported</span>
  );
}

function ComponentRow({ component }: { component?: Component }) {
  const name = component?.name ?? "obsr-webui";
  const [status, color] = component
    ? statuses[component.status]
    : ["Page loaded", "tw:bg-muted tw:text-muted-foreground"];
  return (
    <tr className="tw:border-b tw:border-border tw:last:border-b-0">
      <th
        scope="row"
        className="tw:px-2 tw:py-2 tw:text-left tw:align-top tw:whitespace-nowrap"
      >
        {name}
        {component && (
          <span className="tw:block tw:font-mono tw:text-xs tw:font-normal tw:text-muted-foreground">
            {component.id}
          </span>
        )}
      </th>
      <TableCell className="tw:align-top">
        {component ? roles[component.role] : "Browser"}
      </TableCell>
      <TableCell className="tw:align-top">
        <Badge className={color}>{status}</Badge>
      </TableCell>
      <TableCell className="tw:align-top">
        <BuildValue value={component ? component.version : __OBSR_VERSION__} />
      </TableCell>
      <TableCell className="tw:align-top">
        <BuildValue
          value={component ? component.git_commit : __OBSR_GIT_COMMIT__}
        />
      </TableCell>
      <TableCell className="tw:align-top">
        <details>
          <summary
            aria-label={`Details for ${component?.id ?? `${name} in this browser`}`}
            className="tw:w-fit tw:cursor-pointer tw:rounded-sm tw:focus-visible:outline-2 tw:focus-visible:outline-offset-2 tw:focus-visible:outline-focus"
          >
            Details
          </summary>
          <div className="tw:mt-2 tw:min-w-48 tw:whitespace-normal">
            <div className="tw:font-medium">Workspace crates</div>
            {component?.crates.length ? (
              <ul className="tw:my-1! tw:pl-4!">
                {component.crates.map((crate) => (
                  <li key={`${crate.name}:${crate.version}`}>
                    <code>{crate.name}</code> <code>{crate.version}</code>
                  </li>
                ))}
              </ul>
            ) : (
              <span className="tw:text-muted-foreground">
                {component ? "Not reported" : "Not applicable"}
              </span>
            )}
            {component?.reason && (
              <div>Reason: {reasons[component.reason]}</div>
            )}
            {component?.host_arch && (
              <div>Architecture: {component.host_arch}</div>
            )}
            {component?.slots != null && <div>Slots: {component.slots}</div>}
            {component?.last_seen_at && (
              <div>
                Last heartbeat:{" "}
                <time dateTime={component.last_seen_at}>
                  {beijingTime.format(new Date(component.last_seen_at))} (UTC+8)
                </time>
              </div>
            )}
          </div>
        </details>
      </TableCell>
    </tr>
  );
}
