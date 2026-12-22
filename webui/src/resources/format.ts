import type { Schema } from "../api/client";

export const noData = "No data";

const decimal = new Intl.NumberFormat(undefined, { maximumFractionDigits: 2 });
const integer = new Intl.NumberFormat();
const coreCount = new Intl.NumberFormat(undefined, {
  maximumFractionDigits: 3,
});
const percentage = new Intl.NumberFormat(undefined, {
  style: "percent",
  maximumFractionDigits: 2,
});
const byteUnits = ["B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB"];

export function formatNumber(value: number | null | undefined): string {
  return value == null ? noData : decimal.format(value);
}

export function formatBytes(
  value: number | null | undefined,
  lowerBound = false,
): string {
  if (value == null) return noData;
  let unit = 0;
  while (value >= 1024 && unit < byteUnits.length - 1) {
    value /= 1024;
    unit++;
  }
  if (lowerBound) {
    // Rounding upward would overstate the observed lower bound.
    const floored = Math.floor(value * 100) / 100;
    return `at least ${decimal.format(floored)} ${byteUnits[unit]}`;
  }
  return `${(unit === 0 ? integer : decimal).format(value)} ${byteUnits[unit]}`;
}

export function formatCores(millis: number | null | undefined): string {
  if (millis == null) return noData;
  const cores = millis / 1000;
  // One millicore must not appear to be zero.
  return `${coreCount.format(cores)} ${cores === 1 ? "core" : "cores"}`;
}

export function formatPercent(ratio: number | null | undefined): string {
  return ratio == null ? noData : percentage.format(ratio);
}

export function formatDuration(ms: number | null | undefined): string {
  if (ms == null) return noData;
  if (ms >= 3_600_000) return `${decimal.format(ms / 3_600_000)} h`;
  if (ms >= 60_000) return `${decimal.format(ms / 60_000)} min`;
  if (ms >= 1000) return `${decimal.format(ms / 1000)} s`;
  return `${decimal.format(ms)} ms`;
}

type Attempt = Pick<Schema["CompletedAttempt"], "job_id" | "attempt">;

export function groupAttempts<T extends Attempt>(
  builds: readonly T[],
): Map<number, Map<number, T>> {
  const jobs = new Map<number, Map<number, T>>();
  for (const build of builds) {
    let attempts = jobs.get(build.job_id);
    if (!attempts) {
      attempts = new Map();
      jobs.set(build.job_id, attempts);
    }
    attempts.set(build.attempt, build);
  }
  return jobs;
}

export function isMemoryFailure(failure: string | null | undefined): boolean {
  return failure?.startsWith("memory_") ?? false;
}

export function isResourceRetry(
  attempts: ReadonlyMap<
    number,
    Pick<Schema["CompletedAttempt"], "failure_class">
  >,
  attempt: number,
): boolean {
  const failure = attempts.get(attempt - 1)?.failure_class;
  return (
    isMemoryFailure(failure) ||
    (failure?.startsWith("disk_") ?? false) ||
    failure === "suspected_race"
  );
}
