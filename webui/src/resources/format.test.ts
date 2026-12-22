import { expect, test } from "vitest";
import {
  formatBytes,
  formatCores,
  formatDuration,
  formatNumber,
  formatPercent,
  groupAttempts,
  isResourceRetry,
  noData,
} from "./format";

test.each([
  [formatNumber, "0"],
  [formatBytes, "0 B"],
  [formatCores, "0 cores"],
  [formatDuration, "0 ms"],
  [formatPercent, "0%"],
] as const)(
  "distinguishes missing observations from measured zero (%#)",
  (format, zero) => {
    expect(format(null)).toBe(noData);
    expect(format(undefined)).toBe(noData);
    expect(format(0)).toBe(zero);
  },
);

test("uses binary byte units and does not round a memory lower bound upward", () => {
  const gibibyte = 1024 ** 3;
  expect(formatBytes(1.5 * gibibyte)).toBe("1.5 GiB");
  const bytes = Math.ceil(1.126 * gibibyte);
  expect(formatBytes(bytes)).toBe("1.13 GiB");
  expect(formatBytes(bytes, true)).toBe("at least 1.12 GiB");
  expect(formatBytes(null, true)).toBe(noData);
});

test("converts the wire units without hiding sub-core values or utilization over 100%", () => {
  expect(formatCores(1)).toBe("0.001 cores");
  expect(formatCores(1000)).toBe("1 core");
  expect(formatDuration(90_000)).toBe("1.5 min");
  expect(formatPercent(1.0123)).toBe("101.23%");
  expect(formatPercent(0.9896)).toBe("98.96%");
});

test("only labels a retry when the immediately preceding attempt from the same job failed for resources", () => {
  const groups = groupAttempts([
    { job_id: 3, attempt: 4, failure_class: null },
    { job_id: 2, attempt: 2, failure_class: null },
    { job_id: 1, attempt: 2, failure_class: "disk_strong" },
    { job_id: 4, attempt: 2, failure_class: null },
    { job_id: 3, attempt: 2, failure_class: "suspected_race" },
    { job_id: 2, attempt: 1, failure_class: "other" },
    { job_id: 1, attempt: 1, failure_class: "memory_weak" },
  ]);
  expect(isResourceRetry(groups.get(1)!, 2)).toBe(true);
  expect(isResourceRetry(groups.get(2)!, 2)).toBe(false);
  expect(isResourceRetry(groups.get(3)!, 4)).toBe(false);
  expect(isResourceRetry(groups.get(4)!, 2)).toBe(false);
});
