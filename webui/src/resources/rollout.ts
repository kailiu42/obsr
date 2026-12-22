import type { Schema } from "../api/client";
import { noData } from "./format";

type Mode = Schema["ModeStatistics"];
type Thresholds = Schema["RolloutThresholds"];

function compare(
  value: number | null | undefined,
  threshold: number,
  direction: "minimum" | "maximum",
) {
  if (value == null) return noData;
  const met = direction === "minimum" ? value >= threshold : value <= threshold;
  return met ? "Met" : "Not met";
}

export function shadowThresholds(
  mode: Pick<
    Mode,
    "samples" | "span_seconds" | "memory_coverage" | "memory_ratio_median"
  >,
  limits: Thresholds,
) {
  return {
    samples: compare(mode.samples, limits.min_samples, "minimum"),
    span: compare(mode.span_seconds, limits.min_span_seconds, "minimum"),
    coverage: compare(
      mode.memory_coverage?.rate,
      limits.min_memory_coverage,
      "minimum",
    ),
    median: compare(
      mode.memory_ratio_median,
      limits.max_memory_ratio_median,
      "maximum",
    ),
  };
}

export function enforceThresholds(
  mode: Pick<Mode, "first_attempts">,
  limits: Thresholds,
) {
  const rate = mode.first_attempts?.oom_rate;
  return {
    oom: compare(rate, limits.max_first_attempt_oom_rate, "maximum"),
    rollback:
      rate == null
        ? noData
        : rate > limits.rollback_first_attempt_oom_rate
          ? "Rollback line exceeded"
          : "Not exceeded",
  };
}
