import { expect, test } from "vitest";
import type { Schema } from "../api/client";
import { enforceThresholds, shadowThresholds } from "./rollout";

const thresholds: Schema["RolloutThresholds"] = {
  min_samples: 500,
  min_span_seconds: 604_800,
  min_memory_coverage: 0.99,
  max_memory_ratio_median: 1.6,
  min_replay_makespan_reduction: 0.15,
  max_first_attempt_oom_rate: 0.01,
  rollback_first_attempt_oom_rate: 0.03,
};

test("shadow thresholds include equality", () => {
  expect(
    shadowThresholds(
      {
        samples: 500,
        span_seconds: 604_800,
        memory_coverage: { covered: 495, known: 500, rate: 0.99 },
        memory_ratio_median: 1.6,
      },
      thresholds,
    ),
  ).toEqual({ samples: "Met", span: "Met", coverage: "Met", median: "Met" });
});

test("shadow thresholds use raw values even when the display rounds to the limit", () => {
  expect(
    shadowThresholds(
      {
        samples: 499,
        span_seconds: 604_799,
        memory_coverage: { covered: 493, known: 498, rate: 493 / 498 },
        memory_ratio_median: 1.60001,
      },
      thresholds,
    ),
  ).toEqual({
    samples: "Not met",
    span: "Not met",
    coverage: "Not met",
    median: "Not met",
  });
});

test("unknown memory measurements are not treated as zero or failures", () => {
  expect(
    shadowThresholds(
      {
        samples: 1,
        span_seconds: 0,
        memory_coverage: null,
        memory_ratio_median: null,
      },
      thresholds,
    ),
  ).toMatchObject({ span: "Not met", coverage: "No data", median: "No data" });
});

test.each([
  [0, "Met", "Not exceeded"],
  [0.01, "Met", "Not exceeded"],
  [0.010001, "Not met", "Not exceeded"],
  [0.03, "Not met", "Not exceeded"],
  [0.030001, "Not met", "Rollback line exceeded"],
  [null, "No data", "No data"],
])(
  "first-attempt OOM rate %s uses two separate limits",
  (oom_rate, oom, rollback) => {
    expect(
      enforceThresholds(
        {
          first_attempts:
            oom_rate == null
              ? null
              : {
                  oom_rate,
                  oom_strong: 0,
                  oom_weak: oom_rate * 1_000_000,
                  total: 1_000_000,
                },
        },
        thresholds,
      ),
    ).toEqual({ oom, rollback });
  },
);
