import type { Page } from "@playwright/test";
import type { Schema } from "../../src/api/client";

const api = "/ui-api/v1";
const packageApi = `${api}/projects/Factory/packages`;
export const policyPath = `${packageApi}/hello/resource-policy`;
export const optionsPath = `${api}/resource-options`;
export const poolsPath = `${api}/resource-pools`;
export const statisticsPath = `${api}/resource-statistics`;
export const packageResourcesUrl =
  "/package/resources/Factory/hello?repository=standard&arch=x86_64";
export const resourceSizingUrl = "/admin/resources";

export function buildResourcesPath(pkg = "hello", arch = "x86_64") {
  return `${packageApi}/${pkg}/repositories/standard/${arch}/resources`;
}

const gib = 2 ** 30;
const finishedAt = Date.parse("2026-12-20T10:00:00Z") / 1000;
const actual = {
  jobs: 8,
  cpu_limit_millis: 6_000,
  charged: { cpu_millis: 6_000, memory_bytes: 8 * gib, disk_bytes: 16 * gib },
} satisfies Schema["Grant"];
const shadow = {
  jobs: 4,
  cpu_limit_millis: 3_000,
  charged: { cpu_millis: 3_000, memory_bytes: 6 * gib, disk_bytes: 12 * gib },
} satisfies Schema["Grant"];
export const shadowReason = "Tail latency flattened beyond four jobs";
export const retryReason = "Increase memory after a cgroup OOM";
const completed = {
  job_id: 710,
  attempt: 2,
  grant: {
    ...actual,
    charged: { ...actual.charged, memory_bytes: 12 * gib },
  },
  shadow_grant: null,
  reasons: [retryReason],
  finished_at: finishedAt,
  outcome: "succeeded",
  failure_class: null,
  main_wall_ms: 75_000,
  main_cpu_ms: 330_000,
  setup_ms: 2_000,
  post_ms: 1_000,
  working_set_peak: 9 * gib,
  memory_peak: 10 * gib,
  disk_peak: 7 * gib,
  oom_kills: 0,
  quality: 0,
  evidence: null,
} satisfies Schema["CompletedAttempt"];

const populatedResources: Schema["BuildResources"] = {
  profile: {
    model_version: 1,
    sample_count: 24,
    serial_ms: 12_000,
    parallel_ms: 504_000,
    mem_base: 2 * gib,
    mem_per_job: gib,
    disk_bound: 9 * gib,
    mem_floor: 8 * gib,
    race_cap: null,
    confidence: 0.8,
  },
  current: {
    job_id: 711,
    attempt: 1,
    grant: actual,
    shadow_grant: shadow,
    reasons: [shadowReason],
  },
  builds: [
    completed,
    {
      ...completed,
      attempt: 1,
      grant: actual,
      reasons: null,
      finished_at: finishedAt - 120,
      outcome: "failed",
      failure_class: "memory_strong",
      working_set_peak: 8 * gib,
      memory_peak: 8 * gib,
      oom_kills: 1,
      evidence: "A compiler process was killed by the cgroup OOM handler.",
    },
  ],
};

export const coldResources = {
  profile: null,
  current: null,
  builds: [],
} satisfies Schema["BuildResources"];

export const kvmFailureResources = {
  ...coldResources,
  builds: [
    {
      job_id: 709,
      attempt: 1,
      grant: actual,
      shadow_grant: null,
      reasons: null,
      finished_at: finishedAt,
      outcome: "failed",
      failure_class: null,
      main_wall_ms: null,
      main_cpu_ms: null,
      setup_ms: null,
      post_ms: null,
      working_set_peak: null,
      memory_peak: null,
      disk_peak: null,
      oom_kills: null,
      quality: null,
      evidence: "KVM guest stopped before resource counters were collected.",
    },
  ],
} satisfies Schema["BuildResources"];

const packagePolicy = {
  isolation_policy: "kvm",
  capabilities: ["fast-storage"],
  worker_pool: "builders",
  max_jobs: 8,
  cap_cpu: 7_501,
  cap_memory: 10 * gib + 123,
  cap_disk: 20 * gib + 1,
} satisfies Schema["ResourcePolicyFields"];

export function resourcePolicy(
  access: "reader" | "maintainer" | "admin" = "reader",
): Schema["ResourcePolicyDocument"] {
  return {
    policy: packagePolicy,
    project_policy: { isolation_policy: "vm", max_jobs: 12 },
    effective: packagePolicy,
    permissions: {
      edit: access !== "reader",
      admin_fields: access === "admin",
      allowed_isolation:
        access === "admin" ? [null, "any", "vm", "kvm"] : ["kvm"],
    },
    updated_by: "alice",
    updated_at: "2026-12-20T10:00:00Z",
  };
}

const resourceOptions = {
  capabilities: ["fast-storage", "high-memory"],
  worker_pools: ["builders", "standby"],
} satisfies Schema["ResourceOptions"];

const idle = {
  charged: { cpu_millis: 0, memory_bytes: 0, disk_bytes: 0 },
  priced_jobs: 0,
  unpriced_jobs: 0,
} satisfies Schema["InFlight"];

const resourcePools = {
  pools: [
    {
      pool: "builders",
      online: {
        workers: 2,
        workers_without_capacity: 0,
        capacity: {
          cpu_millis: 16_000,
          memory_bytes: 64 * gib,
          disk_bytes: 200 * gib,
        },
        in_flight: {
          charged: {
            cpu_millis: 20_000,
            memory_bytes: 32 * gib,
            disk_bytes: 50 * gib,
          },
          priced_jobs: 4,
          unpriced_jobs: 0,
        },
        utilization: { cpu: 1.25, memory: 0.5, disk: 0.25 },
      },
      offline: {
        workers: 1,
        in_flight: { ...idle, charged: actual.charged, priced_jobs: 1 },
      },
    },
    {
      pool: "standby",
      online: {
        workers: 0,
        workers_without_capacity: 0,
        capacity: null,
        in_flight: idle,
        utilization: null,
      },
      offline: { workers: 1, in_flight: idle },
    },
  ],
} satisfies Schema["ResourcePools"];

const sampleCount = 300;
const day = 86_400;
const resourceStatistics = {
  window: { start: finishedAt - 14 * day, end: finishedAt },
  thresholds: {
    min_samples: 500,
    min_span_seconds: 7 * day,
    min_memory_coverage: 0.99,
    max_memory_ratio_median: 1.6,
    min_replay_makespan_reduction: 0.15,
    max_first_attempt_oom_rate: 0.01,
    rollback_first_attempt_oom_rate: 0.03,
  },
  pools: [
    {
      pool: "builders",
      latest_observed_mode: "shadow",
      modes: [
        {
          mode: "shadow",
          samples: sampleCount,
          first_finished_at: finishedAt - 9 * day,
          last_finished_at: finishedAt - day,
          span_seconds: 8 * day,
          memory_coverage: { known: 280, covered: 273, rate: 273 / 280 },
          memory_ratio_median: 1.2,
          first_attempts: {
            total: 250,
            oom_strong: 2,
            oom_weak: 3,
            oom_rate: 0.02,
          },
          shadow: {
            samples: sampleCount,
            recommended: {
              cpu_millis: shadow.charged.cpu_millis * sampleCount,
              memory_bytes: shadow.charged.memory_bytes * sampleCount,
              disk_bytes: shadow.charged.disk_bytes * sampleCount,
            },
            actual: {
              cpu_millis: actual.charged.cpu_millis * sampleCount,
              memory_bytes: actual.charged.memory_bytes * sampleCount,
              disk_bytes: actual.charged.disk_bytes * sampleCount,
            },
            ratio: { cpu: 0.5, memory: 0.75, disk: 0.75 },
          },
          replay_makespan_reduction: null,
        },
      ],
    },
  ],
} satisfies Schema["ResourceStatistics"];

export async function mockPackageResources(
  page: Page,
  {
    resources = populatedResources,
    policy = resourcePolicy(),
    pkg = "hello",
    arch = "x86_64",
  } = {},
) {
  const buildPath = buildResourcesPath(pkg, arch);
  const writes: {
    ifMatch: string | undefined;
    csrf: string | undefined;
    body: Schema["ResourcePolicyFields"];
  }[] = [];
  const resets: { method: string; csrf: string | undefined }[] = [];
  let revision = 1;
  let etag = `"policy-${revision}"`;

  await page.route(
    (url) => decodeURIComponent(url.pathname) === buildPath,
    (route) => route.fulfill({ json: resources }),
  );
  await page.route(
    (url) => decodeURIComponent(url.pathname) === `${buildPath}/profile`,
    (route) => {
      const request = route.request();
      if (request.method() !== "DELETE") return route.fallback();
      resets.push({
        method: request.method(),
        csrf: request.headers()["x-csrf-token"],
      });
      resources = { ...resources, profile: null };
      return route.fulfill({ status: 204 });
    },
  );
  await page.route(optionsPath, (route) =>
    route.fulfill({ json: resourceOptions }),
  );
  await page.route(policyPath, (route) => {
    const request = route.request();
    if (request.method() === "PUT") {
      const headers = request.headers();
      const body = request.postDataJSON() as Schema["ResourcePolicyFields"];
      writes.push({
        ifMatch: headers["if-match"],
        csrf: headers["x-csrf-token"],
        body,
      });
      if (headers["if-match"] !== etag) {
        return route.fulfill({
          status: 412,
          contentType: "application/problem+json",
          json: {
            type: "about:blank",
            title: "Precondition failed",
            code: "precondition_failed",
            status: 412,
          } satisfies Schema["Problem"],
        });
      }
      const packageJobs = body.max_jobs;
      const projectJobs = policy.project_policy?.max_jobs;
      policy = {
        ...policy,
        policy: body,
        // The editable write scenario changes maximum jobs, not project policy.
        effective: {
          ...policy.effective,
          max_jobs:
            packageJobs != null && projectJobs != null
              ? Math.min(packageJobs, projectJobs)
              : (packageJobs ?? projectJobs ?? null),
        },
      };
      etag = `"policy-${++revision}"`;
    } else if (request.method() !== "GET") return route.fallback();
    return route.fulfill({ json: policy, headers: { ETag: etag } });
  });

  return {
    writes,
    resets,
    replacePolicy(next: Schema["ResourcePolicyDocument"]) {
      policy = next;
      etag = `"policy-${++revision}"`;
    },
  };
}

export async function mockResourceSizing(
  page: Page,
  { poolsUnavailable = false } = {},
) {
  await page.route(poolsPath, (route) =>
    poolsUnavailable
      ? route.fulfill({
          status: 503,
          contentType: "application/problem+json",
          json: {
            type: "about:blank",
            title: "Build service unavailable",
            code: "build_service_unavailable",
            status: 503,
          } satisfies Schema["Problem"],
        })
      : route.fulfill({ json: resourcePools }),
  );
  await page.route(
    (url) => url.pathname === statisticsPath,
    (route) => route.fulfill({ json: resourceStatistics }),
  );
}
