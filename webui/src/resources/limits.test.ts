import { expect, it } from "vitest";
import {
  formatResourceLimit,
  type ResourcePolicyDraft,
  serializeResourcePolicy,
} from "./limits";

function draft(
  policy: ResourcePolicyDraft["policy"],
  changes?: ResourcePolicyDraft["changes"],
  adminFields = true,
): ResourcePolicyDraft {
  return {
    policy,
    project_policy: { max_jobs: 8 },
    effective: {
      max_jobs: 8,
      cap_cpu: null,
      cap_memory: null,
      cap_disk: null,
      worker_pool: null,
      isolation_policy: "vm",
      capabilities: [],
    },
    updated_at: null,
    updated_by: null,
    permissions: {
      edit: true,
      admin_fields: adminFields,
      allowed_isolation: adminFields
        ? [null, "any", "vm", "kvm"]
        : ["vm", "kvm"],
    },
    changes,
  };
}

it("replaces only changed overrides and never sends project or effective values", () => {
  const policy = {
    cap_memory: 2 ** 30 + 1,
    cap_disk: 10_002,
    cap_cpu: 1_501,
    capabilities: ["retired-tag", "other"],
    worker_pool: "retired-pool",
  };
  expect(
    serializeResourcePolicy(
      draft(policy, {
        max_jobs: "3",
        cap_memory: formatResourceLimit("cap_memory", policy.cap_memory),
      }),
    ),
  ).toEqual({ ...policy, max_jobs: 3 });
  expect(formatResourceLimit("cap_memory", policy.cap_memory)).toBe(
    "1.000000000931322574615478515625",
  );
});

it("leaves blank unset fields alone and clears the stored override when made blank", () => {
  expect(serializeResourcePolicy(draft(null, { max_jobs: "" }))).toEqual({});
  expect(
    serializeResourcePolicy(
      draft({ max_jobs: 4, cap_disk: 2 ** 30 }, { max_jobs: "", cap_disk: "" }),
    ),
  ).toEqual({ max_jobs: null, cap_disk: null });
});

it.each(["0", "-1", "1.5", "1.0", "1e3", "+2", "0x10", "1,000", "2147483648"])(
  "rejects invalid job limit %s instead of coercing it",
  (max_jobs) => {
    expect(() => serializeResourcePolicy(draft(null, { max_jobs }))).toThrow(
      "Maximum jobs (-j):",
    );
  },
);

it("accepts the largest supported job limit", () => {
  expect(
    serializeResourcePolicy(draft(null, { max_jobs: "2147483647" })),
  ).toEqual({ max_jobs: 2_147_483_647 });
});

it.each(["0", "-0.5", "1e3", "1 GiB", "1,5", "1."])(
  "rejects invalid cap input %s without stripping punctuation or units",
  (cap_memory) => {
    expect(() => serializeResourcePolicy(draft(null, { cap_memory }))).toThrow(
      "Memory cap (GiB):",
    );
  },
);

it("rounds cap conversions at the exact half-unit boundaries", () => {
  expect(
    serializeResourcePolicy(
      draft(null, {
        cap_cpu: "1.00049999999999999999999",
        cap_memory: "1.0000000004656612873077392578124",
        cap_disk: "1.0000000004656612873077392578125",
      }),
    ),
  ).toEqual({ cap_cpu: 1_000, cap_memory: 2 ** 30, cap_disk: 2 ** 30 + 1 });
  expect(serializeResourcePolicy(draft(null, { cap_cpu: ".0005" }))).toEqual({
    cap_cpu: 1,
  });
  expect(() =>
    serializeResourcePolicy(draft(null, { cap_cpu: ".00049999999999999999" })),
  ).toThrow("CPU cap (cores):");
});

it("accepts the safe integer boundary and rejects a rounded result above it", () => {
  expect(
    serializeResourcePolicy(draft(null, { cap_cpu: "9007199254740.991" })),
  ).toEqual({ cap_cpu: Number.MAX_SAFE_INTEGER });
  expect(() =>
    serializeResourcePolicy(draft(null, { cap_cpu: "9007199254740.9915" })),
  ).toThrow("CPU cap (cores):");
});

it("refuses to send a replacement with an unsafe stored cap even when editing another field", () => {
  const policy = { cap_disk: Number.MAX_SAFE_INTEGER + 1 };
  expect(() =>
    serializeResourcePolicy(draft(policy, { max_jobs: "2" }, false)),
  ).toThrow("stored package value is too large");
});

it("preserves locked fields and permits capability edits that retain older tags", () => {
  const policy = {
    worker_pool: "retired-pool",
    cap_cpu: 1_501,
    cap_memory: 2 ** 30 + 1,
    cap_disk: 3 * 2 ** 30,
    capabilities: ["retired-tag"],
  };
  expect(
    serializeResourcePolicy(
      draft(
        policy,
        {
          max_jobs: "2",
          worker_pool: null,
          cap_cpu: "",
          cap_memory: "4",
          cap_disk: "3.2",
          capabilities: ["retired-tag", "gpu"],
        },
        false,
      ),
    ),
  ).toEqual({ ...policy, max_jobs: 2, capabilities: ["retired-tag", "gpu"] });
});

it("uses the server's allowed isolation values, including when restoring inheritance", () => {
  const policy = { isolation_policy: "vm" } as const;
  expect(() =>
    serializeResourcePolicy(draft(policy, { isolation_policy: null }, false)),
  ).toThrow("Relaxing isolation requires a site administrator.");
  expect(
    serializeResourcePolicy(draft(policy, { isolation_policy: "kvm" }, false)),
  ).toEqual({ isolation_policy: "kvm" });
  expect(
    serializeResourcePolicy(draft(policy, { isolation_policy: null })),
  ).toEqual({ isolation_policy: null });
});

it("does not send draft changes to caps or the pool after admin permissions are withdrawn", () => {
  const policy = { cap_cpu: 1_500, worker_pool: "fast" };
  expect(
    serializeResourcePolicy(
      draft(policy, { cap_cpu: "1", worker_pool: null, max_jobs: "2" }),
      false,
    ),
  ).toEqual({ ...policy, max_jobs: 2 });
});
