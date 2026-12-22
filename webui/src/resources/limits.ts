import type { Schema } from "../api/client";

type Policy = Schema["ResourcePolicyFields"];

export const numericLimits = {
  max_jobs: { label: "Maximum jobs (-j)", scale: 1n, digits: 0 },
  cap_cpu: { label: "CPU cap (cores)", scale: 1_000n, digits: 3 },
  cap_memory: { label: "Memory cap (GiB)", scale: 1n << 30n, digits: 30 },
  cap_disk: { label: "Disk cap (GiB)", scale: 1n << 30n, digits: 30 },
} as const;

export type NumericLimit = keyof typeof numericLimits;

type Changes = Partial<
  Record<NumericLimit, string> &
    Pick<Policy, "worker_pool" | "capabilities" | "isolation_policy">
>;

export type ResourcePolicyDraft = Schema["ResourcePolicyDocument"] & {
  changes?: Changes;
};

const numericFields = Object.keys(numericLimits) as NumericLimit[];
const maxJobs = 2_147_483_647n;
const maxSafe = BigInt(Number.MAX_SAFE_INTEGER);

export function unsafeResourceLimit(policy: Policy | null) {
  return numericFields.find((field) => {
    const value = policy?.[field];
    return value != null && !Number.isSafeInteger(value);
  });
}

export function formatResourceLimit(
  field: NumericLimit,
  value: number | null | undefined,
): string {
  if (value == null || !Number.isSafeInteger(value)) return "";

  const { scale, digits } = numericLimits[field];
  const wire = BigInt(value);
  const whole = wire / scale;
  const remainder = wire % scale;
  if (!remainder) return String(whole);

  const fraction = ((remainder * 10n ** BigInt(digits)) / scale)
    .toString()
    .padStart(digits, "0")
    .replace(/0+$/, "");
  return `${whole}.${fraction}`;
}

function parseResourceLimit(field: NumericLimit, input: string): number | null {
  const text = input.trim();
  if (text === "") return null;

  const { label, scale, digits } = numericLimits[field];
  const jobs = field === "max_jobs";
  const syntax = jobs ? /^\d+$/ : /^(?:\d+(?:\.\d+)?|\.\d+)$/;
  if (!syntax.test(text)) {
    throw new Error(
      `${label}: enter ${jobs ? "a positive whole number" : "a positive decimal number"} or leave it blank to inherit.`,
    );
  }
  const maximum = jobs ? maxJobs : maxSafe;
  const outOfRange = () => {
    const min = formatResourceLimit(field, 1);
    const max = formatResourceLimit(field, Number(maximum));
    return new Error(
      `${label}: ${jobs ? "enter a value" : "the rounded value must be"} from ${min} to ${max}.`,
    );
  };
  const [integer = "", fraction = ""] = text.split(".", 2);
  const significant = integer.replace(/^0+/, "");
  if (significant.length > String(maximum / scale).length) throw outOfRange();

  // Half-up rounding boundaries terminate within digits + 1 decimal places
  // for these scales. Later digits cannot cross a rounding boundary.
  const places = fraction.slice(0, digits + 1);
  const denominator = 10n ** BigInt(places.length);
  const units =
    BigInt(significant) * scale +
    (BigInt(places) * scale * 2n + denominator) / (2n * denominator);
  if (units < 1n || units > maximum) throw outOfRange();
  return Number(units);
}

export function serializeResourcePolicy(
  { policy, permissions, changes }: ResourcePolicyDraft,
  adminFields = permissions.admin_fields,
): Policy {
  const unsafe = unsafeResourceLimit(policy);
  if (unsafe) {
    throw new Error(
      `${numericLimits[unsafe].label}: the stored package value is too large to save safely in the web UI.`,
    );
  }
  const replacement = { ...policy };
  if (!changes) return replacement;

  for (const field of numericFields) {
    if (field !== "max_jobs" && !adminFields) continue;
    const text = changes[field];
    if (
      text !== undefined &&
      text !== formatResourceLimit(field, policy?.[field])
    )
      replacement[field] = parseResourceLimit(field, text);
  }
  if (adminFields && changes.worker_pool !== undefined)
    replacement.worker_pool = changes.worker_pool;
  if (changes.capabilities !== undefined)
    replacement.capabilities = changes.capabilities;
  const isolation = changes.isolation_policy;
  if (
    isolation !== undefined &&
    isolation !== (policy?.isolation_policy ?? null)
  ) {
    if (!permissions.allowed_isolation.includes(isolation))
      throw new Error("Relaxing isolation requires a site administrator.");
    replacement.isolation_policy = isolation;
  }
  return replacement;
}
