import type { Schema } from "../api/draft";

type BuildCode = Schema["BuildCode"];
type Tone =
  | "success"
  | "danger"
  | "blocked"
  | "info"
  | "building"
  | "warning"
  | "muted"
  | "unknown";

// Keep OBS build-result order for both the summary and the monitor filter.
export const buildStatuses = {
  succeeded: {
    tone: "success",
    description:
      "The package built successfully and can be used to build other packages.",
  },
  failed: {
    tone: "danger",
    description:
      "The build failed. Dependent packages can still use previous builds, if available.",
  },
  unresolvable: {
    tone: "danger",
    description:
      "The build cannot start because required packages are missing or ambiguous.",
  },
  broken: {
    tone: "danger",
    description:
      "The build description is missing, source processing failed, or there is a merge conflict.",
  },
  blocked: {
    tone: "blocked",
    description:
      "Waiting for other packages in this or another project to finish building.",
  },
  dispatching: {
    tone: "info",
    description: "The package is being copied to a build host.",
  },
  scheduled: {
    tone: "info",
    description: "The build is scheduled but has not started yet.",
  },
  building: {
    tone: "building",
    description: "The package is currently being built.",
  },
  finished: {
    tone: "warning",
    description:
      "The build and signing have finished. The scheduler has not processed the result yet.",
  },
  signing: {
    tone: "warning",
    description: "The package built successfully and is awaiting signature.",
  },
  disabled: {
    tone: "muted",
    description:
      "Project or package metadata disables this build. Previous builds can still be used.",
  },
  excluded: {
    tone: "muted",
    description:
      "The package excludes this target or has no matching build description.",
  },
  locked: {
    tone: "warning",
    description: "The package is frozen.",
  },
  deleting: {
    tone: "info",
    description: "The package is being deleted.",
  },
  unknown: {
    tone: "unknown",
    description: "The scheduler has not evaluated this package yet.",
  },
} satisfies Record<BuildCode, { tone: Tone; description: string }>;

export const buildCodes = Object.keys(buildStatuses) as BuildCode[];
