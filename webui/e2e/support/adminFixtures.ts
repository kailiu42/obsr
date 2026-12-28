import type { Schema, Session } from "../../src/api/client";
import { authenticated } from "../../src/test/fixtures";

export const admin: Session = {
  ...authenticated,
  user: { ...authenticated.user, is_admin: true },
};

export const configuration = {
  name: "obs",
  title: "Example OBS",
  description: "Example build service",
  admin_email: "admin@example.test",
  anonymous: true,
  allow_user_to_create_home_project: false,
  cleanup_after_days: 30,
  cleanup_empty_projects: false,
  default_access_disabled: false,
  disable_publish_for_branches: false,
  disallow_group_creation: true,
  download_on_demand: true,
  enforce_project_keys: false,
  gravatar: false,
  hide_private_options: false,
  registration: "deny",
  change_password: "off",
  schedulers: ["x86_64"],
} satisfies Schema["InstanceConfiguration"];

// Staging has an aarch64 scheduler but no aarch64 workers.
export const architectureReadiness = [
  {
    arch: "aarch64",
    scheduler_state: "running",
    readiness: "no_workers",
    workers: { online: 0, available: 0, building: 0, offline: 0 },
  },
  {
    arch: "x86_64",
    scheduler_state: "running",
    readiness: "ready",
    workers: { online: 3, available: 2, building: 2, offline: 2 },
  },
] satisfies Schema["ArchitectureReadiness"][];

export const workers = {
  workers: { online: 3, building: 2, available: 2, down: 1, dead: 1, away: 0 },
  architecture_readiness: architectureReadiness,
  building_job_count: 4,
  waiting: [{ arch: "x86_64", jobs: 4 }],
  blocked: [{ arch: "aarch64", jobs: 2 }],
  schedulers: [
    {
      arch: "aarch64",
      partition: "home",
      start_time: 1_790_000_000,
      state: "running",
      queue: { high: 0, medium: 0, low: 0, next: null },
    },
    {
      arch: "x86_64",
      partition: "home",
      start_time: 1_790_000_000,
      state: "running",
      queue: { high: 0, medium: 7, low: 8, next: null },
    },
  ],
  building_jobs: [
    ...["_product:demo", "_patchinfo:42"].map((name, index) => ({
      worker_id: `generated-${index}`,
      host_arch: "x86_64",
      arch: "x86_64",
      start_time: 1_790_000_000,
      target: { project: "Factory", repository: "standard", package: name },
    })),
    {
      worker_id: "builder-1",
      host_arch: "x86_64",
      arch: "x86_64",
      start_time: 1_790_000_001,
      target: {
        project: "Factory",
        repository: "standard",
        package: "widgets:debug",
      },
    },
    {
      worker_id: "builder-2",
      host_arch: "x86_64",
      arch: "x86_64",
      start_time: 1_790_000_002,
      target: null,
    },
  ],
} satisfies Schema["WorkerOverview"];
